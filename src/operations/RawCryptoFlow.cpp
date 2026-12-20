// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "operations/RawCryptoFlow.h"

#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include "operations/CardView.h"
#include "operations/FlowPrelude.h"
#include "operations/KeyUsePreparation.h"
#include "operations/LmRawCrypto.h"                   // eraseDepositedPin
#include <LibreSCRS/Agent/operations/OperationBase.h> // Phase enum
#include <LibreSCRS/Agent/value/PinIdText.h>
#include "operations/SerializingPrompter.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/Certificate/ParsedCertificate.h>
#include <LibreSCRS/Secure/String.h>
#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <variant>

namespace LibreSCRS::Agent::Operations {

namespace {

RawCryptoFlow::Result makeError(RawCryptoFlow::Outcome outcome, std::string msgFallback)
{
    return RawCryptoFlow::Result{.outcome = outcome, .bytes = {}, .msgFallback = std::move(msgFallback)};
}

RawCryptoFlow::Result makeCancelled()
{
    return RawCryptoFlow::Result{.outcome = RawCryptoFlow::Outcome::Cancelled, .bytes = {}, .msgFallback = "cancelled"};
}

// LmRawCrypto hermetic status -> the flow's hermetic Outcome. AuthFailed (the
// card refused the PIN presented for this operation) is kept distinct so the
// host can revoke the lease + raise AuthFailed on the wire.
RawCryptoFlow::Outcome mapStatus(RawCryptoStatus s) noexcept
{
    switch (s) {
    case RawCryptoStatus::Ok:
        return RawCryptoFlow::Outcome::Ok;
    case RawCryptoStatus::KeyNotFound:
        return RawCryptoFlow::Outcome::KeyNotFound;
    case RawCryptoStatus::AuthFailed:
        return RawCryptoFlow::Outcome::AuthFailed;
    case RawCryptoStatus::NotSupported:
        return RawCryptoFlow::Outcome::NotSupported;
    case RawCryptoStatus::CardError:
        return RawCryptoFlow::Outcome::CardError;
    case RawCryptoStatus::ConsentRequired:
        // Only meaningful for an op given no PIN, which run() handles before
        // mapping. Reaching here means an op with a PIN answered it: fail closed.
        return RawCryptoFlow::Outcome::CardError;
    case RawCryptoStatus::InvalidInput:
        return RawCryptoFlow::Outcome::InvalidInput;
    case RawCryptoStatus::KeyMismatch:
        // A signature that is not the named key's: a device error to the
        // caller. run() ends the operation on it before the recovery below.
        return RawCryptoFlow::Outcome::CardError;
    }
    return RawCryptoFlow::Outcome::CardError;
}

// A preflight refusal as the flow's outcome. Ok without a key is a broken
// preflight, never a pass.
RawCryptoFlow::Outcome refusalOutcome(RawCryptoStatus s) noexcept
{
    return s == RawCryptoStatus::Ok ? RawCryptoFlow::Outcome::CardError : mapStatus(s);
}

} // namespace

std::expected<std::optional<std::string>, RawCryptoStatus> leasePinOf(const LibreSCRS::Plugin::KeyData& key)
{
    using LibreSCRS::Plugin::KeyProtection;
    if (key.protection == KeyProtection::None) {
        return std::nullopt;
    }
    // The card view offers no such key and the operation refuses one
    // (LmRawCrypto's pinIsNotNamed); refused here as well, before any prompt.
    std::optional<std::string> name =
        (key.protection == KeyProtection::Pin && key.pin) ? pinIdText(*key.pin) : std::nullopt;
    if (!name) {
        return std::unexpected(RawCryptoStatus::KeyNotFound);
    }
    return name;
}

RawCryptoFlow::RawCryptoFlow(RawCryptoFlowDeps deps) : m_deps(std::move(deps)) {}

RawCryptoFlow::Result RawCryptoFlow::runSign(Mechanism mechanism, std::span<const std::uint8_t> input)
{
    return runOp(Op::Sign, mechanism, input);
}

RawCryptoFlow::Result RawCryptoFlow::runDecrypt(Mechanism mechanism, std::span<const std::uint8_t> ciphertext)
{
    return runOp(Op::Decrypt, mechanism, ciphertext);
}

RawCryptoFlow::Result RawCryptoFlow::runDerive(std::span<const std::uint8_t> peerPoint)
{
    return runOp(Op::Derive, Mechanism::EcdhDerive, peerPoint);
}

RawCryptoFlow::Result RawCryptoFlow::run(Mechanism mechanism, std::span<const std::uint8_t> bytes)
{
    if (mechanism == Mechanism::EcdhDerive) {
        return runDerive(bytes);
    }
    if (mechanism == Mechanism::RsaPkcs1Decrypt) {
        return runDecrypt(mechanism, bytes);
    }
    return runSign(mechanism, bytes);
}

RawCryptoFlow::Result RawCryptoFlow::runOp(Op op, Mechanism mechanism, std::span<const std::uint8_t> bytes)
{
    // A cold lease -- one that has verified no PIN -- prompts for any key
    // under a PIN. A caller already over its prompt budget is refused before
    // anything is opened, so it costs no session, no channel, no card I/O.
    // The question counts nothing: a prompt is charged only where one is
    // raised (allowPrompt), so a key the card uses without a PIN is never
    // charged. No gate wired is a refusal: a host that forgets its budget gets
    // no prompts rather than unlimited ones.
    const auto promptAllowed = [this] { return m_deps.allowPrompt && m_deps.allowPrompt(); };
    const bool coldLease = !(m_deps.anyPinVerified && m_deps.anyPinVerified());
    if (coldLease && !(m_deps.promptBudgetLeft && m_deps.promptBudgetLeft())) {
        return makeError(Outcome::RateLimited, "pkcs11: PIN prompt refused by the per-caller limit");
    }
    // The category token the prompter shows: a key agreement is named apart
    // from a signature or a decryption.
    const char* const artifact = (op == Op::Derive) ? "pkcs11-derive" : "pkcs11";

    // Open the held session (shared with the read/sign flows via FlowPrelude).
    auto opened = FlowPrelude::openSession(m_deps.holder, m_deps.token);
    if (opened.status == FlowPrelude::OpenStatus::Cancelled) {
        return makeCancelled();
    }
    if (opened.status != FlowPrelude::OpenStatus::Ok) {
        return makeError(Outcome::CardError, std::move(opened.msgFallback));
    }
    auto session = std::move(opened.session);
    // Every plugin of the card goes to the card view; which of them reads a
    // list and which runs the operation is decided there.
    auto candidates = std::move(opened.candidates);

    // Install a credential provider for CHANNEL-ESTABLISHMENT secrets only
    // (CAN/MRZ for travel-document cards), routed through the cache exactly like
    // SignFlow. The signing PIN is NOT collected here: unlike the AdES path
    // (where libresign's Pkcs11Token drives an internal PIN callback), the raw
    // CardPlugin::sign / decipher backends do NOT consult the installed provider
    // — they call sc_pkcs15_compute_signature / decipher directly. So the PIN
    // must be collected up front by THIS flow and handed to the terminal op,
    // which deposits it with the plugin for the card to verify inside the
    // operation's own transaction; otherwise the on-card op fails
    // security-status and the prompter never fires. PIN/CAN are
    // collected ONLY by the agent prompter — never off the RPC socket.
    auto& cache = m_deps.cache;
    auto& prompter = m_deps.prompter;
    auto& serializer = m_deps.serializer;
    auto& phaseSink = m_deps.phaseSink;
    const std::string cardKey = m_deps.cardKey;
    const std::string requester = m_deps.requester;
    const LibreSCRS::CancelToken token = m_deps.token;

    // Only channel-establishment secrets (CAN/MRZ) reach the installed provider;
    // the signing PIN is collected by the flow directly below. This is exactly
    // the read flows' provider (CAN/MRZ routed through the cache, AwaitingConsent
    // on a real prompt), so reuse FlowPrelude::makeReadCredentialProvider rather
    // than re-rolling the lambda.
    //
    // Set by the provider when the prompter itself failed on a CAN/MRZ window:
    // it broke or never answered (prompterFailed), or is too old to show the
    // window (helperTooOld). The channel then fails and the read or the
    // operation that needed it reports a key or a card at fault. The request
    // ends as the same fault on the PIN window ends it -- see
    // channelWindowVerdict below.
    auto prompterFailed = std::make_shared<std::atomic<bool>>(false);
    auto helperTooOld = std::make_shared<std::atomic<bool>>(false);
    // Set by the provider when a CAN/MRZ window closed without a secret: the
    // holder dismissed it, or its clock ran out. The channel then fails and
    // the read or the operation that needed it reports a card or a key at
    // fault, which nothing was.
    auto userCancelled = std::make_shared<std::atomic<bool>>(false);
    auto entryExpired = std::make_shared<std::atomic<bool>>(false);
    // Per-operation retry context, seeded from the generation read at publish
    // (see IdentityReadFlow's identical field for the full rationale).
    auto attempts = std::make_shared<AttemptContext>(m_deps.refusalGenerationAtPublish);
    const auto channelPrompterFailed = [prompterFailed, helperTooOld] {
        return prompterFailed->load(std::memory_order_relaxed) || helperTooOld->load(std::memory_order_relaxed);
    };
    // One read can ask for the channel more than once (a second candidate, the
    // MRZ after the CAN), and a prompter that takes a request and never answers
    // costs its whole deadline each time, with the reader held. Once it has
    // failed it is not asked again in this run. Nothing can have filled the
    // cache meanwhile: one card's operations run one at a time.
    m_provider = [channelPrompterFailed,
                  ask = FlowPrelude::makeReadCredentialProvider(
                      cache, prompter, serializer, phaseSink, cardKey, requester, artifact, token, attempts,
                      prompterFailed, userCancelled, /*providerMarkedWrong=*/{}, /*offerMrzAlternative=*/false,
                      /*mrzChoice=*/{}, entryExpired,
                      helperTooOld)](const LibreSCRS::Auth::AuthRequirement& req) -> LibreSCRS::Auth::CredentialResult {
        if (channelPrompterFailed()) {
            return LibreSCRS::Auth::CredentialResult::error(LibreSCRS::Auth::ErrorKeys::genericComm());
        }
        return ask(req);
    };
    const FlowPrelude::ProviderResetGuard providerReset{m_provider};
    // Install with a UAF scope guard: the provider captures the per-op phaseSink
    // by reference, but `session` is owned by the CardSessionHolder and outlives
    // this flow, so the guard resets the session's provider to a stateless no-op
    // on run()-scope exit (see FlowPrelude::installScopedReadProvider).
    const auto providerGuard = FlowPrelude::installScopedReadProvider(session, m_provider);

    if (m_deps.token.isCancelled()) {
        return makeCancelled();
    }

    // What a CAN/MRZ window of this run says about a read or an operation that
    // has just failed; empty when no window explains the failure.
    //  * The prompter failed: CardError, as on the PIN window. Ranked first --
    //    a fault is never reported as the holder's refusal.
    //  * The window closed without a secret: Cancelled, for the dismissed
    //    window and for the expired one alike. This synchronous reply has no
    //    name for an expired entry (see PromptStatus::Timeout), nobody
    //    consented, and a caller told the device failed asks again and raises
    //    the next window.
    // Asked before the lost-channel recovery below: neither is a lost channel,
    // so the lease stays and no further window is raised.
    const auto channelWindowVerdict = [&]() -> std::optional<Result> {
        if (channelPrompterFailed()) {
            return makeError(Outcome::CardError, "pkcs11: prompter unavailable for the channel secret");
        }
        if (userCancelled->load(std::memory_order_relaxed) || entryExpired->load(std::memory_order_relaxed)) {
            return makeCancelled();
        }
        return std::nullopt;
    };

    // Checked after a cold lease's budget was asked (above) and before any PIN
    // is asked for: the key is resolved off the card in the reader now -- the
    // read the operation then uses -- and a mechanism of the other family, an
    // input of the wrong length or a point off the key's curve is refused here.
    // No PIN prompt, no use of the key, and the lease stays as it was. The read
    // is the same public one CertDer and PublicKey make; on a cold PACE channel
    // it may need the CAN, which normally comes from the credential cache.
    // No preflight wired is a refusal (CardError), like an unwired prompt gate.
    // What the check decided, and the key it passed.
    struct Checked
    {
        RawCryptoStatus status = RawCryptoStatus::CardError; // fails closed
        std::optional<ResolvedKey> key;                      // engaged iff status == Ok
        std::shared_ptr<const CardView> view;                // the read the key came from
    };
    const auto runPreflight = [&]() -> Checked {
        if (!m_deps.preflight) {
            return {};
        }
        const auto view = m_deps.cardViews.read(session, candidates, m_provider, m_deps.token);
        // Every refusal of the resolution is "no such key" here: this reply
        // has no name for a key two plugins read differently.
        auto key = view ? view->resolveByKey(m_deps.key)
                        : std::expected<ResolvedKey, KeyRefusal>{std::unexpected(KeyRefusal::NotFound)};
        if (!key) {
            return {.status = RawCryptoStatus::KeyNotFound, .key = std::nullopt, .view = view};
        }
        const RawCryptoStatus status = m_deps.preflight(*key, mechanism, bytes, *session);
        if (status != RawCryptoStatus::Ok) {
            return {.status = status, .key = std::nullopt, .view = view};
        }
        return {.status = status, .key = std::move(*key), .view = view};
    };
    Checked checked = runPreflight();
    if (checked.status != RawCryptoStatus::Ok || !checked.key.has_value()) {
        if (auto verdict = channelWindowVerdict()) {
            return std::move(*verdict);
        }
        return makeError(refusalOutcome(checked.status), "pkcs11: request refused before any PIN prompt");
    }
    // The terminal per-family raw op. None wired is a refusal as well, before
    // any PIN prompt -- never a throw on the reader's worker.
    const RawCryptoOp& terminal =
        (op == Op::Sign) ? m_deps.signOp : ((op == Op::Decrypt) ? m_deps.decryptOp : m_deps.deriveOp);
    if (!terminal) {
        return makeError(Outcome::CardError, "pkcs11: no operation wired for the request");
    }

    // What a preparation that does not end Ready ends the request with: a
    // blocked PIN is AuthFailed, a state no step here mends NotSupported, and
    // a step that failed what it came to.
    const auto endOfPreparation = [&](const KeyUseVerdict& prepared) -> Result {
        switch (prepared.end) {
        case KeyUseEnd::Ready:
            break;
        case KeyUseEnd::KeyRefused:
            return makeError(Outcome::KeyNotFound, "pkcs11: the key is not on the card read last");
        case KeyUseEnd::PinBlocked:
            return makeError(Outcome::AuthFailed, "pkcs11: the PIN is blocked");
        case KeyUseEnd::KeyNotActive:
            return makeError(Outcome::NotSupported, "pkcs11: the key cannot be used yet");
        case KeyUseEnd::Cancelled:
        case KeyUseEnd::EntryExpired:
            return makeCancelled();
        case KeyUseEnd::RateLimited:
            return makeError(Outcome::RateLimited, "pkcs11: PIN prompt refused by the per-caller limit");
        case KeyUseEnd::StepFailed:
            switch (prepared.step.outcome) {
            case CredentialOutcome::InvalidPin:
            case CredentialOutcome::Blocked:
                return makeError(Outcome::AuthFailed, "pkcs11: the card refused the step before the operation");
            case CredentialOutcome::UserCancelled:
            case CredentialOutcome::EntryExpired:
                return makeCancelled();
            default:
                return makeError(Outcome::CardError, "pkcs11: the step before the operation failed");
            }
        }
        // Ready is never handed here; fail closed all the same.
        return makeError(Outcome::CardError, "pkcs11: request refused before any PIN prompt");
    };

    // The state of the key's PIN and of the key is judged on every operation,
    // under a lease as well: the lease decides only whether the PIN dialog
    // opens, never whether a blocked PIN or a key that waits is tried. A
    // dialog of the preparation is charged to the request once, and the PIN
    // dialog after it is not charged again.
    KeyUsePreparation preparation{KeyUsePreparationDeps{
        .steps = PinStepEnv{
            .session = *session,
            .credentials = m_deps.credentialManager,
            .prompter = prompter,
            .serializer = serializer,
            .phaseSink = phaseSink,
            .cardKey = cardKey,
            .requester = requester,
            .artifact = artifact,
            .token = m_deps.token,
            .underSecureMessaging = false,
            .readAgain = [&] { return m_deps.cardViews.read(session, candidates, m_provider, m_deps.token); },
            .forgetDeposit = [&](const LibreSCRS::Plugin::PinId& pin) { eraseDepositedPin(candidates, *session, pin); },
            // The preparation names the key of the operation in each step.
            .keyLabel = {},
        },
        .resolve = [&key = m_deps.key](const CardView& v) { return v.resolveByKey(key); },
        .mayManageCredentials = m_deps.mayManageCredentials,
        .chargeRequest = promptAllowed,
        .operationActivatesTheKey = false,
        .listing = m_deps.listing,
    }};
    bool cardChangeReported = false;
    // Judges @p view through the one preparation of the request: its steps,
    // the rows that fired, the client's answer and the charge stay counted
    // for a later read. Yields the verdict when the PIN may be asked for, or
    // the Result to hand back as it is.
    const auto prepareOn = [&](std::shared_ptr<const CardView> view) -> std::variant<KeyUseVerdict, Result> {
        auto prepared = preparation.prepare(std::move(view));
        if (preparation.reachedCard() && !cardChangeReported && m_deps.cardChanged) {
            cardChangeReported = true;
            m_deps.cardChanged();
        }
        if (m_deps.token.isCancelled()) {
            return makeCancelled();
        }
        if (prepared.end == KeyUseEnd::Ready) {
            return prepared;
        }
        return endOfPreparation(prepared);
    };
    // What the PIN dialog names, from the verdict the PIN is asked on.
    KeyUsePrompt usePrompt;
    // Takes the verdict of a preparation of @p view: the prompt it names, and
    // after a step the key of the read after it, which passes the same check
    // before any PIN is asked for. Set: the Result to hand back as it is.
    const auto takeVerdictOn = [&](std::shared_ptr<const CardView> view) -> std::optional<Result> {
        const int stepsBefore = preparation.stepsTaken();
        auto verdict = prepareOn(std::move(view));
        if (auto* done = std::get_if<Result>(&verdict)) {
            return std::move(*done);
        }
        auto& prepared = std::get<KeyUseVerdict>(verdict);
        usePrompt = prepared.prompt;
        if (preparation.stepsTaken() > stepsBefore) {
            const RawCryptoStatus again = m_deps.preflight(*prepared.key, mechanism, bytes, *session);
            if (again != RawCryptoStatus::Ok) {
                return makeError(refusalOutcome(again), "pkcs11: request refused before any PIN prompt");
            }
            checked.key = std::move(prepared.key);
            checked.view = std::move(prepared.view);
        }
        return std::nullopt;
    };
    if (auto done = takeVerdictOn(checked.view)) {
        return std::move(*done);
    }
    // The PIN the lease is asked about is the one that protects THIS key: a
    // PIN verified for another key of the card does not stand for it.
    auto pinOf = leasePinOf(checked.key->record);
    if (!pinOf) {
        return makeError(refusalOutcome(pinOf.error()), "pkcs11: request refused before any PIN prompt");
    }
    std::optional<std::string> keyPinId = std::move(*pinOf);
    if (preparation.reachedCard() && keyPinId && m_deps.clearPinVerified) {
        // A step on the PIN or the key: what the lease verified before it does
        // not stand for the card after it. A step that set or reset the PIN (a
        // change, a transport activation, an unblock) also erased the PIN the
        // plugin kept deposited for the session; a key activation does not.
        m_deps.clearPinVerified(*keyPinId);
    }
    const bool alreadyVerified = keyPinId && m_deps.isPinVerified && m_deps.isPinVerified(*keyPinId);

    // A signature with a key whose certificate is qualified for electronic
    // signatures is named so in the PIN prompt: on a card where one PIN
    // unlocks every key, the prompt is the only place the holder sees it.
    const bool qualified = op == Op::Sign && [&] {
        const auto parsed = LibreSCRS::Certificate::ParsedCertificate::fromDer(checked.key->certificate.derBytes);
        return parsed.has_value() && parsed->isQualifiedESignature();
    }();
    const char* const pinArtifact = qualified ? "pkcs11-qualified" : artifact;

    // Collect the PIN-as-consent from the agent prompter + drive the watchdog
    // phases. Returns {Ok, pin} on success; on cancel/prompter-failure returns a
    // non-Ok PromptStatus and the caller maps it. The PIN is owned by the caller's
    // Secure::String and cleansed when it drops.
    auto collectPin = [&]() -> std::pair<PromptStatus, std::optional<LibreSCRS::Secure::String>> {
        SerializingPrompter gated{serializer, prompter, token, cardKey};
        PromptOptions opts;
        opts.requester = requester;
        opts.artifact = pinArtifact;
        opts.purpose = PrompterWire::PromptPurpose::Use;
        usePrompt.applyTo(opts);
        phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
        // SerializingPrompter reports an empty answer as Cancelled, so a PIN
        // that gets past here is never empty.
        auto prompt = gated.requestPin(opts);
        if (prompt.status != PromptStatus::Ok || !prompt.secret.has_value()) {
            return {prompt.status, std::nullopt};
        }
        // PIN collected: arm the watchdog (Authenticating) and surface the on-card
        // op phase (Signing — the wire-stable enum has no separate Decrypting
        // phase; Signing covers the on-card PSO for both ops). Both happen AFTER
        // the human, so the unbounded consent wait is never timed.
        phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Authenticating));
        phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Signing));
        return {PromptStatus::Ok, std::move(*prompt.secret)};
    };

    // Every PIN prompt this flow raises is charged to the host's per-caller
    // budget here, immediately before it is raised, and nowhere else. A
    // refusal raises nothing. Yields the PIN, or the Result to hand back as it
    // is.
    // The first PIN dialog of a request whose preparation already raised one
    // was charged with it.
    bool chargedByPreparation = preparation.charged();
    const bool chargedBeforeTheRetry = chargedByPreparation;
    auto obtainPin = [&]() -> std::variant<LibreSCRS::Secure::String, Result> {
        const bool charged = std::exchange(chargedByPreparation, false);
        if (!charged && !promptAllowed()) {
            return makeError(Outcome::RateLimited, "pkcs11: PIN prompt refused by the per-caller limit");
        }
        if (prompterFailed->load(std::memory_order_relaxed)) {
            // The key resolved without the channel whose window the prompter
            // failed on. This window would go to the same prompter, and one
            // that never answers costs its whole deadline again. A prompter
            // too old for that window answered at once, and is asked.
            return makeError(Outcome::CardError, "pkcs11: prompter unavailable for PIN consent");
        }
        auto [status, secret] = collectPin();
        if (status == PromptStatus::Cancelled || status == PromptStatus::Timeout) {
            // A user-declined consent is never a card fault, and neither is an
            // entry window the clock closed: nothing reached the card. Timeout
            // is only ever the prompter saying its window's clock ran out (a
            // prompter that never answered is Error), and this reply has no
            // name for an expired entry -- the one place Timeout is reported
            // as Cancelled, see PromptStatus::Timeout. A caller told the device
            // failed reconnects and raises the next window.
            return makeCancelled();
        }
        if (status != PromptStatus::Ok || !secret.has_value()) {
            // A broken/absent prompter (not the card) prevented PIN collection.
            return makeError(Outcome::CardError, "pkcs11: prompter unavailable for PIN consent");
        }
        return std::move(*secret);
    };

    // PIN-as-consent: collect the PIN on the FIRST op of a lease with a key
    // under that PIN, and on every op with a key the card marks for consent
    // per operation. Any other subsequent op within the same lease
    // (isPinVerified(pinId) == true) skips the prompt; it rides the card's
    // verified state on the held session, or for an ordinary key the PIN the
    // plugin keeps deposited for that session. The flow itself keeps only
    // which PINs the lease has verified, and the lease decides who may use
    // what the plugin holds. When the host wires no lease state, isPinVerified
    // is empty -> we prompt every op (fail-safe). A key the card uses without
    // a PIN is never prompted for, and charges nothing.
    std::optional<LibreSCRS::Secure::String> pin;
    if (keyPinId && !alreadyVerified) {
        auto got = obtainPin();
        if (auto* done = std::get_if<Result>(&got)) {
            return std::move(*done);
        }
        pin = std::move(std::get<LibreSCRS::Secure::String>(got));
    } else {
        // Verified PIN, or none at all: no human consent, just the on-card PSO
        // phase.
        phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Signing));
    }

    if (m_deps.token.isCancelled()) {
        return makeCancelled();
    }

    // The terminal op (PIN deposit + sign / decipher inside the production
    // seam). A non-null @p pin is presented by the plugin in the
    // operation's own card transaction (first op of a lease); a null @p pin
    // means the held channel is already verified and the op signs/deciphers
    // directly -- unless the card marks the key for consent per operation,
    // which the op answers with ConsentRequired before using the key.
    const LibreSCRS::Secure::String* pinPtr = pin ? &*pin : nullptr;
    RawCryptoResult result = terminal(*checked.key, mechanism, bytes, pinPtr, *session, m_deps.token);
    Outcome outcome = mapStatus(result.status);
    // A signature that is not the named key's ends the operation here, before
    // anything below can take it for a lost channel: one signature, no other
    // prompt, no retry -- a card that signs with the wrong key does not get the
    // PIN again. The lease forgets the key's PIN, so the next operation with
    // it asks the holder again.
    const auto keyMismatch = [&]() -> std::optional<Result> {
        if (result.status != RawCryptoStatus::KeyMismatch) {
            return std::nullopt;
        }
        if (keyPinId && m_deps.clearPinVerified) {
            m_deps.clearPinVerified(*keyPinId);
        }
        return makeError(Outcome::CardError, "pkcs11: the signature is not one of the named key");
    };
    if (auto mismatch = keyMismatch()) {
        return std::move(*mismatch);
    }
    // A channel that could not be had because its CAN/MRZ window closed empty,
    // or never came up, is not the lost channel the recovery below answers
    // with a PIN window.
    const auto verdictAfterOp = [&]() -> std::optional<Result> {
        return outcome == Outcome::CardError ? channelWindowVerdict() : std::nullopt;
    };
    if (auto verdict = verdictAfterOp()) {
        return std::move(*verdict);
    }

    // Two reasons a verify-skipped op needs the PIN after all, one retry for both:
    //  * the card marks this key for consent per operation (ConsentRequired;
    //    no PIN was presented) -- the lease's verified state is right for the
    //    card's other keys, so it stays;
    //  * DESYNC RECOVERY: the lease idle-timeout (10 min) outlives the holder's
    //    idle-close (~45 s), so a verify-skipped op can meet a fresh, unverified
    //    channel -- or, after an op with a key the card marks, a plugin that no
    //    longer holds the ordinary key's PIN. The card's security-status
    //    failure surfaces as CardError, which cannot be told from a genuine
    //    card fault, so the verified state is cleared, the PIN asked for once
    //    more and the op retried ONCE. A second failure is surfaced below: one
    //    extra prompt at worst, never a wedged lease.
    //    A plugin refusal that repeats on every try (a key handle that names
    //    two keys) is CardError too, and costs the same one prompt. A reply
    //    that does not verify never gets here: it ended the operation above,
    //    with no prompt and no retry. Whatever can be decided before the card -- the
    //    key's family, the input's length, the peer's point, an RSA mechanism
    //    the key's card does not take -- the preflight refuses
    //    before the first prompt.
    const bool consentAsked = alreadyVerified && result.status == RawCryptoStatus::ConsentRequired;
    const bool channelLost = alreadyVerified && !consentAsked && outcome == Outcome::CardError;
    if (consentAsked || channelLost) {
        if (channelLost && m_deps.clearPinVerified) {
            m_deps.clearPinVerified(*keyPinId);
        }
        if (m_deps.token.isCancelled()) {
            return makeCancelled();
        }
        if (channelLost) {
            // A fresh channel: resolve the key on it again, as the first try did.
            checked = runPreflight();
            if (checked.status != RawCryptoStatus::Ok || !checked.key.has_value()) {
                if (auto verdict = channelWindowVerdict()) {
                    return std::move(*verdict);
                }
                return makeError(refusalOutcome(checked.status), "pkcs11: request refused before any PIN prompt");
            }
            // The state the fresh read shows is judged as the first read's
            // was, through the same preparation: its steps and the charge stay
            // counted, and its dialog names the PIN as that read does.
            if (auto done = takeVerdictOn(checked.view)) {
                return std::move(*done);
            }
            if (preparation.charged() && !chargedBeforeTheRetry) {
                // A dialog of this preparation charged the request: the PIN
                // dialog after it is not charged again.
                chargedByPreparation = true;
            }
            // The PIN asked for next is the one the key read now names. A key
            // read again without one is no longer the key the lease verified.
            auto again = leasePinOf(checked.key->record);
            if (!again || !*again) {
                return makeError(Outcome::KeyNotFound, "pkcs11: the key read again names no PIN to ask for");
            }
            keyPinId = std::move(*again);
        }
        auto got = obtainPin();
        if (auto* done = std::get_if<Result>(&got)) {
            return std::move(*done);
        }
        if (m_deps.token.isCancelled()) {
            return makeCancelled();
        }
        pin = std::move(std::get<LibreSCRS::Secure::String>(got));
        result = terminal(*checked.key, mechanism, bytes, &*pin, *session, m_deps.token);
        outcome = mapStatus(result.status);
        if (auto mismatch = keyMismatch()) {
            return std::move(*mismatch);
        }
        if (auto verdict = verdictAfterOp()) {
            return std::move(*verdict);
        }
        if (outcome == Outcome::Ok && !result.alwaysAuthenticate && m_deps.markPinVerified) {
            // The retry presented the PIN and succeeded: re-arm the lease
            // boolean -- never for a key the card marks. The human may have
            // spent minutes in that consent prompt while the lease was reset
            // (re-grant, a context-specific login); the card may still hold
            // the PIN just presented, and arming here would let the next
            // ordinary-key op sign with no prompt after an explicit reset.
            m_deps.markPinVerified(*keyPinId);
        }
    } else if (outcome == Outcome::Ok && pin && !result.alwaysAuthenticate && m_deps.markPinVerified) {
        // First op of the lease with a key under this PIN succeeded (PIN +
        // PSO): remember the PIN verified so subsequent ops of the lease with
        // a key under it skip the re-prompt -- unless the card marks this key
        // for consent per operation. A key without a PIN presented none, and
        // marks nothing. What carries that state is the card, on a session the
        // holder keeps open, or the ordinary key's PIN the plugin keeps
        // deposited for that session -- either can be lost while the lease
        // lives, which is why clearPinVerified above has to exist. The flow's
        // own copy of the PIN is cleansed when `pin` drops.
        m_deps.markPinVerified(*keyPinId);
    }

    if (outcome == Outcome::AuthFailed) {
        // A wrong PIN must not poison a later read's cached CAN; the PIN is never
        // cached, but evict the PACE secret so a card swap / retry re-establishes
        // cleanly. Mirrors SignFlow's eviction.
        m_deps.cache.evictSecrets(m_deps.cardKey);
        session->clearCachedPaceCredentials();
    }
    if (outcome != Outcome::Ok) {
        return makeError(outcome, "pkcs11: raw crypto op failed");
    }

    return RawCryptoFlow::Result{.outcome = Outcome::Ok, .bytes = std::move(result.bytes), .msgFallback = "ok"};
}

} // namespace LibreSCRS::Agent::Operations
