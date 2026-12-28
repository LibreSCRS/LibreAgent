// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include <LibreSCRS/Agent/operations/SignFlow.h>
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include "operations/CardView.h"
#include "operations/ConsentPhaseScope.h"
#include "operations/FlowPrelude.h"
#include "operations/KeyUsePreparation.h"
#include "operations/LmRawCrypto.h" // eraseDepositedPin
#include <LibreSCRS/Agent/operations/OperationArtifact.h>
#include <LibreSCRS/Agent/operations/OperationBase.h> // Phase enum
#include "operations/SerializingPrompter.h"
#include <LibreSCRS/Agent/operations/SignatureParams.h> // isQualifiedSignLevel
#include <LibreSCRS/Agent/value/ErrorTaxonomy.h>
#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <atomic>
#include <cstdint>
#include <memory>
#include <utility>

namespace LibreSCRS::Agent::Operations {

namespace {

SignFlow::Result makeError(ErrorCode code, std::string msgKey, std::string msgFallback)
{
    return SignFlow::Result{
        .outcome = SignFlow::Outcome::Error,
        .code = code,
        .signedDocumentBytes = {},
        .resolvedFormat = {},
        .resolvedLevel = {},
        .tsaUsed = false,
        .chainComplete = false,
        .candidates = {},
        .msgKey = std::move(msgKey),
        .msgFallback = std::move(msgFallback),
    };
}

SignFlow::Result makeCancelled()
{
    return SignFlow::Result{
        .outcome = SignFlow::Outcome::Cancelled,
        .code = ErrorCode::None,
        .signedDocumentBytes = {},
        .resolvedFormat = {},
        .resolvedLevel = {},
        .tsaUsed = false,
        .chainComplete = false,
        .candidates = {},
        .msgKey = "op.cancelled",
        .msgFallback = "Operation cancelled",
    };
}

// SignOutcome status -> wire ErrorCode (the sign codes plus the shared
// auth/card/comm codes). Kept local to SignFlow per the append-only
// ErrorTaxonomy discipline (the existing typed overloads stay untouched).
ErrorCode mapSignStatus(SignOutcome::Status s) noexcept
{
    switch (s) {
    case SignOutcome::Status::Ok:
        return ErrorCode::None;
    case SignOutcome::Status::KeyNotFound:
        return ErrorCode::KeyNotFound;
    case SignOutcome::Status::KeyAmbiguous:
        return ErrorCode::KeyAmbiguous;
    case SignOutcome::Status::CertExpiredBlocked:
        return ErrorCode::CertExpiredBlocked;
    case SignOutcome::Status::ChainIncomplete:
        return ErrorCode::ChainIncomplete;
    case SignOutcome::Status::TsaUnreachable:
        return ErrorCode::TsaUnreachable;
    case SignOutcome::Status::AuthFailed:
        return ErrorCode::AuthFailed;
    case SignOutcome::Status::CardBlocked:
        return ErrorCode::CredentialBlocked;
    case SignOutcome::Status::CommunicationError:
        return ErrorCode::CommunicationError;
    case SignOutcome::Status::Cancelled:
        return ErrorCode::None;
    case SignOutcome::Status::SigningEngineError:
        return ErrorCode::SigningEngineError;
    case SignOutcome::Status::EngineUnavailable:
        return ErrorCode::EngineUnavailable;
    case SignOutcome::Status::InvalidDocument:
        return ErrorCode::InvalidDocument;
    case SignOutcome::Status::KeyNotActive:
        return ErrorCode::KeyNotActive;
    case SignOutcome::Status::RevocationUnavailable:
        return ErrorCode::RevocationUnavailable;
    case SignOutcome::Status::TsaRevocationUnavailable:
        return ErrorCode::TsaRevocationUnavailable;
    }
    return ErrorCode::SigningEngineError;
}

} // namespace

SignFlow::SignFlow(SignFlowDeps deps) : m_deps(std::move(deps)) {}

SignFlow::Result SignFlow::run()
{
    // Open the held session (shared with the read flows via FlowPrelude). The
    // sign credential provider below is sign-specific (it additionally handles the
    // uncached PIN), so SignFlow installs its own rather than the shared read one.
    auto opened = FlowPrelude::openSession(m_deps.holder, m_deps.token);
    if (opened.status == FlowPrelude::OpenStatus::Cancelled) {
        return makeCancelled();
    }
    if (opened.status != FlowPrelude::OpenStatus::Ok) {
        return makeError(opened.code, "op.open_failed", std::move(opened.msgFallback));
    }
    auto session = std::move(opened.session);
    // Every plugin of the card goes to the card view; which of them reads a
    // list and which signs is decided there.
    auto candidates = std::move(opened.candidates);

    // Build ONE unified credential provider. For PACE/BAC channel establishment
    // (purpose != Signing) it routes the cacheable CAN/MRZ through the cache; for
    // the signing PIN (purpose == Signing) it prompts uncached every time (PIN is
    // never cached) and drives the post-consent phases that arm the watchdog.
    auto& cache = m_deps.cache;
    auto& prompter = m_deps.prompter;
    auto& serializer = m_deps.serializer;
    auto& phaseSink = m_deps.phaseSink;
    const std::string cardKey = m_deps.cardKey;
    const std::string requester = m_deps.requester;
    // The document name is CLIENT-SUPPLIED (already sanitized at the Card1.Sign
    // entry). It rides the untrusted `description` slot, NOT `artifact`: artifact
    // is the trusted, agent-owned operation category (mirrors the read flows'
    // fixed "identity"/"photo"/"certificates"), so a hostile displayName cannot
    // masquerade as the trusted "what is being signed" label.
    const std::string description = m_deps.params.displayName;
    const LibreSCRS::CancelToken token = m_deps.token;
    // Set true iff a prompt fails because the prompter UI broke / was absent on
    // the bus (NOT cancellation, NOT a wrong-but-collected PIN/CAN). Remaps the
    // final ErrorCode to PrompterError below. shared_ptr so the flag outlives the
    // closure if LM defers the provider.
    auto prompterFailed = std::make_shared<std::atomic<bool>>(false);
    // Set true iff a prompt EXPIRED: the holder's entry window closed. Neither
    // a cancel nor a card-side rejection, so it carries its own code.
    auto entryExpired = std::make_shared<std::atomic<bool>>(false);
    // Set true iff the agent REFUSED to raise the prompt (helper too old).
    auto helperTooOld = std::make_shared<std::atomic<bool>>(false);
    // Per-operation retry context for the channel-establishment secret (CAN/
    // MRZ), seeded from the generation read when this operation was published
    // (see IdentityReadFlow's identical field for the full rationale). PIN
    // never reaches this: it is collected and verified by its own branch
    // below, before the CAN/MRZ branch that consults this is ever entered.
    auto attempts = std::make_shared<AttemptContext>(m_deps.refusalGenerationAtPublish);
    // What the PIN dialog names, once the state of the PIN and of the key was
    // judged: set before the signer is asked, read when it asks for the PIN.
    auto usePrompt = std::make_shared<std::optional<KeyUsePrompt>>();

    LibreSCRS::Auth::CredentialProvider provider =
        [&cache, &prompter, &serializer, &phaseSink, cardKey, requester, description, token, attempts, prompterFailed,
         entryExpired, helperTooOld,
         usePrompt](const LibreSCRS::Auth::AuthRequirement& req) -> LibreSCRS::Auth::CredentialResult {
        try {
            PromptOptions opts;
            opts.requester = requester;
            opts.artifact = Artifact::kSignature;
            opts.description = description;
            // The still-wanted check re-runs requestCredential's own
            // queued-refusal comparison AFTER this operation has waited its
            // turn for the prompt slot -- a sibling operation for the SAME
            // card can have its window close WHILE this one sits queued
            // here. Harmless on the requestPin() branch below: only
            // requestCan/requestMrz ever consult it (see SerializingPrompter's
            // constructor doc), and PIN never reaches those.
            SerializingPrompter gated{serializer, prompter, token, cardKey, [&cache, &cardKey, &attempts] {
                                          return cache.stillWantedFor(cardKey, attempts.get());
                                      }};

            if (req.purpose() == LibreSCRS::Auth::Purpose::Signing) {
                // PIN-as-consent: uncached, prompted every time.
                phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
                opts.purpose = PrompterWire::PromptPurpose::Use;
                if (const auto fields = req.fields(); !fields.empty()) {
                    if (const auto mn = fields.front().minLength) {
                        opts.minLength = static_cast<std::uint32_t>(*mn);
                    }
                    if (const auto mx = fields.front().maxLength) {
                        opts.maxLength = static_cast<std::uint32_t>(*mx);
                    }
                }
                if (*usePrompt) {
                    (*usePrompt)->applyTo(opts);
                }
                const auto prompt = gated.requestPin(opts);
                if (prompt.status == PromptStatus::Cancelled) {
                    return LibreSCRS::Auth::CredentialResult::cancelled();
                }
                if (prompt.status != PromptStatus::Ok || !prompt.secret.has_value()) {
                    if (prompt.status == PromptStatus::Error) {
                        prompterFailed->store(true, std::memory_order_relaxed);
                    }
                    // The clock closed the window; nobody cancelled and the
                    // card rejected nothing.
                    if (prompt.status == PromptStatus::Timeout) {
                        entryExpired->store(true, std::memory_order_relaxed);
                    }
                    if (prompt.status == PromptStatus::HelperTooOld) {
                        helperTooOld->store(true, std::memory_order_relaxed);
                    }
                    return LibreSCRS::Auth::CredentialResult::error(LibreSCRS::LocalizedText{});
                }
                // PIN collected: arm the watchdog (Authenticating) and surface
                // the on-card signing phase. Both happen AFTER the human, so the
                // unbounded consent wait above is never timed.
                //
                // The watchdog armed at Connecting bounded the pre-consent on-card
                // I/O (the anti-TOCTOU re-read / PACE establishment); entering
                // AwaitingConsent above disarmed it, exactly so this wait for the
                // human is on no clock. Re-arming here starts a FRESH budget for
                // the on-card signing that follows.
                phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Authenticating));
                phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Signing));
                std::vector<LibreSCRS::Auth::CredentialEntry> entries;
                entries.emplace_back(PrompterWire::kKindPin, *prompt.secret);
                return LibreSCRS::Auth::CredentialResult::ok(std::move(entries));
            }

            // Channel-establishment secret (CAN/MRZ): cacheable, no sign phases.
            // The phase is given back, so the channel opened with it and what
            // the card does after that are timed.
            const ConsentPhaseScope consent{phaseSink};
            // The card's rejection signal -- the identical test the read flows'
            // shared provider applies, and defined once beside it so the two
            // cannot drift (FlowPrelude::isCardRejectionSignal). Evict + record
            // on THAT signal only: never on invocation counting, and never when
            // the last prompt for this card came back empty, because an
            // unanswered window collected nothing and must not spend one of the
            // three PACE attempts.
            if (FlowPrelude::isCardRejectionSignal(req, cache, cardKey)) {
                FlowPrelude::noteRejectedSecret(cache, cardKey, *attempts);
            }
            return cache.requestCredential(cardKey, req, gated, opts, prompterFailed.get(), /*userCancelled=*/nullptr,
                                           /*mrzChoice=*/nullptr, entryExpired.get(), helperTooOld.get(),
                                           attempts.get());
        } catch (...) {
            return LibreSCRS::Auth::CredentialResult::error(LibreSCRS::LocalizedText{});
        }
    };
    // Install with a UAF scope guard (see FlowPrelude::installScopedReadProvider):
    // the provider captures the per-op phaseSink by reference, but `session` is
    // owned by the CardSessionHolder and outlives this flow. Pass a COPY — the
    // same provider is also handed to the signer below (it additionally serves
    // the signing PIN), so the local must stay valid.
    const auto providerGuard = FlowPrelude::installScopedReadProvider(session, provider);

    if (m_deps.token.isCancelled()) {
        return makeCancelled();
    }
    // The pre-consent stretch of sign() does real on-card work (the anti-TOCTOU
    // re-read, PACE establishment) before any prompt, and it runs as Reading so
    // a client's pre-PIN window names it instead of showing a generic busy
    // state. The watchdog is already armed by Connecting (Reading is a machine
    // phase too, but its arm is refused while the timer runs), so it covers that
    // I/O; entry into AwaitingConsent disarms it before the human is asked (see
    // OperationBase::setPhase), keeping the consent wait untimed.
    m_deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Reading));
    // In-process sign: the seam holds the live shared_ptr<CardSession> so the
    // PACE secure-messaging session is adopted (never re-established) and is
    // torn down with the session, not across a process boundary.
    // The card is read and the key resolved once, here, against the card in
    // the reader now; the signer is handed that key and reads no list again.
    const auto view =
        m_deps.cardViews.readForKeyUse(session, candidates, provider, m_deps.token, CertId{m_deps.params.certId});
    SignOutcome outcome;
    if (m_deps.token.isCancelled()) {
        outcome.status = SignOutcome::Status::Cancelled;
    } else {
        // The state of the key's PIN and of the key decides, before the PIN is
        // asked for, whether a step comes first or the operation ends here.
        KeyUsePreparation preparation{KeyUsePreparationDeps{
            .steps = PinStepEnv{
                .session = *session,
                .credentials = m_deps.credentialManager,
                .prompter = prompter,
                .serializer = serializer,
                .phaseSink = phaseSink,
                .cardKey = cardKey,
                .requester = requester,
                .artifact = std::string{Artifact::kSignature},
                .token = m_deps.token,
                .readAgain = [&] { return m_deps.cardViews.read(session, candidates, provider, m_deps.token); },
                .forgetDeposit =
                    [&](const LibreSCRS::Plugin::PinId& pin) { eraseDepositedPin(candidates, *session, pin); },
                // The preparation names the key of the operation in each step.
                .keyLabel = {},
            },
            .resolve = [&certId = m_deps.params.certId](const CardView& v) { return v.resolveByCert(certId); },
            .mayManageCredentials = m_deps.mayManageCredentials,
            .chargeRequest = {},
            .operationActivatesTheKey = false,
        }};
        auto verdict = preparation.prepare(view);
        if (preparation.reachedCard() && m_deps.cardChanged) {
            m_deps.cardChanged();
        }
        if (m_deps.token.isCancelled()) {
            return makeCancelled();
        }
        switch (verdict.end) {
        case KeyUseEnd::Ready:
            *usePrompt = verdict.prompt;
            outcome = m_deps.signer.sign(session, m_deps.params, *verdict.key, std::move(provider), m_deps.token);
            break;
        case KeyUseEnd::KeyRefused:
            outcome = unresolvedKeyOutcome(verdict.refusal);
            break;
        case KeyUseEnd::Cancelled:
            return makeCancelled();
        case KeyUseEnd::EntryExpired:
            return makeError(ErrorCode::EntryExpired, FlowPrelude::kEntryExpiredMsgKey,
                             FlowPrelude::kEntryExpiredMsgFallback);
        case KeyUseEnd::PinBlocked:
            // Nothing was presented to the card: the channel secret stays.
            return makeError(ErrorCode::CredentialBlocked, "op.sign_failed", "The PIN is blocked");
        case KeyUseEnd::KeyNotActive: {
            // One code for every state no step here mends; the message names
            // which.
            const KeyUseMessage message =
                keyUseMessage(verdict.notice.value_or(LibreSCRS::PrompterWire::NoticeKind::KeyNotActive));
            return makeError(ErrorCode::KeyNotActive, message.key, message.fallback);
        }
        case KeyUseEnd::RateLimited:
            // Never reached: no charge is wired here, the host charged the
            // request before it started.
            return makeError(ErrorCode::RateLimited, "op.sign_failed", "Too many requests");
        case KeyUseEnd::StepFailed:
            return makeError(errorCodeFor(verdict.step.outcome).code, "op.sign_failed",
                             "The card did not take the step before the signature");
        }
    }

    // A cancelled token wins over the terminal status: on shutdown the token is
    // the agent-wide shutdown-cancel token, so bailing here returns Cancelled
    // BEFORE the AuthFailed branch below touches the credential cache — which an
    // abandoned worker must not reach once the aggregate that owns it is gone.
    if (outcome.status == SignOutcome::Status::Cancelled || m_deps.token.isCancelled()) {
        return makeCancelled();
    }
    if (outcome.status == SignOutcome::Status::AuthFailed || outcome.status == SignOutcome::Status::CardBlocked) {
        // A wrong signing PIN must not poison a later read's cached CAN; the PIN
        // itself is never cached, but evict the PACE secret so a card swap or a
        // retry re-establishes cleanly. Mirrors the read flows' eviction.
        m_deps.cache.evictSecrets(m_deps.cardKey);
        session->clearCachedPaceCredentials();
    }
    if (outcome.status != SignOutcome::Status::Ok) {
        // A broken/absent prompter (not the card) prevented PIN/CAN collection:
        // surface PrompterError so the client knows the UI failed. An expired
        // entry window is its own code; a prompter that broke outranks one that
        // merely ran out of time.
        if (helperTooOld->load(std::memory_order_relaxed)) {
            // Refused before any window was raised; the remedy is actionable.
            return makeError(ErrorCode::CapabilityMissing, FlowPrelude::kHelperTooOldMsgKey,
                             FlowPrelude::kHelperTooOldMsgFallback);
        }
        if (!prompterFailed->load(std::memory_order_relaxed) && entryExpired->load(std::memory_order_relaxed)) {
            // The message travels with the code; the signer's own fallback
            // names a failure that never reached the card.
            return makeError(ErrorCode::EntryExpired, FlowPrelude::kEntryExpiredMsgKey,
                             FlowPrelude::kEntryExpiredMsgFallback);
        }
        const ErrorCode code =
            prompterFailed->load(std::memory_order_relaxed) ? ErrorCode::PrompterError : mapSignStatus(outcome.status);
        return makeError(code, "op.sign_failed", std::move(outcome.msgFallback));
    }

    // Declarative timestamping phase for the qualified family (b-t/b-lt/b-lta).
    // The timestamp round-trip ran INSIDE signer.sign() (the LM applies it during
    // the buffer-sign), so this is pure UX surfaced after a successful sign — the
    // watchdog already armed on Authenticating bounds the whole call, including
    // the TSA fetch, so no separate re-arm is needed here.
    if (SignatureParams::isQualifiedSignLevel(outcome.resolvedLevel)) {
        m_deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Timestamping));
    }

    return SignFlow::Result{
        .outcome = SignFlow::Outcome::Ok,
        .code = ErrorCode::None,
        .signedDocumentBytes = std::move(outcome.signedDocumentBytes),
        .resolvedFormat = std::move(outcome.resolvedFormat),
        .resolvedLevel = std::move(outcome.resolvedLevel),
        .tsaUsed = outcome.tsaUsed,
        .chainComplete = outcome.chainComplete,
        .candidates = std::move(candidates),
        .msgKey = "op.ok",
        .msgFallback = "Signature produced",
    };
}

} // namespace LibreSCRS::Agent::Operations
