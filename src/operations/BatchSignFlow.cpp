// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include <LibreSCRS/Agent/operations/BatchSignFlow.h>
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include "operations/CardView.h"
#include "operations/ConsentPhaseScope.h"
#include "operations/FlowPrelude.h"
#include "operations/KeyUsePreparation.h"
#include "operations/LmRawCrypto.h" // eraseDepositedPin
#include <LibreSCRS/Agent/value/ErrorTaxonomy.h>
#include <LibreSCRS/Agent/operations/OperationArtifact.h>
#include <LibreSCRS/Agent/OperationPhase.h> // OperationPhase enum
#include "operations/SerializingPrompter.h"
#include <LibreSCRS/Agent/operations/SignatureParams.h> // isQualifiedSignLevel
#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <memory>
#include <utility>

namespace LibreSCRS::Agent::Operations {

void BatchPinHolder::set(LibreSCRS::Secure::String pin)
{
    m_pin = std::move(pin);
}

const LibreSCRS::Secure::String* BatchPinHolder::get() const noexcept
{
    return m_pin.has_value() ? &*m_pin : nullptr;
}

void BatchPinHolder::wipe() noexcept
{
    if (m_pin.has_value()) {
        m_pin->clear();
        m_pin.reset();
    }
    m_wiped = true;
}

bool BatchPinHolder::wiped() const noexcept
{
    return m_wiped;
}

namespace {

BatchSignFlow::Result makeInvalidRequest()
{
    return BatchSignFlow::Result{
        .outcome = BatchSignFlow::Outcome::InvalidRequest,
        .code = ErrorCode::None,
        .rows = {},
        .msgKey = "op.invalid_request",
        .msgFallback = "Batch document count must be between 1 and 12",
    };
}

BatchSignFlow::Result makeCancelled()
{
    return BatchSignFlow::Result{
        .outcome = BatchSignFlow::Outcome::Cancelled,
        .code = ErrorCode::None,
        .rows = {},
        .msgKey = "op.cancelled",
        .msgFallback = "Operation cancelled",
    };
}

BatchSignFlow::Result makeOpenError(ErrorCode code, std::string msgFallback)
{
    return BatchSignFlow::Result{
        .outcome = BatchSignFlow::Outcome::Error,
        .code = code,
        .rows = {},
        .msgKey = "op.open_failed",
        .msgFallback = std::move(msgFallback),
    };
}

// Non-halting per-row status -> wire ErrorCode. Mirrors SignFlow's own
// mapSignStatus for every status EXCEPT AuthFailed/CardBlocked: this flow
// classifies those two separately (see isHaltingStatus below) because they
// halt the WHOLE batch rather than merely failing one row, and the halt
// code they surface (CredentialWrong/CredentialBlocked) is a deliberately
// more precise pair than SignFlow's own AuthFailed/CredentialBlocked
// mapping -- a new-for-batch decision, not a bug relative to SignFlow.
ErrorCode mapRowStatus(SignOutcome::Status s) noexcept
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
        return ErrorCode::CredentialWrong;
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

// A wrong or blocked signing credential halts the remaining batch (the
// PIN the whole batch shares is exhausted/wrong, so retrying the next
// document could only reproduce the same failure); every other non-Ok
// status fails only the ONE row that produced it.
bool isHaltingStatus(SignOutcome::Status s) noexcept
{
    return s == SignOutcome::Status::AuthFailed || s == SignOutcome::Status::CardBlocked;
}

// Truncated, honest consent summary for the legacy `description` field: a
// prompter build that does not know the new `artifacts` option key still
// shows a meaningful ("N documents: a.pdf, b.pdf (+2 more)") consent rather
// than a blank one. Capped at 3 named entries; the full list rides
// PromptOptions::artifacts regardless of this cap.
std::string summarizeBatch(const std::vector<std::string>& names)
{
    constexpr std::size_t kMaxNamesInSummary = 3;
    std::string out = std::to_string(names.size());
    out += (names.size() == 1) ? " document" : " documents";
    const std::size_t shown = std::min(names.size(), kMaxNamesInSummary);
    if (shown == 0) {
        return out;
    }
    std::string joined;
    for (std::size_t i = 0; i < shown; ++i) {
        if (i > 0) {
            joined += ", ";
        }
        joined += names[i];
    }
    out += ": " + joined;
    if (names.size() > shown) {
        out += " (+" + std::to_string(names.size() - shown) + " more)";
    }
    return out;
}

} // namespace

BatchSignFlow::BatchSignFlow(BatchSignFlowDeps deps) : m_deps(std::move(deps)) {}

BatchSignFlow::Result BatchSignFlow::run()
{
    // The scope guard wipes the INJECTED pin holder (BatchSignFlowDeps::
    // pinHolder -- owned by the caller, not this function) on every exit
    // from run() (success, halt, cancel, invalid-request, or an exception
    // unwinding through run()) -- wipe() runs exactly once per run(),
    // unconditionally. Constructed before the count check below so even the
    // earliest refusal still counts as a run() exit.
    auto& pinHolder = m_deps.pinHolder;
    struct PinWipeGuard
    {
        BatchPinHolder& holder;
        ~PinWipeGuard()
        {
            holder.wipe();
        }
    } wipeGuard{pinHolder};

    if (!isValidBatchDocumentCount(m_deps.documents.size())) {
        return makeInvalidRequest();
    }

    // Open the held session (shared with the read flows via FlowPrelude).
    auto opened = FlowPrelude::openSession(m_deps.holder, m_deps.token);
    if (opened.status == FlowPrelude::OpenStatus::Cancelled) {
        return makeCancelled();
    }
    if (opened.status != FlowPrelude::OpenStatus::Ok) {
        return makeOpenError(opened.code, std::move(opened.msgFallback));
    }
    auto session = std::move(opened.session);
    // Every plugin of the card goes to the card view; which of them reads a
    // list and which signs is decided there, for each document anew.
    auto candidates = std::move(opened.candidates);

    auto& cache = m_deps.cache;
    auto& prompter = m_deps.prompter;
    auto& serializer = m_deps.serializer;
    auto& phaseSink = m_deps.phaseSink;
    const std::string cardKey = m_deps.cardKey;
    const std::string requester = m_deps.requester;
    const LibreSCRS::CancelToken token = m_deps.token;

    // The untrusted per-document display-name list for the consent prompt's
    // `artifacts` option, plus a truncated legacy-`description` summary (see
    // summarizeBatch above). `artifact` itself stays the TRUSTED, agent-
    // owned category token for the whole request ("signature-batch"),
    // exactly mirroring SignFlow's own "signature" -- neither is ever a
    // client-supplied string.
    std::vector<std::string> artifactNames;
    artifactNames.reserve(m_deps.documents.size());
    for (const auto& doc : m_deps.documents) {
        artifactNames.push_back(doc.displayName);
    }
    const std::string summary = summarizeBatch(artifactNames);

    // Set true iff a prompt failed because the prompter UI broke / was
    // absent on the bus (NOT cancellation, NOT a wrong-but-collected PIN).
    // Once true the PIN was never collected (the cached branch below never
    // reaches the real prompter), so the batch halts on it exactly like a
    // wrong/blocked credential -- retrying the next document against the
    // same broken prompter could only reproduce the same failure.
    auto prompterFailed = std::make_shared<std::atomic<bool>>(false);
    // Set true iff a prompt EXPIRED: the holder's entry window closed. Halts
    // the batch for the same reason a broken prompter does -- no PIN was
    // cached, so every remaining document would raise the same dialog and wait
    // out the same clock.
    auto entryExpired = std::make_shared<std::atomic<bool>>(false);
    // Set true iff the agent REFUSED to raise the prompt (helper too old).
    auto helperTooOld = std::make_shared<std::atomic<bool>>(false);
    // Per-operation retry context for the channel-establishment secret (CAN/
    // MRZ), seeded from the generation read when this operation was published
    // (see IdentityReadFlow's identical field for the full rationale). PIN
    // never reaches this: it is collected and verified by its own branch
    // below, before the CAN/MRZ branch that consults this is ever entered.
    auto attempts = std::make_shared<AttemptContext>(m_deps.refusalGenerationAtPublish);
    // What the PIN dialog names, as the state of the PIN and of the key was
    // judged for the document being signed.
    auto usePrompt = std::make_shared<std::optional<KeyUsePrompt>>();

    LibreSCRS::Auth::CredentialProvider provider =
        [&cache, &prompter, &serializer, &phaseSink, cardKey, requester, artifactNames, summary, token, attempts,
         prompterFailed, entryExpired, helperTooOld, &pinHolder,
         usePrompt](const LibreSCRS::Auth::AuthRequirement& req) -> LibreSCRS::Auth::CredentialResult {
        try {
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
                if (const auto* cached = pinHolder.get()) {
                    // Already collected for this batch: serve the SAME PIN
                    // to every subsequent document. No re-prompt.
                    std::vector<LibreSCRS::Auth::CredentialEntry> entries;
                    entries.emplace_back(PrompterWire::kKindPin, *cached);
                    return LibreSCRS::Auth::CredentialResult::ok(std::move(entries));
                }
                phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
                PromptOptions opts;
                opts.requester = requester;
                opts.artifact = Artifact::kSignatureBatch;
                opts.description = summary;
                opts.artifacts = artifactNames;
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
                // PIN collected: cache it for the rest of the batch, then
                // arm the watchdog (Authenticating) and surface the on-card
                // signing phase -- both AFTER the human, exactly like
                // SignFlow, so the unbounded consent wait is never timed.
                pinHolder.set(*prompt.secret);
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
            PromptOptions chanOpts;
            chanOpts.requester = requester;
            chanOpts.artifact = Artifact::kSignatureBatch;
            // The card's rejection signal: see SignFlow's identical guard, and
            // FlowPrelude::isCardRejectionSignal for the full rationale (evict +
            // record on that signal only, never on invocation counting, and
            // never after a window that came back empty).
            if (FlowPrelude::isCardRejectionSignal(req, cache, cardKey)) {
                FlowPrelude::noteRejectedSecret(cache, cardKey, *attempts);
            }
            return cache.requestCredential(cardKey, req, gated, chanOpts, prompterFailed.get(),
                                           /*userCancelled=*/nullptr, /*mrzChoice=*/nullptr, entryExpired.get(),
                                           helperTooOld.get(), attempts.get());
        } catch (...) {
            return LibreSCRS::Auth::CredentialResult::error(LibreSCRS::LocalizedText{});
        }
    };
    // Install with a UAF scope guard (see FlowPrelude::installScopedReadProvider):
    // the provider captures the per-op phaseSink and pinHolder by reference,
    // both owned by this stack frame, but `session` is owned by the
    // CardSessionHolder and outlives this flow. The SAME provider (copied)
    // is handed to every document's signer.sign() call below.
    const auto providerGuard = FlowPrelude::installScopedReadProvider(session, provider);

    if (m_deps.token.isCancelled()) {
        return makeCancelled();
    }

    // One preparation for the whole batch: its steps, the rows of the table
    // that fired and the client's leave count for the request, not per
    // document.
    KeyUsePreparation preparation{KeyUsePreparationDeps{
        .steps = PinStepEnv{
            .session = *session,
            .credentials = m_deps.credentialManager,
            .prompter = prompter,
            .serializer = serializer,
            .phaseSink = phaseSink,
            .cardKey = cardKey,
            .requester = requester,
            .artifact = std::string{Artifact::kSignatureBatch},
            .token = m_deps.token,
            .readAgain = [&] { return m_deps.cardViews.read(session, candidates, provider, m_deps.token); },
            .forgetDeposit = [&](const LibreSCRS::Plugin::PinId& pin) { eraseDepositedPin(candidates, *session, pin); },
            // The preparation names the key of the operation in each step.
            .keyLabel = {},
        },
        .resolve = [&certId = m_deps.params.certId](const CardView& v) { return v.resolveByCert(certId); },
        .mayManageCredentials = m_deps.mayManageCredentials,
        .chargeRequest = {},
        .operationActivatesTheKey = false,
    }};
    bool cardChangeReported = false;

    std::vector<BatchSignRow> rows;
    rows.reserve(m_deps.documents.size());
    std::size_t successCount = 0;
    ErrorCode lastCode = ErrorCode::None;
    bool halted = false;
    ErrorCode haltCode = ErrorCode::None;
    // Set: a state no step here mends halted the batch, and this names it.
    std::optional<KeyUseMessage> haltMessage;

    for (const auto& doc : m_deps.documents) {
        if (halted) {
            // The batch already halted on an earlier document: the
            // remaining documents are never attempted (the Signer seam is
            // never called again, so the credential provider is never
            // re-invoked either) -- they simply inherit the halt code.
            rows.push_back(BatchSignRow{.displayName = doc.displayName,
                                        .signedBytes = {},
                                        .resolvedFormat = {},
                                        .resolvedLevel = {},
                                        .tsaUsed = false,
                                        .chainComplete = false,
                                        .code = haltCode});
            lastCode = haltCode;
            continue;
        }

        // Each document is timed on its own: a batch is not late because its
        // documents together take longer than one may. The first one runs on
        // the deadline the phases before it started. Ahead of the cancel check,
        // which then sees a deadline that had already run out.
        if (!rows.empty()) {
            m_deps.phaseSink.restartMachineDeadline();
        }

        if (m_deps.token.isCancelled()) {
            return makeCancelled();
        }

        SignParams params = m_deps.params;
        params.inputDocument = doc.bytes;
        params.displayName = doc.displayName;

        // Each signature is resolved against the card in the reader now, as
        // each was before; the signer is handed the key and reads no list.
        const auto view =
            m_deps.cardViews.readForKeyUse(session, candidates, provider, m_deps.token, CertId{m_deps.params.certId});
        SignOutcome outcome;
        // Set: the state of the PIN or of the key ended the batch before
        // this document's signature, with this code.
        std::optional<ErrorCode> preparationCode;
        if (m_deps.token.isCancelled()) {
            outcome.status = SignOutcome::Status::Cancelled;
        } else {
            auto verdict = preparation.prepare(view);
            if (preparation.reachedCard() && !cardChangeReported && m_deps.cardChanged) {
                cardChangeReported = true;
                m_deps.cardChanged();
            }
            switch (verdict.end) {
            case KeyUseEnd::Ready:
                *usePrompt = verdict.prompt;
                outcome = m_deps.signer.sign(session, params, *verdict.key, provider, m_deps.token);
                break;
            case KeyUseEnd::KeyRefused:
                outcome = unresolvedKeyOutcome(verdict.refusal);
                break;
            case KeyUseEnd::Cancelled:
                outcome.status = SignOutcome::Status::Cancelled;
                break;
            case KeyUseEnd::EntryExpired:
                preparationCode = ErrorCode::EntryExpired;
                break;
            case KeyUseEnd::PinBlocked:
                preparationCode = ErrorCode::CredentialBlocked;
                break;
            case KeyUseEnd::KeyNotActive:
                preparationCode = ErrorCode::KeyNotActive;
                haltMessage = keyUseMessage(verdict.notice.value_or(LibreSCRS::PrompterWire::NoticeKind::KeyNotActive));
                break;
            case KeyUseEnd::RateLimited:
                // Never reached: no charge is wired here, the host charged the
                // request before it started.
                preparationCode = ErrorCode::RateLimited;
                break;
            case KeyUseEnd::StepFailed:
                preparationCode = errorCodeFor(verdict.step.outcome).code;
                break;
            }
        }
        if (preparationCode && !m_deps.token.isCancelled()) {
            // The same card answers every later document the same way: the
            // batch stops here. Nothing was presented for a signature, so the
            // channel secret stays.
            rows.push_back(BatchSignRow{.displayName = doc.displayName,
                                        .signedBytes = {},
                                        .resolvedFormat = {},
                                        .resolvedLevel = {},
                                        .tsaUsed = false,
                                        .chainComplete = false,
                                        .code = *preparationCode});
            lastCode = *preparationCode;
            halted = true;
            haltCode = *preparationCode;
            continue;
        }

        // A cancelled token wins over any per-row bookkeeping: on shutdown
        // the token is the agent-wide shutdown-cancel token, so bailing here
        // returns Cancelled before touching the credential cache below --
        // which an abandoned worker must not reach once the aggregate that
        // owns it is gone.
        if (outcome.status == SignOutcome::Status::Cancelled || m_deps.token.isCancelled()) {
            return makeCancelled();
        }

        if (outcome.status == SignOutcome::Status::Ok) {
            if (SignatureParams::isQualifiedSignLevel(outcome.resolvedLevel)) {
                m_deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Timestamping));
            }
            ++successCount;
            lastCode = ErrorCode::None;
            rows.push_back(BatchSignRow{
                .displayName = doc.displayName,
                .signedBytes = std::move(outcome.signedDocumentBytes),
                .resolvedFormat = std::move(outcome.resolvedFormat),
                .resolvedLevel = std::move(outcome.resolvedLevel),
                .tsaUsed = outcome.tsaUsed,
                .chainComplete = outcome.chainComplete,
                .code = ErrorCode::None,
            });
            continue;
        }

        // Non-Ok, non-Cancelled: classify into a halting or a row-local code.
        ErrorCode code;
        bool haltsBatch = false;
        if (helperTooOld->load(std::memory_order_relaxed)) {
            // Refused before any window was raised: every remaining document
            // would be refused the same way, so halt rather than retry per file.
            code = ErrorCode::CapabilityMissing;
            haltsBatch = true;
        } else if (prompterFailed->load(std::memory_order_relaxed)) {
            // A broken/absent prompter prevented PIN collection -- no PIN
            // was ever cached, so every remaining document would hit the
            // same broken prompter. Halt rather than retry per file.
            code = ErrorCode::PrompterError;
            haltsBatch = true;
        } else if (entryExpired->load(std::memory_order_relaxed)) {
            // The entry window expired: no PIN was cached, so every remaining
            // document would raise the same dialog. Halt, and say the clock
            // did it rather than blaming the holder or the card.
            code = ErrorCode::EntryExpired;
            haltsBatch = true;
        } else if (isHaltingStatus(outcome.status)) {
            // A wrong signing PIN must not poison a later read's cached
            // CAN; the PIN itself is never cached, but evict the PACE
            // secret so a card swap or a retry re-establishes cleanly --
            // mirrors SignFlow's own eviction.
            m_deps.cache.evictSecrets(m_deps.cardKey);
            session->clearCachedPaceCredentials();
            code = mapRowStatus(outcome.status);
            haltsBatch = true;
        } else {
            code = mapRowStatus(outcome.status);
        }

        rows.push_back(BatchSignRow{.displayName = doc.displayName,
                                    .signedBytes = {},
                                    .resolvedFormat = {},
                                    .resolvedLevel = {},
                                    .tsaUsed = false,
                                    .chainComplete = false,
                                    .code = code});
        lastCode = code;
        if (haltsBatch) {
            halted = true;
            haltCode = code;
        }
    }

    if (successCount > 0) {
        return BatchSignFlow::Result{
            .outcome = BatchSignFlow::Outcome::Ok,
            .code = ErrorCode::None,
            .rows = std::move(rows),
            .msgKey = "op.ok",
            .msgFallback = "Batch signature produced",
        };
    }
    if (haltMessage) {
        return BatchSignFlow::Result{
            .outcome = BatchSignFlow::Outcome::Error,
            .code = lastCode,
            .rows = std::move(rows),
            .msgKey = haltMessage->key,
            .msgFallback = haltMessage->fallback,
        };
    }
    return BatchSignFlow::Result{
        .outcome = BatchSignFlow::Outcome::Error,
        .code = lastCode,
        .rows = std::move(rows),
        .msgKey = "op.sign_failed",
        .msgFallback = "No document in the batch was signed",
    };
}

} // namespace LibreSCRS::Agent::Operations
