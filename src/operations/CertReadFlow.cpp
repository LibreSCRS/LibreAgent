// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include <LibreSCRS/Agent/operations/CertReadFlow.h>
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Logging.h>
#include "operations/CardView.h"
#include "operations/FlowPrelude.h"
#include <LibreSCRS/Agent/operations/OperationBase.h> // Phase enum
#include <atomic>
#include <cstdint>
#include <memory>
#include <utility>

namespace LibreSCRS::Agent::Operations {

namespace {

CertReadFlow::Result makeError(ErrorCode code, std::string msgKey, std::string msgFallback)
{
    return CertReadFlow::Result{
        .outcome = CertReadFlow::Outcome::Error,
        .code = code,
        .certs = {},
        .derBytes = {},
        .keys = {},
        .candidates = {},
        .msgKey = std::move(msgKey),
        .msgFallback = std::move(msgFallback),
    };
}

CertReadFlow::Result makeCancelled()
{
    return CertReadFlow::Result{
        .outcome = CertReadFlow::Outcome::Cancelled,
        .code = ErrorCode::None,
        .certs = {},
        .derBytes = {},
        .keys = {},
        .candidates = {},
        .msgKey = "op.cancelled",
        .msgFallback = "Operation cancelled",
    };
}

// Human label for a security-status token, used as the labelFallback on the
// "security" group's field. Falls back to the token itself (still readable,
// e.g. for a value a future agent adds that this build does not yet know the
// pretty text for -- never happens today since the vocabulary is closed, but
// keeps the helper total rather than partial).
std::string securityTokenLabel(const std::string& token)
{
    if (token == "trusted") {
        return "Trusted";
    }
    if (token == "untrusted-root") {
        return "Untrusted Root";
    }
    if (token == "broken-chain") {
        return "Broken Chain";
    }
    if (token == "invalid") {
        return "Invalid";
    }
    if (token == "expired") {
        return "Expired";
    }
    if (token == "revoked") {
        return "Revoked";
    }
    if (token == "offline-unverified") {
        return "Offline (Unverified)";
    }
    return token;
}

// Build the "security" GroupSnapshot from the resolved security-status
// tokens -- one field per token, keyed by the token itself (the closed
// vocabulary guarantees uniqueness, so no ordinal scheme is needed). Returns
// an empty (fields-less) group when @p tokens is empty; the caller only
// appends a non-empty group so a cert with no tokens carries no stray
// "security" key.
GroupSnapshot makeSecurityGroup(const std::vector<std::string>& tokens)
{
    GroupSnapshot g;
    g.groupKey = "security";
    g.labelKey = "cert.group.security";
    g.labelFallback = "Security";
    g.fields.reserve(tokens.size());
    for (const auto& token : tokens) {
        FieldSnapshot f;
        f.fieldKey = token;
        f.labelKey = "cert.security." + token;
        f.labelFallback = securityTokenLabel(token);
        f.type = FieldType::Text;
        f.textValue = token;
        g.fields.push_back(std::move(f));
    }
    return g;
}

// Apply a resolved TrustVerdict to a parsed CertSnapshot: sets trustStatus +
// securityStatus (the agent-internal mirror) AND appends the "security"
// fields-group the wire actually carries them through (dict-key growth on
// BOTH wires -- see CertSnapshot.h). The two are written together here, from
// the SAME verdict, so they can never drift apart.
void applyTrustVerdict(CertSnapshot& cert, const TrustVerdict& verdict)
{
    cert.trustStatus = static_cast<std::uint32_t>(verdict.status);
    cert.securityStatus = verdict.securityStatus;
    if (!verdict.securityStatus.empty()) {
        cert.fields.push_back(makeSecurityGroup(verdict.securityStatus));
    }
}

ErrorCode mapCertStatus(CertReadOutcome::Status s) noexcept
{
    switch (s) {
    case CertReadOutcome::Status::Ok:
        return ErrorCode::None;
    case CertReadOutcome::Status::AuthFailed:
        return ErrorCode::AuthFailed;
    case CertReadOutcome::Status::UnsupportedCard:
        return ErrorCode::UnsupportedCard;
    case CertReadOutcome::Status::CommunicationError:
        return ErrorCode::CommunicationError;
    case CertReadOutcome::Status::Cancelled:
        return ErrorCode::None;
    }
    return ErrorCode::CommunicationError;
}

} // namespace

CertReadFlow::CertReadFlow(CertReadFlowDeps deps)
    : m_deps(std::move(deps)), m_attempts(std::make_shared<AttemptContext>(m_deps.refusalGenerationAtPublish))
{}

CertReadFlow::Result CertReadFlow::run()
{
    // Audit the read up front, once per request. A cert read is PIN-free, so it
    // never reaches the consent prompt that records the requester for the
    // identity/sign paths — without this line a card-ACL-gated cardholder
    // fingerprinting read would leave no journald trace. The requester label is
    // already resolved and sanitized at the Card1 method entry; fall back to an
    // explicit "unknown" marker when best-effort resolution failed.
    log::infof("certificate read requested: requester={} reader=\"{}\" card={}",
               m_deps.requester.empty() ? "unknown" : m_deps.requester, m_deps.reader, m_deps.cardKey);

    // Open the held session + install the read credential provider (shared with
    // IdentityReadFlow/SignFlow via FlowPrelude). The plugin invokes the
    // provider on a secure-channel cache miss inside readCertificates (CAN-once
    // for PACE cards; never reached for free-read cards).
    auto opened = FlowPrelude::openSession(m_deps.holder, m_deps.token);
    if (opened.status == FlowPrelude::OpenStatus::Cancelled) {
        return makeCancelled();
    }
    if (opened.status != FlowPrelude::OpenStatus::Ok) {
        return makeError(opened.code, "op.open_failed", std::move(opened.msgFallback));
    }
    auto session = std::move(opened.session);
    // Every plugin of the card goes to the card view; which of them reads a
    // list is decided there.
    auto candidates = std::move(opened.candidates);

    // Set true by the credential provider iff a prompt fails because the
    // prompter UI broke / was absent (NOT cancellation, NOT a wrong secret);
    // remaps the final ErrorCode to PrompterError below.
    auto prompterFailed = std::make_shared<std::atomic<bool>>(false);
    // Set true iff a prompt expired: the holder's entry window closed. Neither
    // a cancel nor a card-side rejection, so it gets its own code below.
    auto entryExpired = std::make_shared<std::atomic<bool>>(false);
    // Set true by the credential provider iff the holder DISMISSED a prompt --
    // the cancel twin of entryExpired. Read for the same two reasons
    // IdentityReadFlow reads its own: the seam swallows the candidate's
    // channel-activation throw, so a dismissed window otherwise surfaces as the
    // card rejecting a credential it never saw, and is charged against the
    // three PACE attempts as if it had.
    auto userCancelled = std::make_shared<std::atomic<bool>>(false);
    // Set true iff the agent REFUSED to raise the prompt (helper too old).
    auto helperTooOld = std::make_shared<std::atomic<bool>>(false);
    // Set true by the credential provider iff, on the card's re-prompt signal,
    // it already marked the now-live rejected secret wrong. The AuthFailed
    // branch below consults it to SKIP its own noteRejectedSecret so a rejected
    // value is marked EXACTLY once. Run-scoped (fresh per run) so parallel
    // readers never cross-talk.
    auto providerMarkedWrong = std::make_shared<std::atomic<bool>>(false);
    // Per-operation retry context, seeded from the generation read at publish
    // (see IdentityReadFlow's identical field for the full rationale).
    // Stored as a member (mirrors m_provider) so attemptContext() stays
    // observable after run() returns.
    m_attempts = std::make_shared<AttemptContext>(m_deps.refusalGenerationAtPublish);
    // Install with a UAF scope guard: the provider captures the per-op phaseSink
    // by reference, but `session` is owned by the CardSessionHolder and outlives
    // this flow (see FlowPrelude::installScopedReadProvider).
    m_provider = FlowPrelude::makeReadCredentialProvider(
        m_deps.cache, m_deps.prompter, m_deps.serializer, m_deps.phaseSink, m_deps.cardKey, m_deps.requester,
        m_deps.artifact, m_deps.token, m_attempts, prompterFailed, userCancelled, providerMarkedWrong,
        /*offerMrzAlternative=*/false, /*mrzChoice=*/{}, entryExpired, helperTooOld);
    const FlowPrelude::ProviderResetGuard providerReset{m_provider};
    const auto providerGuard = FlowPrelude::installScopedReadProvider(session, m_provider);

    if (m_deps.token.isCancelled()) {
        return makeCancelled();
    }
    m_deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Authenticating));
    m_deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Reading));
    // The list is the card view's: the same resolution an operation with a
    // key runs, so the list offers what an operation finds. Only a card of one
    // plugin is not asked for its PINs, which no part of the list comes from.
    const auto view = m_deps.cardViews.readForCertificateListing(session, candidates, m_provider, m_deps.token);
    auto outcome = m_deps.certReader.read(*view);
    // A cancelled token wins over the read status: on shutdown the token is the
    // agent-wide shutdown-cancel token, so bailing here returns Cancelled BEFORE
    // the AuthFailed branch below touches the credential cache — which an
    // abandoned worker must not reach once the aggregate that owns it is gone.
    if (outcome.status == CertReadOutcome::Status::Cancelled || m_deps.token.isCancelled()) {
        return makeCancelled();
    }
    if (outcome.status != CertReadOutcome::Status::Ok) {
        // A wrong pre-read secret must not be replayed on the next attempt.
        // (readCertificates rarely surfaces AuthFailed — see LmCertificateReader
        // — but keep the eviction symmetric with IdentityReadFlow, including the
        // retry-context bookkeeping m_attempts->recordRejection() records.)
        if (outcome.status == CertReadOutcome::Status::AuthFailed) {
            // Double-mark guard: if the provider already marked the now-live
            // rejected secret wrong on the card's re-prompt signal, skip the
            // flow's own mark so the rejected value is counted EXACTLY once
            // (truthful attempt numbering). The provider only sets this when the
            // marked value was NOT replaced by a fresh collection.
            //
            // A window that closed WITHOUT a secret collected NOTHING, so the
            // activation failure that follows is not a rejection: marking here
            // would evict a value nobody supplied and spend one of the three
            // PACE attempts for free. Both ways of closing one empty count --
            // the clock ran out, or the holder dismissed it. Mirrors the
            // identical guard in IdentityReadFlow -- the two flows share this
            // credential provider and this branch, so they shared the bug until
            // this guard existed here too.
            const bool holderGaveNothing =
                entryExpired->load(std::memory_order_relaxed) || userCancelled->load(std::memory_order_relaxed);
            if (!holderGaveNothing && !providerMarkedWrong->load(std::memory_order_relaxed)) {
                FlowPrelude::noteRejectedSecret(m_deps.cache, m_deps.cardKey, *m_attempts);
            }
            session->clearCachedPaceCredentials();
        }
        // Order matters: a prompter that broke outranks one that timed out.
        if (helperTooOld->load(std::memory_order_relaxed)) {
            // Refused before any window was raised: the one outcome here whose
            // remedy the holder can act on, so it must not be buried under a
            // generic prompter failure.
            return makeError(ErrorCode::CapabilityMissing, FlowPrelude::kHelperTooOldMsgKey,
                             FlowPrelude::kHelperTooOldMsgFallback);
        }
        if (!prompterFailed->load(std::memory_order_relaxed) && userCancelled->load(std::memory_order_relaxed)) {
            // The holder said no: report the cancellation, not a card-side
            // authentication failure that was never attempted. Ranked above the
            // expiry below because a dismissal is the more explicit of the two.
            return makeCancelled();
        }
        if (!prompterFailed->load(std::memory_order_relaxed) && entryExpired->load(std::memory_order_relaxed)) {
            // The message travels with the code; the read's own fallback names
            // a card-side failure that never happened.
            return makeError(ErrorCode::EntryExpired, FlowPrelude::kEntryExpiredMsgKey,
                             FlowPrelude::kEntryExpiredMsgFallback);
        }
        const ErrorCode code =
            prompterFailed->load(std::memory_order_relaxed) ? ErrorCode::PrompterError : mapCertStatus(outcome.status);
        return makeError(code, "op.read_failed", std::move(outcome.msgFallback));
    }

    // Resolve each cert's trust verdict from its DER (index-aligned with
    // outcome.certs) via the injected seam, and stitch it into the parsed
    // snapshot. Best-effort defensive bound: a producer that ever desyncs the
    // two vectors (should never happen -- see CertReadOutcome::derBytes'
    // comment) just leaves the trailing certs at their parser default
    // (Unknown, no security tokens) rather than reading out of bounds.
    for (std::size_t i = 0; i < outcome.certs.size() && i < outcome.derBytes.size(); ++i) {
        const auto verdict = m_deps.trustVerifier.verify(outcome.derBytes[i], {});
        applyTrustVerdict(outcome.certs[i], verdict);
    }

    return CertReadFlow::Result{
        .outcome = CertReadFlow::Outcome::Ok,
        .code = ErrorCode::None,
        .certs = std::move(outcome.certs),
        .derBytes = std::move(outcome.derBytes),
        .keys = std::move(outcome.keys),
        .candidates = std::move(candidates),
        .msgKey = "op.ok",
        .msgFallback = "Read completed",
    };
}

} // namespace LibreSCRS::Agent::Operations
