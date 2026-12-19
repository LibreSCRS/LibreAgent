// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "operations/CredentialListFlow.h"
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include "operations/CardView.h"
#include "operations/FlowPrelude.h"
#include <LibreSCRS/Agent/operations/OperationBase.h> // OperationPhase enum
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/PluginTypes.h> // CardCapabilities
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <memory>
#include <stdexcept> // std::runtime_error (mapper unrepresentable-data throws)
#include <utility>
#include <vector>

namespace LibreSCRS::Agent::Operations {

namespace {

CredentialListFlow::Result makeError(ErrorCode code, std::string msgKey, std::string msgFallback)
{
    return CredentialListFlow::Result{
        .outcome = CredentialListFlow::Outcome::Error,
        .code = code,
        .snapshot = {},
        .candidates = {},
        .msgKey = std::move(msgKey),
        .msgFallback = std::move(msgFallback),
    };
}

CredentialListFlow::Result makeCancelled()
{
    return CredentialListFlow::Result{
        .outcome = CredentialListFlow::Outcome::Cancelled,
        .code = ErrorCode::None,
        .snapshot = {},
        .candidates = {},
        .msgKey = "op.cancelled",
        .msgFallback = "Operation cancelled",
    };
}

} // namespace

CredentialListFlow::CredentialListFlow(CredentialListFlowDeps deps) : m_deps(std::move(deps)) {}

// Lifetime contract for m_deps.token: held by value (the LM CancelToken is a
// cheap-copy handle). The list seam takes the session by reference and has no
// CancelToken of its own (the LM getPINList entry point has none), so the token
// is a pre-/post-dispatch best-effort check only.
CredentialListFlow::Result CredentialListFlow::run()
{
    // Open the held session + install the read credential provider (shared with
    // the read flows via FlowPrelude). A pre-auth (PACE) card self-activates its
    // secure channel inside getPINList and invokes this provider on a cache miss;
    // the cached CAN rides the held session (CAN-once).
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

    // Set true by the credential provider iff a prompt fails because the prompter
    // UI broke / was absent (NOT cancellation, NOT a wrong-but-collected secret);
    // remaps the final ErrorCode to PrompterError below.
    auto prompterFailed = std::make_shared<std::atomic<bool>>(false);
    // Set true by the provider iff the user DISMISSED a channel prompt (CAN/MRZ)
    // — the cancel twin of prompterFailed. getPINList has no status channel and
    // the seam swallows a candidate's channel-activation throw, so this flag is
    // the only way to tell a cancelled prompt from a valid empty listing.
    auto promptCancelled = std::make_shared<std::atomic<bool>>(false);
    // Set true by the provider iff a channel prompt EXPIRED — the clock twin of
    // the two flags above. Read for the same reason promptCancelled is: an
    // empty listing is otherwise indistinguishable from a card with no
    // credentials.
    auto entryExpired = std::make_shared<std::atomic<bool>>(false);
    // Set true iff the agent REFUSED to raise the prompt (helper too old).
    auto helperTooOld = std::make_shared<std::atomic<bool>>(false);
    // Per-operation retry context, seeded from the generation read at publish
    // (see IdentityReadFlow's identical field for the full rationale).
    auto attempts = std::make_shared<AttemptContext>(m_deps.refusalGenerationAtPublish);
    // Install with a UAF scope guard: the provider captures the per-op phaseSink
    // by reference, but `session` is owned by the CardSessionHolder and outlives
    // this flow (see FlowPrelude::installScopedReadProvider).
    const LibreSCRS::Auth::CredentialProvider provider = FlowPrelude::makeReadCredentialProvider(
        m_deps.cache, m_deps.prompter, m_deps.serializer, m_deps.phaseSink, m_deps.cardKey, m_deps.requester,
        m_deps.artifact, m_deps.token, attempts, prompterFailed, promptCancelled,
        /*providerMarkedWrong=*/{}, /*offerMrzAlternative=*/false,
        /*mrzChoice=*/{}, entryExpired, helperTooOld);
    const auto providerGuard = FlowPrelude::installScopedReadProvider(session, provider);

    if (m_deps.token.isCancelled()) {
        return makeCancelled();
    }
    m_deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Authenticating));
    m_deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Reading));
    // The card view lists the PINs on the same held session: the PINs of the
    // first plugin that lists any, each as the plugin that decides for it
    // publishes it (a plugin whose read throws lists nothing). toCredentialRecord
    // may throw on malformed guidance/length bounds — that is caught below and
    // mapped to an Error result, so a single unrepresentable field fails this op
    // cleanly rather than escaping into the Operation's exception funnel.
    const auto view = m_deps.cardViews.readForPinManagement(session, candidates, provider, m_deps.token);
    auto listing = m_deps.credentials.list(*view);
    if (m_deps.token.isCancelled()) {
        return makeCancelled();
    }
    // A user-dismissed channel prompt (CAN/MRZ) during the list: the plugin's
    // activation aborted and the seam swallowed the throw, so the entries are
    // not a valid listing. Finish Cancelled — never Ok-with-empty-snapshot —
    // and cache nothing (the caching put is on the Ok tail only).
    if (promptCancelled->load(std::memory_order_relaxed)) {
        return makeCancelled();
    }

    // An empty list after a card was removed mid-list cannot be told from a card
    // that advertises no PIN credentials: both are a valid empty snapshot. Only
    // a failed or expired prompt makes an empty list an error.
    if (helperTooOld->load(std::memory_order_relaxed)) {
        // Refused before any window was raised; the remedy is actionable.
        return makeError(ErrorCode::CapabilityMissing, FlowPrelude::kHelperTooOldMsgKey,
                         FlowPrelude::kHelperTooOldMsgFallback);
    }
    if (listing.entries.empty() && prompterFailed->load(std::memory_order_relaxed)) {
        return makeError(ErrorCode::PrompterError, "op.read_failed", "Credential prompt unavailable");
    }
    // Same shape as the line above, and for the same reason: an empty listing
    // after an expired prompt is not a card without credentials.
    if (listing.entries.empty() && entryExpired->load(std::memory_order_relaxed)) {
        return makeError(ErrorCode::EntryExpired, FlowPrelude::kEntryExpiredMsgKey,
                         FlowPrelude::kEntryExpiredMsgFallback);
    }

    CredentialSnapshot snapshot;
    try {
        // Each record is named by its PinId and carries the state of the one
        // key it protects, from the keys the listing plugin describes. Two
        // entries under one PinId are listed and offered for no mutation.
        snapshot.records = toCredentialRecords(listing.entries, listing.keys);
        recordDecisions(snapshot.records, *view);
    } catch (const std::runtime_error&) {
        // A field carried plugin data the wire record cannot represent: an
        // out-of-range length bound (narrowLengthToInt -> std::overflow_error).
        // Fail the whole ListCredentials cleanly rather than letting the throw
        // escape.
        return makeError(ErrorCode::ParseError, "op.read_failed", "Malformed credential metadata");
    }
    // A PIN whose PinId has no name is not listed. The count only: nothing
    // read off the card goes to the log.
    if (snapshot.records.size() < listing.entries.size()) {
        log::warnf("credential list: {} PIN(s) without a name left out",
                   listing.entries.size() - snapshot.records.size());
    }

    // Hand the freshly-read snapshot to the per-card cache, which stamps it with
    // the next monotonic version; carry that version into the returned snapshot so
    // the client's copy matches the cached one (a later mutation the adaptor
    // resolves from this cache addresses the same version). Only a valid list
    // reaches here — error/cancel paths returned above and cache nothing.
    snapshot.version = m_deps.snapshotCache.put(m_deps.cardKey, snapshot);

    return Result{
        .outcome = Outcome::Ok,
        .code = ErrorCode::None,
        .snapshot = std::move(snapshot),
        .candidates = std::move(candidates),
        .msgKey = "op.ok",
        .msgFallback = "Read completed",
    };
}

void recordDecisions(std::vector<CredentialRecord>& records, const CardView& view)
{
    for (auto& record : records) {
        record.listedUnderSecureMessaging = view.underSecureMessagingRules();
        if (const auto pin = view.pin(record.pin)) {
            record.pinPluginId = pin->plugin->pluginId();
        }
        if (record.activationKey) {
            const auto key = std::ranges::find_if(
                view.keys(), [&](const ListedKey& listed) { return listed.record.id == *record.activationKey; });
            if (key != view.keys().end() && key->plugin) {
                record.keyPluginId = key->plugin->pluginId();
            }
        }
    }
}

} // namespace LibreSCRS::Agent::Operations
