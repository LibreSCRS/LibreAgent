// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "operations/KeyActivationFlow.h"
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include <LibreSCRS/Agent/operations/CardPluginRouting.h> // CandidateList
#include "operations/CardView.h"
#include "operations/FlowPrelude.h"
#include <LibreSCRS/Agent/operations/OperationBase.h> // OperationPhase enum
#include "operations/SerializingPrompter.h"
#include <LibreSCRS/Plugin/PluginTypes.h> // PINResult
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

namespace LibreSCRS::Agent::Operations {

namespace {

// Result for a path that never reached the seam (capability gate, cancel, open
// failure, or an undelivered prompt): the key was not activated.
CredentialOpResult nonSeamResult(CredentialOutcome outcome)
{
    CredentialOpResult result;
    result.outcome = outcome;
    return result;
}

// What the listing says of the key a request names: the key, and the PIN
// record that protects it. Both null when the listing does not know the key.
struct ListedActivation
{
    const CredentialKey* key = nullptr;
    const CredentialRecord* pin = nullptr;
};

ListedActivation findListed(const std::optional<CredentialSnapshot>& snapshot, const LibreSCRS::Plugin::KeyId& key)
{
    if (!snapshot) {
        return {};
    }
    const auto listedKey = std::ranges::find(snapshot->keys, key, &CredentialKey::id);
    const auto record = std::ranges::find_if(snapshot->records, [&](const CredentialRecord& r) {
        return std::ranges::find(r.protects, key.bytes) != r.protects.end();
    });
    if (listedKey == snapshot->keys.end() || record == snapshot->records.end()) {
        return {};
    }
    return ListedActivation{.key = &*listedKey, .pin = &*record};
}

// Map the LM PINResult onto the wire-facing CredentialOpResult. Every LM
// outcome — including KeyActivationFailed, where VERIFY succeeded but the
// card-side ACTIVATE step failed — is preserved verbatim (its wire ErrorCode
// mapping is not yet implemented). retriesLeft rides the
// payload and describes the PIN that was presented — here the SIGN PIN, the only
// PIN this flow prompts.
CredentialOpResult mapSeamResult(const LibreSCRS::Plugin::PINResult& pin)
{
    CredentialOpResult result;
    result.outcome = toCredentialOutcome(pin.outcome);
    result.retriesLeft = pin.retriesLeft;
    result.blocked = pin.blocked;
    return result;
}

} // namespace

CredentialOpResult runKeyActivation(KeyActivationFlowDeps deps)
{
    // Ground-truth card-reach: set true immediately BEFORE the seam call, so the
    // post-mutation cache-invalidation rule keys off whether the card was actually
    // contacted — NOT off the outcome the seam happened to return. An attempt that
    // reached the card drops this card's snapshot + identity/cert reads (never the
    // secret cache); a capability short-circuit, open failure, or cancel leaves them
    // intact.
    bool reachedCard = false;
    const CredentialOpResult result = [&]() -> CredentialOpResult {
        // Audit the request once. The SIGN-PIN consent prompt below records the
        // requester when it is reached, but the capability short-circuit returns
        // before any prompt, so without this line a not-activatable request would
        // leave no journald trace.
        const ListedActivation listed = findListed(deps.snapshot, deps.key);
        log::infof("signing-key activation requested: requester={} reader=\"{}\" card={} credential={}",
                   deps.requester.empty() ? "unknown" : deps.requester, deps.reader, deps.cardKey,
                   listed.pin != nullptr ? listed.pin->id : std::string{"none"});

        // Capability gate, BEFORE any session or prompt: a key the listing
        // does not know, or says cannot be activated, answers Unsupported
        // without ever raising a PIN dialog (prompt-before-capability is
        // forbidden) and without reading the card.
        if (listed.key == nullptr || !listed.key->activatable) {
            return nonSeamResult(CredentialOutcome::Unsupported);
        }
        const CredentialRecord& record = *listed.pin;

        if (deps.token.isCancelled()) {
            return nonSeamResult(CredentialOutcome::UserCancelled);
        }

        // Open the held (reused) session and install the channel credential provider,
        // shared with the read flows via FlowPrelude: the plugin invokes it on a
        // secure-channel cache miss (CAN-once for PACE cards) inside activateSigningKey.
        // The SIGN PIN is NOT served through this provider — it is prompted below and
        // handed to the seam explicitly (the frozen seam takes it as an argument).
        auto opened = FlowPrelude::openSession(deps.holder, deps.token);
        if (opened.status == FlowPrelude::OpenStatus::Cancelled) {
            return nonSeamResult(CredentialOutcome::UserCancelled);
        }
        if (opened.status != FlowPrelude::OpenStatus::Ok) {
            // No ErrorCode rides a CredentialOpResult; classify the open failure onto
            // the outcome vocabulary via the helper shared with PinChangeFlow.
            return nonSeamResult(FlowPrelude::openFailureOutcome(opened.code));
        }
        auto session = std::move(opened.session);

        // Set true by the provider iff a channel prompt (CAN) fails because the
        // prompter UI broke / was absent; wired for parity with the read flows. On
        // this path a broken channel prompt surfaces as the seam's own failure
        // outcome, so the flag is not separately consumed here.
        auto prompterFailed = std::make_shared<std::atomic<bool>>(false);
        // Per-operation retry context, seeded from the generation read at
        // publish (see IdentityReadFlow's identical field for the full
        // rationale).
        auto attempts = std::make_shared<AttemptContext>(deps.refusalGenerationAtPublish);
        const LibreSCRS::Auth::CredentialProvider provider = FlowPrelude::makeReadCredentialProvider(
            deps.cache, deps.prompter, deps.serializer, deps.phaseSink, deps.cardKey, deps.requester, deps.artifact,
            deps.token, attempts, prompterFailed);
        const auto providerGuard = FlowPrelude::installScopedReadProvider(session, provider);

        if (deps.token.isCancelled()) {
            return nonSeamResult(CredentialOutcome::UserCancelled);
        }

        // The activation goes through the ONE plugin that decides for the key,
        // before the PIN is asked for. Under the rules of secure messaging no
        // list is read again -- the card gets the activation and nothing else
        // -- and that plugin is the one that decided the key in the listing.
        // Otherwise it is the one that decides on the card in the reader now;
        // a key the card no longer offers -- not listed, read apart by two
        // plugins, or with no plugin able to run it -- is activated by none.
        CandidateList decidingPlugin;
        if (record.listedUnderSecureMessaging || startsUnderSecureMessaging(*session, opened.candidates)) {
            auto plugin = candidateNamed(opened.candidates, listed.key->pluginId);
            if (!plugin) {
                return nonSeamResult(CredentialOutcome::Unsupported);
            }
            decidingPlugin.push_back(std::move(plugin));
        } else {
            const auto view = deps.cardViews.read(session, opened.candidates, provider, deps.token);
            if (deps.token.isCancelled()) {
                return nonSeamResult(CredentialOutcome::UserCancelled);
            }
            const auto decided = view->resolveByKey(deps.key);
            if (!decided) {
                return nonSeamResult(CredentialOutcome::Unsupported);
            }
            decidingPlugin.push_back(decided->plugin);
        }

        // Prompt the operational SIGN PIN once, through the single agent-wide prompt
        // slot. It is a consent secret: uncached, prompted every time, and never
        // crosses as an fd — it lives only as a Secure::String within this scope.
        deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
        PromptOptions opts;
        opts.requester = deps.requester;
        opts.artifact = deps.artifact;
        if (const auto mn = record.minLength; mn && *mn > 0) {
            opts.minLength = static_cast<std::uint32_t>(*mn);
        }
        if (const auto mx = record.maxLength; mx && *mx > 0) {
            opts.maxLength = static_cast<std::uint32_t>(*mx);
        }
        SerializingPrompter gated{deps.serializer, deps.prompter, deps.token, deps.cardKey};
        const auto prompt = gated.requestPin(opts);
        if (prompt.status == PromptStatus::Cancelled) {
            return nonSeamResult(CredentialOutcome::UserCancelled);
        }
        if (prompt.status == PromptStatus::Timeout) {
            // The clock closed the window: the holder ran out of time to type.
            // Distinct from MissingFields, which says the prompter answered
            // without the fields -- here it did not answer at all, and nothing
            // was presented to the card.
            return nonSeamResult(CredentialOutcome::EntryExpired);
        }
        if (prompt.status != PromptStatus::Ok || !prompt.secret.has_value()) {
            // The prompter did not deliver the required secret (UI broke / absent).
            // On the agent path the provider IS the prompter, so this is MissingFields.
            return nonSeamResult(CredentialOutcome::MissingFields);
        }

        // SIGN PIN collected: arm the watchdog and verify+activate on the card.
        deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Authenticating));
        reachedCard = true; // ground truth: the card is now being contacted
        const auto pin = deps.credentials.activateSigningKey(*session, decidingPlugin, deps.key, *prompt.secret);
        return mapSeamResult(pin);
    }();

    // Invalidate on card-reach ground truth, not on the outcome classifier: any
    // seam contact (including a mid-op CardRemoved) drops this card's snapshot +
    // identity/cert reads; the CAN/MRZ secret cache is deliberately never touched.
    if (reachedCard) {
        deps.snapshotCache.invalidate(deps.cardKey);
        deps.cardReadCache.invalidate(deps.cardKey);
    }
    return result;
}

} // namespace LibreSCRS::Agent::Operations
