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
#include "operations/KeyUsePreparation.h"
#include "operations/LmRawCrypto.h" // eraseDepositedPin
#include "operations/PinMutationSteps.h"
#include "util/KeyIdentityPrefix.h"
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

// What the listing says of the key a request names: the key, and the record
// of the PIN the key is under that lists it (listedRecordOf, the rule every
// dialog about the key reads the listing by). Both null when the listing does
// not know the key, names no PIN for it, or names that PIN twice.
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
    if (listedKey == snapshot->keys.end() || !listedKey->pin) {
        return {};
    }
    const CredentialRecord* record = listedRecordOf(snapshot, *listedKey->pin, key);
    if (record == nullptr) {
        return {};
    }
    return ListedActivation{.key = &*listedKey, .pin = record};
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

        bool underSecureMessaging =
            record.listedUnderSecureMessaging || startsUnderSecureMessaging(*session, opened.candidates);
        // Outside secure messaging the card in the reader is read before the
        // step. A channel the card raises in that read, announced or not,
        // puts the step under its rules all the same.
        std::shared_ptr<const CardView> view;
        if (!underSecureMessaging) {
            // What the listing added to that plugin's view for this key and its
            // PIN is added here the same way, so the activation is judged as
            // the listing offered it.
            view = withSupplements(deps.cardViews.read(session, opened.candidates, provider, deps.token), *session,
                                   deps.token, listed.key->id);
            if (deps.token.isCancelled()) {
                return nonSeamResult(CredentialOutcome::UserCancelled);
            }
            underSecureMessaging = view->underSecureMessagingRules();
        }
        PinStepEnv env{
            .session = *session,
            .credentials = deps.credentials,
            .prompter = deps.prompter,
            .serializer = deps.serializer,
            .phaseSink = deps.phaseSink,
            .cardKey = deps.cardKey,
            .requester = deps.requester,
            .artifact = deps.artifact,
            .token = deps.token,
            .underSecureMessaging = underSecureMessaging,
            .readAgain = [&]() -> std::shared_ptr<const CardView> {
                return deps.cardViews.read(session, opened.candidates, provider, deps.token);
            },
            // The PIN keeps its value: no deposit is stale.
            .forgetDeposit =
                [&](const LibreSCRS::Plugin::PinId& pin) { eraseDepositedPin(opened.candidates, *session, pin); },
            // The activation names its key itself; a step before it is given
            // the key by the preparation.
            .keyLabel = {},
        };

        // The activation goes through the ONE plugin that decides for the key,
        // before the PIN is asked for. Under the rules of secure messaging no
        // list is read again -- the card gets the activation and nothing else
        // -- and that plugin is the one that decided the key in the listing.
        // Otherwise it is the one that decides on the card in the reader now;
        // a key the card no longer offers -- not listed, read apart by two
        // plugins, or with no plugin able to run it -- is activated by none.
        PinStepOutcome step;
        if (underSecureMessaging) {
            auto plugin = candidateNamed(opened.candidates, listed.key->pluginId);
            if (!plugin) {
                return nonSeamResult(CredentialOutcome::Unsupported);
            }
            StepPin pin = stepPinFromListing(record, plugin);
            StepKey key;
            key.record.id = deps.key;
            key.record.label = listed.key->label;
            key.record.protection = LibreSCRS::Plugin::KeyProtection::Pin;
            key.record.pin = record.pin;
            key.record.activatable = listed.key->activatable;
            // No certificate is read here: the listing that decided the key
            // is what offers it.
            key.offered = true;
            key.plugin = std::move(plugin);
            key.label = listed.key->label.empty() ? keyIdentityPrefix(deps.key.bytes) : listed.key->label;
            step = activateKey(env, key, pin);
        } else {
            // The state of the key's PIN first: a step it calls for comes
            // before the activation, and a state no step mends ends it here.
            KeyUsePreparation preparation{KeyUsePreparationDeps{
                .steps = env,
                .resolve = [&key = deps.key](const CardView& v) { return v.resolveByKey(key); },
                .mayManageCredentials = deps.mayManageCredentials,
                .chargeRequest = {},
                .operationActivatesTheKey = true,
                // The activation names its PIN through the step, not a
                // dialog of its own: nothing here reads the listing.
                .listing = {},
            }};
            auto prepared = preparation.prepare(view);
            reachedCard = preparation.reachedCard();
            switch (prepared.end) {
            case KeyUseEnd::Ready:
                break;
            case KeyUseEnd::PinBlocked:
                return nonSeamResult(CredentialOutcome::Blocked);
            case KeyUseEnd::KeyRefused:
            case KeyUseEnd::KeyNotActive:
                return nonSeamResult(CredentialOutcome::Unsupported);
            case KeyUseEnd::RateLimited:
                // Never reached: no charge is wired here, the host charged
                // the request before it started.
                return nonSeamResult(CredentialOutcome::Unsupported);
            case KeyUseEnd::StepFailed:
                return prepared.step;
            case KeyUseEnd::Cancelled:
                return nonSeamResult(CredentialOutcome::UserCancelled);
            case KeyUseEnd::EntryExpired:
                return nonSeamResult(CredentialOutcome::EntryExpired);
            }
            if (prepared.keyActivated) {
                // The step on the PIN activated the key with it.
                return prepared.step;
            }
            view = std::move(prepared.view);
            env.underSecureMessaging = view->underSecureMessagingRules() || session->carriesSecureMessaging();
            const auto key = stepKeyFrom(*view, deps.key);
            if (!key || key->record.protection != LibreSCRS::Plugin::KeyProtection::Pin || !key->record.pin) {
                return nonSeamResult(CredentialOutcome::Unsupported);
            }
            auto pin = stepPinFrom(*view, *key->record.pin);
            if (!pin) {
                return nonSeamResult(CredentialOutcome::Unsupported);
            }
            if (preparation.stepsTaken() > 0 && session->carriesSecureMessaging()) {
                // The step raised the card's channel, and the read is from
                // before it: what it says of the PIN's state and tries no
                // longer holds, and nothing is read under the channel.
                pin->record.state = LibreSCRS::Plugin::PinState::Unknown;
                pin->record.retriesLeft.reset();
                pin->record.retriesMax.reset();
                pin->record.usesLeft.reset();
                pin->record.usesMax.reset();
                pin->record.unblocksLeft.reset();
            }
            step = activateKey(env, *key, *pin);
        }
        reachedCard = reachedCard || step.reachedCard;
        return step.result;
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
