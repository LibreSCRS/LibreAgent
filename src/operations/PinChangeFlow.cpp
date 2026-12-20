// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include <LibreSCRS/Agent/operations/PinChangeFlow.h>
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include <LibreSCRS/Agent/operations/CardPluginRouting.h> // CandidateList
#include "operations/CardView.h"
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include "operations/FlowPrelude.h"
#include "operations/LmRawCrypto.h" // eraseDepositedPin
#include "operations/PinMutationSteps.h"
#include <LibreSCRS/Plugin/CardPlugin.h>  // CardCapabilities
#include <LibreSCRS/Plugin/PluginTypes.h> // PINResult

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <memory>
#include <string_view>
#include <utility>

namespace LibreSCRS::Agent::Operations {

namespace {

constexpr std::string_view kVerbChange = "change";
constexpr std::string_view kVerbUnblock = "unblock";
constexpr std::string_view kVerbActivatePin = "activate_pin";

[[nodiscard]] bool isKnownVerb(std::string_view verb) noexcept
{
    return verb == kVerbChange || verb == kVerbUnblock || verb == kVerbActivatePin;
}

// Resolve the addressed record from the latest snapshot; nullptr if the snapshot
// is absent or carries no record with this id.
[[nodiscard]] const CredentialRecord* findRecord(const CredentialSnapshot* snapshot, const std::string& pinId)
{
    if (snapshot == nullptr) {
        return nullptr;
    }
    for (const auto& record : snapshot->records) {
        if (record.id == pinId) {
            return &record;
        }
    }
    return nullptr;
}

[[nodiscard]] CredentialOpResult resultWith(CredentialOutcome outcome)
{
    CredentialOpResult r;
    r.outcome = outcome;
    return r;
}

} // namespace

std::expected<void, EntryError> validatePinManageRequest(const PinManageRequest& r, const CredentialSnapshot* snapshot)
{
    if (!isKnownVerb(r.verb)) {
        return std::unexpected(EntryError::UnknownVerb);
    }
    // `activateKey` only carries meaning for the "activate_pin" verb, and a
    // key identity is 32 bytes.
    if (r.activateKey && r.verb != kVerbActivatePin) {
        return std::unexpected(EntryError::InvalidCombination);
    }
    std::optional<KeyIdentityBytes> activateKey;
    if (r.activateKey) {
        activateKey = keyIdentityFrom(*r.activateKey);
        if (!activateKey) {
            return std::unexpected(EntryError::InvalidCombination);
        }
    }
    // Mutations address a record by an id minted by a prior ListCredentials. A
    // client that never listed (null snapshot) or names an unknown id is
    // rejected here rather than triggering an implicit list — an implicit list
    // could prompt for CAN inside a call the user never framed as a read.
    const CredentialRecord* record = findRecord(snapshot, r.pinId);
    if (record == nullptr) {
        return std::unexpected(EntryError::UnknownCredential);
    }
    // The key to activate is one the addressed PIN protects in that listing.
    if (activateKey && std::ranges::find(record->protects, *activateKey) == record->protects.end()) {
        return std::unexpected(EntryError::InvalidCombination);
    }
    // The card is addressed by the record's PinId, never by its label: two
    // PINs that share a label are two records under two ids, and each is
    // reachable. Two records under ONE id are a fault of the listing, which
    // already offers neither for a mutation (toCredentialRecords).
    return {};
}

CredentialOpResult runPinManage(PinManageFlowDeps& deps, const PinManageRequest& request)
{
    // Ground-truth card-reach: the step says whether a call reached the
    // plugin, so the post-mutation cache-invalidation rule keys off whether
    // the card was actually contacted -- NOT off the outcome the seam
    // happened to return. An attempt that reached the card drops this card's
    // snapshot + identity/cert reads (never the secret cache); an open
    // failure or a prompter-only cancel leaves them intact.
    bool reachedCard = false;
    const CredentialOpResult result = [&]() -> CredentialOpResult {
        const CredentialRecord* record = findRecord(deps.snapshot, request.pinId);
        // Entry validation (validatePinManageRequest) runs first and rejects an
        // unknown/absent record, so a live Operation only ever runs for a resolvable
        // record. Fail closed if that invariant is somehow violated.
        if (record == nullptr) {
            return resultWith(CredentialOutcome::Unspecified);
        }

        // Capability gate, BEFORE any session or prompt. The addressed record's
        // OWN capability flags decide, not the verb string: a record the card
        // cannot unblock / activate / change answers Unsupported without ever
        // raising a dialog. A key to activate with the PIN must be one the
        // listing offered for activation.
        if (request.verb == kVerbUnblock && !record->unblockable) {
            return resultWith(CredentialOutcome::Unsupported);
        }
        if (request.verb == kVerbActivatePin && !record->activatable) {
            return resultWith(CredentialOutcome::Unsupported);
        }
        if (request.verb == kVerbChange && !record->canChange) {
            return resultWith(CredentialOutcome::Unsupported);
        }
        // A record listed under secure messaging names a PIN whose state the
        // agent never read; a step that needs one is not taken, and the card
        // is not even opened for it.
        if (record->listedUnderSecureMessaging && request.verb != kVerbChange) {
            return resultWith(CredentialOutcome::Unsupported);
        }
        std::optional<LibreSCRS::Plugin::KeyId> activateKey;
        if (request.activateKey) {
            const auto identity = keyIdentityFrom(*request.activateKey);
            if (!identity || deps.snapshot == nullptr) {
                return resultWith(CredentialOutcome::Unspecified);
            }
            const auto listed =
                std::ranges::find(deps.snapshot->keys, *identity, [](const CredentialKey& k) { return k.id.bytes; });
            if (listed == deps.snapshot->keys.end() || !listed->activatable) {
                return resultWith(CredentialOutcome::Unsupported);
            }
            activateKey = listed->id;
        }

        // Acquire the held session first (mirrors the sibling read flows). The
        // ListCredentials the client had to run already established and cached the
        // PACE channel, so this reuses it. A card removed since then surfaces as an
        // open failure -> CardRemoved, before any secret is collected.
        auto opened = FlowPrelude::openSession(deps.holder, deps.token);
        if (opened.status == FlowPrelude::OpenStatus::Cancelled) {
            return resultWith(CredentialOutcome::UserCancelled);
        }
        if (opened.status != FlowPrelude::OpenStatus::Ok) {
            return resultWith(FlowPrelude::openFailureOutcome(opened.code));
        }
        auto session = std::move(opened.session);

        // Install the read credential provider so the plugin can self-activate
        // the secure channel (CAN on a PACE card) on a cache miss. The PINs
        // themselves are NOT sourced through this provider -- the step prompts
        // for them and passes them as arguments. The scope guard resets the
        // provider to a no-op on exit (the session outlives this flow).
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
            return resultWith(CredentialOutcome::UserCancelled);
        }

        bool underSecureMessaging =
            record->listedUnderSecureMessaging || startsUnderSecureMessaging(*session, opened.candidates);
        // Outside secure messaging the plugin that decides on the card in the
        // reader now is read before the step. A channel the card raises in
        // that read, announced or not, puts the step under its rules all the
        // same.
        std::shared_ptr<const CardView> view;
        if (!underSecureMessaging) {
            // What the listing added to that plugin's view for this PIN and its
            // keys is added here the same way, so the step is judged as the
            // listing offered it; another PIN's step reads nothing.
            view =
                withSupplements(deps.cardViews.readForPinManagement(session, opened.candidates, provider, deps.token),
                                *session, deps.token, record->pin);
            if (deps.token.isCancelled()) {
                return resultWith(CredentialOutcome::UserCancelled);
            }
            underSecureMessaging = view->underSecureMessagingRules();
        }
        PinStepEnv env{
            .session = *session,
            .credentials = deps.credentialManager,
            .prompter = deps.prompter,
            .serializer = deps.serializer,
            .phaseSink = deps.phaseSink,
            .cardKey = deps.cardKey,
            .requester = deps.requester,
            .artifact = deps.artifact,
            .token = deps.token,
            .underSecureMessaging = underSecureMessaging,
            .readAgain = [&]() -> std::shared_ptr<const CardView> {
                return deps.cardViews.readForPinManagement(session, opened.candidates, provider, deps.token);
            },
            // A value a plugin keeps deposited for the PIN on this session is
            // now stale; presented again it would cost a retry per operation.
            // Every candidate forgets it (only this PIN; other PINs and the
            // CAN stay).
            .forgetDeposit =
                [&](const LibreSCRS::Plugin::PinId& pin) { eraseDepositedPin(opened.candidates, *session, pin); },
            // A step the client asks for is for no key of an operation.
            .keyLabel = {},
        };

        PinStepOutcome step;
        if (underSecureMessaging) {
            // Under the rules of secure messaging no list is read again -- the
            // card gets the step and nothing else -- and the plugin is the one
            // that decided the record in the listing. A step that is taken
            // only on a state read in the same session is not taken: none is
            // read under these rules.
            if (request.verb != kVerbChange) {
                return resultWith(CredentialOutcome::Unsupported);
            }
            auto plugin = candidateNamed(opened.candidates, record->pinPluginId);
            if (!plugin) {
                return resultWith(CredentialOutcome::Unsupported);
            }
            step = changePin(env, stepPinFromListing(*record, std::move(plugin)));
        } else {
            // A PIN that the card's view no longer lists, or lists twice, is
            // offered for no step.
            const auto pin = stepPinFrom(*view, record->pin);
            if (!pin) {
                return resultWith(CredentialOutcome::Unsupported);
            }
            if (request.verb == kVerbChange) {
                step = changePin(env, *pin);
            } else if (request.verb == kVerbUnblock) {
                std::optional<StepPin> puk;
                if (pin->record.unblockedBy) {
                    puk = stepPinFrom(*view, *pin->record.unblockedBy);
                }
                step = unblockPin(env, *pin, puk);
            } else if (activateKey) {
                step = activatePin(env, *pin, stepKeyFrom(*view, *activateKey), /*activate=*/true);
            } else {
                // A key the PIN protects that waits for activation and stays
                // inactive: the dialog says so.
                std::optional<StepKey> pending;
                for (const auto& keyId : pin->record.protects) {
                    auto key = stepKeyFrom(*view, keyId);
                    if (key && key->record.activationPending) {
                        pending = std::move(key);
                        break;
                    }
                }
                step = activatePin(env, *pin, pending, /*activate=*/false);
            }
        }
        reachedCard = step.reachedCard;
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
