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
#include "operations/LmRawCrypto.h"         // eraseDepositedPin
#include "operations/SerializingPrompter.h" // gate the change modal through the single prompt slot
#include <LibreSCRS/Agent/OperationPhase.h> // OperationPhase
#include <LibreSCRS/Plugin/CardPlugin.h>    // CardCapabilities
#include <LibreSCRS/Plugin/PluginTypes.h>   // PINResult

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

// Map a completed LM PINResult onto the wire result. retriesLeft describes the
// PIN presented (the old PIN for a change); blocked mirrors the card flag.
[[nodiscard]] CredentialOpResult mapPinResult(const LibreSCRS::Plugin::PINResult& lm)
{
    CredentialOpResult r;
    r.outcome = toCredentialOutcome(lm.outcome);
    r.retriesLeft = lm.retriesLeft;
    r.blocked = lm.blocked;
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
    // Ground-truth card-reach: set true immediately BEFORE the seam call, so the
    // post-mutation cache-invalidation rule keys off whether the card was actually
    // contacted — NOT off the outcome the seam happened to return. An attempt that
    // reached the card drops this card's snapshot + identity/cert reads (never the
    // secret cache); an open failure or a prompter-only cancel leaves them intact.
    bool reachedCard = false;
    const CredentialOpResult result = [&]() -> CredentialOpResult {
        const CredentialRecord* record = findRecord(deps.snapshot, request.pinId);
        // Entry validation (validatePinManageRequest) runs first and rejects an
        // unknown/absent record, so a live Operation only ever runs for a resolvable
        // record. Fail closed if that invariant is somehow violated.
        if (record == nullptr) {
            return resultWith(CredentialOutcome::Unspecified);
        }

        // Capability gate, BEFORE any session or prompt (prompt-before-capability
        // is forbidden — mirroring KeyActivationFlow's keyActivatable gate). The
        // addressed record's OWN capability flags decide, not the verb string: a
        // record the card cannot unblock / activate / change answers Unsupported
        // without ever raising a dialog.
        if (request.verb == kVerbUnblock && !record->unblockable) {
            return resultWith(CredentialOutcome::Unsupported);
        }
        if (request.verb == kVerbActivatePin && !record->activatable) {
            return resultWith(CredentialOutcome::Unsupported);
        }
        if (request.verb == kVerbChange && !record->canChange) {
            return resultWith(CredentialOutcome::Unsupported);
        }

        // Only `change` is wired today. A capable unblock/activate_pin record
        // has no prompter kind or seam entry point yet — driving the LM unblock/
        // activate entry points with empty secrets could burn PUK budget against a
        // future plugin — so those verbs answer Unsupported WITHOUT prompting until
        // the real collection path is added. (`change` on a canChange
        // record falls through to the prompt + seam below.)
        if (request.verb != kVerbChange) {
            return resultWith(CredentialOutcome::Unsupported);
        }

        // --- verb == "change" --------------------------------------------------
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

        // Install the read credential provider so the plugin's changePIN can
        // self-activate the secure channel (CAN on a PACE card) on a cache miss.
        // The PIN pair itself is NOT sourced through this provider — it is prompted
        // below and passed as arguments. The scope guard resets the provider to a
        // no-op on exit (the session outlives this flow; see FlowPrelude).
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

        // The change goes through the ONE plugin that decides for this PIN,
        // before anyone is asked for a secret. Under the rules of secure
        // messaging no list is read again -- the card gets the change and
        // nothing else -- and that plugin is the one that decided the record
        // in the listing. Otherwise it is the one that decides on the card in
        // the reader now; a PIN that plugin set no longer lists, lists twice
        // or reads apart from another is offered for no change.
        CandidateList decidingPlugin;
        if (record->listedUnderSecureMessaging || startsUnderSecureMessaging(*session, opened.candidates)) {
            auto plugin = candidateNamed(opened.candidates, record->pinPluginId);
            if (!plugin || !record->canChange) {
                return resultWith(CredentialOutcome::Unsupported);
            }
            decidingPlugin.push_back(std::move(plugin));
        } else {
            const auto view = deps.cardViews.readForPinManagement(session, opened.candidates, provider, deps.token);
            if (deps.token.isCancelled()) {
                return resultWith(CredentialOutcome::UserCancelled);
            }
            const auto decided = view->pin(record->pin);
            if (!decided || !decided->record.canChange) {
                return resultWith(CredentialOutcome::Unsupported);
            }
            decidingPlugin.push_back(decided->plugin);
        }

        // Collect the current + new PIN in one modal. The confirm re-entry never
        // leaves the prompter; both secrets return as independently-cleansed
        // Secure::Strings (never an fd here). The record's length bounds size the
        // fields; its label names the PIN role. The prompt is routed through the
        // agent-wide gate (a gated SerializingPrompter, mirroring KeyActivationFlow)
        // so the change modal holds the single live-prompt slot and can never stack
        // on top of another reader's concurrent PIN/CAN dialog.
        deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
        PromptOptions opts;
        opts.requester = deps.requester;
        opts.artifact = deps.artifact;
        // Title stays EMPTY: the prompter renders its own localized action
        // title ("Change PIN"). What the change acts on rides the dedicated
        // display labels — the PIN role from the addressed record, the card/
        // token identity from the flow's reader name.
        opts.cardLabel = deps.reader;
        opts.pinLabel = record->label;
        if (record->minLength) {
            opts.minLength = static_cast<std::uint32_t>(*record->minLength);
        }
        if (record->maxLength) {
            opts.maxLength = static_cast<std::uint32_t>(*record->maxLength);
        }
        SerializingPrompter gated{deps.serializer, deps.prompter, deps.token, deps.cardKey};
        const auto prompt = gated.requestPinChange(opts);
        if (prompt.status == PromptStatus::Cancelled) {
            // A genuine user dismissal: do NOT touch the card. No card interaction
            // happened, so no retry counter is at risk.
            return resultWith(CredentialOutcome::UserCancelled);
        }
        if (prompt.status == PromptStatus::Timeout) {
            // The clock closed the window. Still no card contact, so no retry
            // counter moved -- and the holder is told the clock did it rather
            // than that the prompter broke.
            return resultWith(CredentialOutcome::EntryExpired);
        }
        if (prompt.status != PromptStatus::Ok || !prompt.current || !prompt.newPin) {
            // The prompter did not deliver the required secrets (UI broke / absent
            // on the bus, or the reply decoded without both secrets). On the agent
            // path the provider IS the prompter, so this is MissingFields — mapped
            // to ErrorCode::PrompterError on the wire (KeyActivationFlow's exact
            // vocabulary); Cancelled is reserved for a real user cancel. Still no
            // card contact.
            return resultWith(CredentialOutcome::MissingFields);
        }

        // Drive the seam. The record's PinId names the exact PIN (the one the
        // plugin published for it — no silent fallback). The LM PINResult maps straight onto the
        // uniform mutation result, retriesLeft describing the presented (old) PIN.
        deps.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Authenticating));
        reachedCard = true; // ground truth: the card is now being contacted
        const auto lmResult =
            deps.credentialManager.changePIN(*session, decidingPlugin, record->pin, *prompt.current, *prompt.newPin);
        if (lmResult.outcome == LibreSCRS::Plugin::PINResultOutcome::Ok) {
            // A value a plugin keeps deposited for this PIN on this session is
            // now the old one; presented again it would cost a retry per
            // operation. Erase it in every candidate (only this PIN; other
            // PINs and the CAN stay) so the next signature asks for the new one.
            eraseDepositedPin(opened.candidates, *session, record->pin);
        }
        return mapPinResult(lmResult);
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
