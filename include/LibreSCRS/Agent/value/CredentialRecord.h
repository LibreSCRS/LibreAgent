// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/value/PinIdText.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace LibreSCRS::Agent {

// Agent-side outcome vocabulary for credential mutations: LM
// Plugin::PINResultOutcome verbatim (nine members, ending at
// KeyActivationFailed) plus an appended CardRemoved that only the agent
// assigns — the mutation flows map a vanished card (ErrorCode::CardRemoved)
// onto CredentialOutcome::CardRemoved; LM never produces it. On the wire each member crosses as its camelCase
// STRING token: unspecified|ok|userCancelled|missingFields|invalidPin|
// blocked|pluginError|unsupported|keyActivationFailed|cardRemoved|entryExpired.
enum class CredentialOutcome {
    Unspecified,
    Ok,
    UserCancelled,
    MissingFields,
    InvalidPin,
    Blocked,
    PluginError,
    Unsupported,
    KeyActivationFailed,
    CardRemoved, // agent-assigned; never produced by LM
    // The credential window closed because the holder's entry time ran out.
    // Agent-assigned; never produced by LM. Distinct from MissingFields, which
    // says the prompter answered without the fields: here it did not answer at
    // all, and nothing was ever presented to the card.
    EntryExpired,
};

// Wire-facing credential record. Field names ARE the wire keys: the D-Bus
// `a{sv}` keys are the snake_case spellings; the CDDL/socket keys are their
// camelCase transposition.
// Every enum-valued field crosses the wire as one of the camelCase STRING
// tokens listed on its comment; outcome tokens are listed on
// CredentialOutcome. This definition (together with the introspection-XML
// doc comments) is the authoritative wire doc the future CDDL / KDE /
// Swift mirrors derive from.
struct CredentialRecord
{
    std::string id; // the PIN's name on the wire: pinIdText() of `pin`, opaque to clients
    std::string label;
    std::string kind;  // "user"|"sign"|"puk"|"can"|"unknown"
    std::string state; // "unknown"|"transport"|"operational"|"needsChange"|"blocked"
    std::optional<int> retriesLeft, retriesMax, usesLeft, usesMax, unblocksLeft;
    std::optional<int> minLength, maxLength; // CHECKED narrowing from LM's std::optional<std::size_t>
    bool canChange = false, unblockable = false;
    bool activatable = false, keyActivationPending = false, keyActivatable = false;
    std::string recovery; // "unknown"|"holderViaPuk"|"issuerProcess"|"none"
    std::optional<std::string> blockedGuidanceKey, blockedGuidanceFallback;
    std::optional<std::string> keyActivationGuidanceKey, keyActivationGuidanceFallback;
    // AGENT-INTERNAL, never on the wire. What the card plugin calls this PIN:
    // a mutation finds its record by `id` and hands `pin` back to the plugin
    // unchanged; nothing parses `id`.
    LibreSCRS::Plugin::PinId pin;
    // AGENT-INTERNAL, never on the wire. The key the keyActivation* members
    // describe: engaged exactly when this PIN protects ONE key the card
    // describes. With none or several the members stay false/absent, and no
    // key is picked for them.
    std::optional<LibreSCRS::Plugin::KeyId> activationKey;
    // AGENT-INTERNAL, never on the wire. What the listing decided, for a
    // change made under the rules of secure messaging, which reads no list
    // again: the plugin that decided for `pin` and the one that decided for
    // `activationKey` (empty: none), and whether the listing itself ran under
    // those rules.
    std::string pinPluginId;
    std::string keyPluginId;
    bool listedUnderSecureMessaging = false;
    [[nodiscard]] bool operator==(const CredentialRecord&) const = default;
};

// Snapshot the list flow produces and mutation validation consumes.
struct CredentialSnapshot
{
    std::vector<CredentialRecord> records;
    std::uint64_t version = 0; // monotonic; bumped by the credential cache
};

// Closed entry-validation error vocabulary: entry gating produces these and
// toSyncError() (value/SyncErrorTaxonomy.h) names the wire error each one goes
// out as. Extend only together with that mapping. AmbiguousCredential maps to
// the InvalidRequest wire error; entry validation no longer produces it, since
// a PIN is addressed by its PinId and a label is display text.
enum class EntryError { UnknownVerb, UnknownOption, UnknownCredential, InvalidCombination, AmbiguousCredential };

// Uniform result for every credential mutation verb; rides the Result
// channel of the operation that ran the mutation.
struct CredentialOpResult
{
    CredentialOutcome outcome = CredentialOutcome::Unspecified;
    std::optional<int> retriesLeft;
    bool blocked = false;
};

// The mappings below are exhaustive switches with NO default case, so that
// a newly appended LM enum member forces a decision here (the mirror
// guard). The pragma promotes -Wswitch to a hard error in EVERY including
// TU — the guard holds regardless of the including target's warning flags
// (this header is header-only; there is no -Werror lib TU to rely on).
#pragma GCC diagnostic push
#pragma GCC diagnostic error "-Wswitch"

namespace detail {

// Wire tokens for the four LM credential enums (mirror guard: exhaustive,
// no default case — see the pragma above).
[[nodiscard]] inline std::string credentialKindToken(LibreSCRS::Plugin::PinKind kind)
{
    using LibreSCRS::Plugin::PinKind;
    switch (kind) {
    case PinKind::Unknown:
        return "unknown";
    case PinKind::UserPin:
        return "user";
    case PinKind::SignPin:
        return "sign";
    case PinKind::Puk:
        return "puk";
    case PinKind::Can:
        return "can";
    }
    return "unknown";
}

[[nodiscard]] inline std::string credentialStateToken(LibreSCRS::Plugin::PinState state)
{
    using LibreSCRS::Plugin::PinState;
    switch (state) {
    case PinState::Unknown:
        return "unknown";
    case PinState::Transport:
        return "transport";
    case PinState::Operational:
        return "operational";
    case PinState::NeedsChange:
        return "needsChange";
    case PinState::Blocked:
        return "blocked";
    }
    return "unknown";
}

[[nodiscard]] inline std::string recoveryToken(LibreSCRS::Plugin::PinRecovery recovery)
{
    using LibreSCRS::Plugin::PinRecovery;
    switch (recovery) {
    case PinRecovery::Unknown:
        return "unknown";
    case PinRecovery::HolderViaPuk:
        return "holderViaPuk";
    case PinRecovery::IssuerProcess:
        return "issuerProcess";
    case PinRecovery::None:
        return "none";
    }
    return "unknown";
}

// Named, checked narrowing of an LM length bound (std::size_t domain) onto
// the wire's int domain. A bound beyond int range is a plugin contract
// violation — fail loudly instead of silently truncating.
[[nodiscard]] inline std::optional<int> narrowLengthToInt(const std::optional<std::size_t>& length)
{
    if (!length)
        return std::nullopt;
    if (*length > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw std::overflow_error("PinStatusEntry length bound exceeds the wire's int range");
    return static_cast<int>(*length);
}

// Split optional guidance into wire key + fallback by copying
// .key/.defaultText directly.
[[nodiscard]] inline std::pair<std::optional<std::string>, std::optional<std::string>>
splitGuidance(const std::optional<LocalizedText>& guidance)
{
    if (!guidance)
        return {std::nullopt, std::nullopt};
    return {guidance->key, guidance->defaultText};
}

} // namespace detail

// LM outcome -> agent outcome, name for name. Exhaustive switch, no
// default case — a new LM enum member breaks the build here (mirror
// guard #1) and forces the agent-side vocabulary decision.
[[nodiscard]] inline CredentialOutcome toCredentialOutcome(LibreSCRS::Plugin::PINResultOutcome o)
{
    using LibreSCRS::Plugin::PINResultOutcome;
    switch (o) {
    case PINResultOutcome::Unspecified:
        return CredentialOutcome::Unspecified;
    case PINResultOutcome::Ok:
        return CredentialOutcome::Ok;
    case PINResultOutcome::UserCancelled:
        return CredentialOutcome::UserCancelled;
    case PINResultOutcome::MissingFields:
        return CredentialOutcome::MissingFields;
    case PINResultOutcome::InvalidPin:
        return CredentialOutcome::InvalidPin;
    case PINResultOutcome::Blocked:
        return CredentialOutcome::Blocked;
    case PINResultOutcome::PluginError:
        return CredentialOutcome::PluginError;
    case PINResultOutcome::Unsupported:
        return CredentialOutcome::Unsupported;
    case PINResultOutcome::KeyActivationFailed:
        return CredentialOutcome::KeyActivationFailed;
    }
    return CredentialOutcome::Unspecified;
}

#pragma GCC diagnostic pop

// Build a record from one PIN the plugin lists and the keys the SAME plugin
// describes (CardPlugin::readKeys of the plugin whose getPINList gave @p e).
//
// The id is pinIdText(e.id). A PIN whose PinId has no text is not a record:
// std::nullopt, and the caller leaves it out of the listing.
//
// keyActivation* describe the key this PIN protects, and only when that is
// ONE key: of the keys @p e names in `protects`, exactly one is in @p keys.
// With none or several they stay false/absent — no key is picked.
// @throws std::overflow_error on a length bound beyond int range.
[[nodiscard]] inline std::optional<CredentialRecord>
toCredentialRecord(const LibreSCRS::Plugin::PinStatusEntry& e, std::span<const LibreSCRS::Plugin::KeyData> keys)
{
    auto id = pinIdText(e.id);
    if (!id) {
        return std::nullopt;
    }
    CredentialRecord record;
    record.id = std::move(*id);
    record.pin = e.id;
    record.kind = detail::credentialKindToken(e.kind);
    record.label = e.label;
    record.state = detail::credentialStateToken(e.state);
    record.retriesLeft = e.retriesLeft;
    record.retriesMax = e.retriesMax;
    record.usesLeft = e.usesLeft;
    record.usesMax = e.usesMax;
    record.unblocksLeft = e.unblocksLeft;
    record.minLength = detail::narrowLengthToInt(e.minLength);
    record.maxLength = detail::narrowLengthToInt(e.maxLength);
    record.canChange = e.canChange;
    record.unblockable = e.unblockable;
    record.activatable = e.activatable;
    record.recovery = detail::recoveryToken(e.recovery);
    auto [blockedKey, blockedFallback] = detail::splitGuidance(e.blockedGuidance);
    record.blockedGuidanceKey = std::move(blockedKey);
    record.blockedGuidanceFallback = std::move(blockedFallback);

    const LibreSCRS::Plugin::KeyData* protectedKey = nullptr;
    std::size_t protectedKeys = 0;
    for (const auto& key : keys) {
        if (std::ranges::find(e.protects, key.id) != e.protects.end()) {
            protectedKey = &key;
            ++protectedKeys;
        }
    }
    if (protectedKeys == 1) {
        record.activationKey = protectedKey->id;
        record.keyActivationPending = protectedKey->activationPending;
        record.keyActivatable = protectedKey->activatable;
        auto [activationKey, activationFallback] = detail::splitGuidance(protectedKey->activationGuidance);
        record.keyActivationGuidanceKey = std::move(activationKey);
        record.keyActivationGuidanceFallback = std::move(activationFallback);
    }
    return record;
}

// The records of one listing, in list order.
//
// A PIN without a name is left out (toCredentialRecord). Two entries with the
// same PinId are a fault of the listing: a mutation addressed to that id
// could not tell them apart, so NEITHER is offered for one — canChange,
// unblockable, activatable and keyActivatable are false on every member of
// the group. They are still listed, under the one id they share.
// @throws std::overflow_error on a length bound beyond int range.
[[nodiscard]] inline std::vector<CredentialRecord>
toCredentialRecords(std::span<const LibreSCRS::Plugin::PinStatusEntry> entries,
                    std::span<const LibreSCRS::Plugin::KeyData> keys)
{
    std::vector<CredentialRecord> records;
    records.reserve(entries.size());
    for (const auto& entry : entries) {
        if (auto record = toCredentialRecord(entry, keys)) {
            records.push_back(std::move(*record));
        }
    }
    for (auto& record : records) {
        const auto sameName =
            std::ranges::count_if(records, [&](const CredentialRecord& other) { return other.pin == record.pin; });
        if (sameName > 1) {
            record.canChange = false;
            record.unblockable = false;
            record.activatable = false;
            record.keyActivatable = false;
        }
    }
    return records;
}

} // namespace LibreSCRS::Agent
