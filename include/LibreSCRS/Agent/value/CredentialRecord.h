// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/KeyIdentity.h> // KeyIdentityBytes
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
    bool canChange = false;
    // The holder can unblock the PIN now (unblockOffered). Narrower than the
    // plugin's PinStatusEntry::unblockable, which says a way exists.
    bool unblockable = false;
    // The PIN can be activated and at least one key it protects is on offer
    // (activatableOnListing).
    bool activatable = false;
    std::string recovery; // "unknown"|"holderViaPuk"|"issuerProcess"|"none"
    // The keys of the listing this PIN protects, by identity, in the order
    // the plugin names them.
    std::vector<KeyIdentityBytes> protects;
    // The id of the PIN that unblocks this one; engaged iff unblockable.
    std::optional<std::string> unblockedBy;
    std::optional<std::string> blockedGuidanceKey, blockedGuidanceFallback;
    // AGENT-INTERNAL, never on the wire. What the card plugin calls this PIN:
    // a mutation finds its record by `id` and hands `pin` back to the plugin
    // unchanged; nothing parses `id`.
    LibreSCRS::Plugin::PinId pin;
    [[nodiscard]] bool operator==(const CredentialRecord&) const = default;
};

// AGENT-INTERNAL, never on the wire. What a listing decided for one key the
// card describes, for an activation of it.
struct CredentialKey
{
    LibreSCRS::Plugin::KeyId id;
    // The key can be activated and is on offer (activatableOnListing).
    bool activatable = false;
    // The PIN the key is under, as its record names it; none for a key
    // without one. Of the PIN records that list the key, the activation
    // takes this PIN's.
    std::optional<LibreSCRS::Plugin::PinId> pin = {};
    [[nodiscard]] bool operator==(const CredentialKey&) const = default;
};

// Snapshot the list flow produces and mutation validation consumes.
struct CredentialSnapshot
{
    std::vector<CredentialRecord> records;
    // The keys the same listing described, in the card's order.
    std::vector<CredentialKey> keys;
    std::uint64_t version = 0; // monotonic; bumped by the credential cache
};

// One key a listing describes: the key record, and whether a certificate
// of the listing offers it.
struct ListingKey
{
    LibreSCRS::Plugin::KeyData record;
    bool offered = false;
    [[nodiscard]] bool operator==(const ListingKey&) const = default;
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
    // The PIN's cred-state token once the operation is over, when known.
    std::optional<std::string> pinStateAfter;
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

// Whether a listing offers an activation: the plugin says it can run it
// (@p lmActivatable) and at least one of @p keysConcerned is a key of the
// listing on offer. The ONE rule for a PIN record (its protected keys), a key
// record (the key itself) and a snapshot's CredentialKey.
[[nodiscard]] inline bool activatableOnListing(bool lmActivatable,
                                               std::span<const LibreSCRS::Plugin::KeyId> keysConcerned,
                                               std::span<const ListingKey> keys)
{
    if (!lmActivatable) {
        return false;
    }
    return std::ranges::any_of(keysConcerned, [&](const LibreSCRS::Plugin::KeyId& wanted) {
        return std::ranges::any_of(keys, [&](const ListingKey& key) { return key.offered && key.record.id == wanted; });
    });
}

// Whether the unblocking code @p puk can still be presented: it is not blocked
// and has a use left, as far as the card says.
[[nodiscard]] inline bool unblockingCodeUsable(const LibreSCRS::Plugin::PinStatusEntry& puk)
{
    return puk.state != LibreSCRS::Plugin::PinState::Blocked && !(puk.usesLeft && *puk.usesLeft <= 0);
}

// Whether the holder can unblock @p pin now with @p puk, the PIN of the same
// card its record names for that (null: not listed, or not once): the PIN is
// blocked, the holder recovers it with that code in a way the card says, and
// the code has a name and can still be presented. The ONE rule for what a
// listing offers, for the step, and for the step before a key is used.
[[nodiscard]] inline bool unblockOffered(const LibreSCRS::Plugin::PinStatusEntry& pin,
                                         const LibreSCRS::Plugin::PinStatusEntry* puk)
{
    using LibreSCRS::Plugin::PinState;
    if (pin.state != PinState::Blocked || !pin.unblockable || !pin.unblockedBy ||
        pin.recovery != LibreSCRS::Plugin::PinRecovery::HolderViaPuk ||
        pin.unblockStyle == LibreSCRS::Plugin::UnblockStyle::Unknown) {
        return false;
    }
    return puk != nullptr && puk->id == *pin.unblockedBy && pinIdText(puk->id).has_value() &&
           unblockingCodeUsable(*puk);
}

// Build a record from one PIN the plugin lists, the keys of the same listing
// and the PIN of that listing that unblocks this one (null: none).
//
// The id is pinIdText(e.id). A PIN whose PinId has no text is not a record:
// std::nullopt, and the caller leaves it out of the listing.
//
// protects: the keys @p e names that are keys of @p keys. activatable follows
// activatableOnListing over them. unblockable follows unblockOffered, and
// unblockedBy names @p puk when it holds.
// @throws std::overflow_error on a length bound beyond int range.
[[nodiscard]] inline std::optional<CredentialRecord> toCredentialRecord(const LibreSCRS::Plugin::PinStatusEntry& e,
                                                                        std::span<const ListingKey> keys,
                                                                        const LibreSCRS::Plugin::PinStatusEntry* puk)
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
    record.unblockable = unblockOffered(e, puk);
    if (record.unblockable) {
        record.unblockedBy = pinIdText(puk->id);
    }
    record.recovery = detail::recoveryToken(e.recovery);
    auto [blockedKey, blockedFallback] = detail::splitGuidance(e.blockedGuidance);
    record.blockedGuidanceKey = std::move(blockedKey);
    record.blockedGuidanceFallback = std::move(blockedFallback);
    for (const auto& protectedKey : e.protects) {
        const bool listed =
            std::ranges::any_of(keys, [&](const ListingKey& key) { return key.record.id == protectedKey; });
        if (listed && std::ranges::find(record.protects, protectedKey.bytes) == record.protects.end()) {
            record.protects.push_back(protectedKey.bytes);
        }
    }
    record.activatable = activatableOnListing(e.activatable, e.protects, keys);
    return record;
}

// The records of one listing, in list order.
//
// A PIN without a name is left out (toCredentialRecord). Two entries with the
// same PinId are a fault of the listing: a mutation addressed to that id
// could not tell them apart, so NEITHER is offered for one — canChange,
// unblockable and activatable are false and unblockedBy absent on every
// member of the group. They are still listed, under the one id they share.
// @throws std::overflow_error on a length bound beyond int range.
[[nodiscard]] inline std::vector<CredentialRecord>
toCredentialRecords(std::span<const LibreSCRS::Plugin::PinStatusEntry> entries, std::span<const ListingKey> keys)
{
    std::vector<CredentialRecord> records;
    records.reserve(entries.size());
    // The PIN @p id names, when it is listed exactly once.
    const auto listedOnce = [&](const std::optional<LibreSCRS::Plugin::PinId>& id) {
        const LibreSCRS::Plugin::PinStatusEntry* found = nullptr;
        for (const auto& entry : entries) {
            if (id && entry.id == *id) {
                if (found != nullptr) {
                    return static_cast<const LibreSCRS::Plugin::PinStatusEntry*>(nullptr);
                }
                found = &entry;
            }
        }
        return found;
    };
    for (const auto& entry : entries) {
        if (auto record = toCredentialRecord(entry, keys, listedOnce(entry.unblockedBy))) {
            records.push_back(std::move(*record));
        }
    }
    for (auto& record : records) {
        const auto sameName =
            std::ranges::count_if(records, [&](const CredentialRecord& other) { return other.pin == record.pin; });
        if (sameName > 1) {
            record.canChange = false;
            record.unblockable = false;
            record.unblockedBy.reset();
            record.activatable = false;
        }
    }
    return records;
}

// What a listing decided for each of its keys, in the card's order: the
// key's activatable follows activatableOnListing over the key itself.
[[nodiscard]] inline std::vector<CredentialKey> toCredentialKeys(std::span<const ListingKey> keys)
{
    std::vector<CredentialKey> out;
    out.reserve(keys.size());
    for (const auto& key : keys) {
        out.push_back(CredentialKey{
            .id = key.record.id,
            .activatable =
                activatableOnListing(key.record.activatable, std::span{&key.record.id, std::size_t{1}}, keys),
            .pin = key.record.pin,
        });
    }
    return out;
}

} // namespace LibreSCRS::Agent
