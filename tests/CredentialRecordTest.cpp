// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Wire-record mapping table for the credential lifecycle types: one test per
// mapping rule (enum token tables, the id from the PinId, the listing rule for
// two entries under one PinId, the state of the one key a PIN protects,
// checked length narrowing, guidance key/fallback split, outcome superset)
// plus defaults for the snapshot/result/entry-error types.
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <gtest/gtest.h>
#include <array>
#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using LibreSCRS::LocalizedText;
using LibreSCRS::Agent::CredentialOpResult;
using LibreSCRS::Agent::CredentialOutcome;
using LibreSCRS::Agent::CredentialRecord;
using LibreSCRS::Agent::CredentialSnapshot;
using LibreSCRS::Agent::EntryError;
using LibreSCRS::Agent::toCredentialOutcome;
using LibreSCRS::Agent::toCredentialRecords;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PINResultOutcome;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;

namespace {

PinStatusEntry entryWith(PinKind kind, std::uint8_t reference)
{
    PinStatusEntry e;
    e.label = "Test PIN";
    e.kind = kind;
    e.id = PinId{.reference = reference, .scope = PinScope::Global, .dfPath = {}};
    return e;
}

PinStatusEntry entryNamed(PinId id)
{
    PinStatusEntry e;
    e.label = "Test PIN";
    e.kind = PinKind::SignPin;
    e.id = std::move(id);
    return e;
}

// The record of an entry that has a name and protects no described key.
CredentialRecord toCredentialRecord(const PinStatusEntry& e)
{
    auto record = LibreSCRS::Agent::toCredentialRecord(e, {});
    if (!record) {
        ADD_FAILURE() << "the entry has no name";
        return {};
    }
    return std::move(*record);
}

KeyId keyId(std::uint8_t fill)
{
    KeyId id;
    id.bytes.fill(fill);
    return id;
}

// A key the card describes, protected by @p pin.
KeyData keyUnder(const PinId& pin, std::uint8_t fill)
{
    KeyData key;
    key.id = keyId(fill);
    key.protection = KeyProtection::Pin;
    key.pin = pin;
    return key;
}

// A PIN that offers every mutation, so a test can watch each one being closed.
PinStatusEntry offeringEverything(PinId id)
{
    PinStatusEntry e = entryNamed(std::move(id));
    e.canChange = true;
    e.unblockable = true;
    e.activatable = true;
    return e;
}

} // namespace

// --- enum -> wire string token tables (every member, exhaustively) ----------

TEST(CredentialRecordMap, KindTokens)
{
    EXPECT_EQ(toCredentialRecord(entryWith(PinKind::Unknown, 0x00)).kind, "unknown");
    EXPECT_EQ(toCredentialRecord(entryWith(PinKind::UserPin, 0x00)).kind, "user");
    EXPECT_EQ(toCredentialRecord(entryWith(PinKind::SignPin, 0x00)).kind, "sign");
    EXPECT_EQ(toCredentialRecord(entryWith(PinKind::Puk, 0x00)).kind, "puk");
    EXPECT_EQ(toCredentialRecord(entryWith(PinKind::Can, 0x00)).kind, "can");
}

TEST(CredentialRecordMap, StateTokens)
{
    auto stateToken = [](PinState state) {
        auto e = entryWith(PinKind::UserPin, 0x01);
        e.state = state;
        return toCredentialRecord(e).state;
    };
    EXPECT_EQ(stateToken(PinState::Unknown), "unknown");
    EXPECT_EQ(stateToken(PinState::Transport), "transport");
    EXPECT_EQ(stateToken(PinState::Operational), "operational");
    EXPECT_EQ(stateToken(PinState::NeedsChange), "needsChange");
    EXPECT_EQ(stateToken(PinState::Blocked), "blocked");
}

TEST(CredentialRecordMap, RecoveryTokens)
{
    auto recoveryToken = [](PinRecovery recovery) {
        auto e = entryWith(PinKind::UserPin, 0x01);
        e.recovery = recovery;
        return toCredentialRecord(e).recovery;
    };
    EXPECT_EQ(recoveryToken(PinRecovery::Unknown), "unknown");
    EXPECT_EQ(recoveryToken(PinRecovery::HolderViaPuk), "holderViaPuk");
    EXPECT_EQ(recoveryToken(PinRecovery::IssuerProcess), "issuerProcess");
    EXPECT_EQ(recoveryToken(PinRecovery::None), "none");
}

// --- outcome superset -------------------------------------------------------

TEST(CredentialOutcomeMap, AllNineLmMembersMapToSameNamedMember)
{
    EXPECT_EQ(toCredentialOutcome(PINResultOutcome::Unspecified), CredentialOutcome::Unspecified);
    EXPECT_EQ(toCredentialOutcome(PINResultOutcome::Ok), CredentialOutcome::Ok);
    EXPECT_EQ(toCredentialOutcome(PINResultOutcome::UserCancelled), CredentialOutcome::UserCancelled);
    EXPECT_EQ(toCredentialOutcome(PINResultOutcome::MissingFields), CredentialOutcome::MissingFields);
    EXPECT_EQ(toCredentialOutcome(PINResultOutcome::InvalidPin), CredentialOutcome::InvalidPin);
    EXPECT_EQ(toCredentialOutcome(PINResultOutcome::Blocked), CredentialOutcome::Blocked);
    EXPECT_EQ(toCredentialOutcome(PINResultOutcome::PluginError), CredentialOutcome::PluginError);
    EXPECT_EQ(toCredentialOutcome(PINResultOutcome::Unsupported), CredentialOutcome::Unsupported);
    EXPECT_EQ(toCredentialOutcome(PINResultOutcome::KeyActivationFailed), CredentialOutcome::KeyActivationFailed);
}

TEST(CredentialOutcomeMap, CardRemovedIsAgentAssignedTail)
{
    // CardRemoved sits after the LM range as the agent-assigned transport-loss
    // member; no LM outcome may ever map onto it (the mapping above is the
    // proof for the current nine — this pins the tail position itself).
    EXPECT_EQ(static_cast<int>(CredentialOutcome::CardRemoved),
              static_cast<int>(CredentialOutcome::KeyActivationFailed) + 1);
}

// --- the id is the PIN's name, from its PinId alone --------------------------

TEST(CredentialRecordMap, IdIsTheTextOfThePinId)
{
    EXPECT_EQ(toCredentialRecord(entryNamed({0x92, PinScope::Global, {}})).id, "0x92");
    EXPECT_EQ(toCredentialRecord(entryNamed({0x92, PinScope::Application, {}})).id, "0x92@app");
    EXPECT_EQ(toCredentialRecord(entryNamed({0x92, PinScope::Df, {0x0D, 0xF5}})).id, "0x92@0df5");
    EXPECT_EQ(toCredentialRecord(entryNamed({0xAB, PinScope::Global, {}})).id, "0xab"); // lowercase hex, zero-padded
    EXPECT_EQ(toCredentialRecord(entryNamed({0x04, PinScope::Global, {}})).id, "0x04");
}

// Two plugins may classify one PIN differently; its name must not move with
// the classification.
TEST(CredentialRecordMap, KindIsNotPartOfTheId)
{
    for (const PinKind kind : {PinKind::Unknown, PinKind::UserPin, PinKind::SignPin, PinKind::Puk, PinKind::Can}) {
        EXPECT_EQ(toCredentialRecord(entryWith(kind, 0x92)).id, "0x92") << "kind " << static_cast<int>(kind);
    }
}

TEST(CredentialRecordMap, RecordCarriesThePinIdItWasNamedFrom)
{
    const PinId inDirectory{0x92, PinScope::Df, {0x0D, 0xF5}};
    EXPECT_EQ(toCredentialRecord(entryNamed(inDirectory)).pin, inDirectory);
    const PinId global{0x01, PinScope::Global, {}};
    EXPECT_EQ(toCredentialRecord(entryNamed(global)).pin, global);
}

TEST(CredentialRecordMap, IdIsStableForEqualInputs)
{
    const auto a = toCredentialRecord(entryWith(PinKind::SignPin, 0x92));
    const auto b = toCredentialRecord(entryWith(PinKind::SignPin, 0x92));
    EXPECT_EQ(a.id, b.id);
    EXPECT_EQ(a, b); // whole-record equality: the mapping is pure
}

TEST(CredentialRecordMap, PinWithoutANameIsNoRecord)
{
    EXPECT_FALSE(LibreSCRS::Agent::toCredentialRecord(entryNamed({0x92, PinScope::Df, {}}), {}).has_value());
}

TEST(CredentialRecordList, PinWithoutANameIsLeftOutAndTheRestStay)
{
    const std::vector<PinStatusEntry> entries{
        entryNamed({0x01, PinScope::Global, {}}),
        entryNamed({0x92, PinScope::Df, {}}), // names nothing
        entryNamed({0x92, PinScope::Application, {}}),
    };
    const auto records = toCredentialRecords(entries, {});
    ASSERT_EQ(records.size(), 2u);
    EXPECT_EQ(records[0].id, "0x01");
    EXPECT_EQ(records[1].id, "0x92@app");
}

// Two entries under one PinId: a request addressed to that id could not say
// which one it means, so neither is offered for a mutation. No suffix sets
// them apart.
TEST(CredentialRecordList, TwoEntriesWithTheSamePinIdAreOfferedForNoMutation)
{
    const PinId shared{0x92, PinScope::Application, {}};
    const PinId alone{0x01, PinScope::Global, {}};
    const std::vector<PinStatusEntry> entries{
        offeringEverything(shared),
        offeringEverything(alone),
        offeringEverything(shared),
    };
    const auto records = toCredentialRecords(entries, {});
    ASSERT_EQ(records.size(), 3u) << "both are still listed";
    for (const std::size_t i : {std::size_t{0}, std::size_t{2}}) {
        EXPECT_EQ(records[i].id, "0x92@app") << "index " << i;
        EXPECT_FALSE(records[i].canChange) << "index " << i;
        EXPECT_FALSE(records[i].unblockable) << "index " << i;
        EXPECT_FALSE(records[i].activatable) << "index " << i;
    }
    EXPECT_EQ(records[1].id, "0x01");
    EXPECT_TRUE(records[1].canChange) << "a PIN listed once keeps what it offers";
    EXPECT_TRUE(records[1].unblockable);
    EXPECT_TRUE(records[1].activatable);
}

TEST(CredentialRecordList, SameReferenceUnderTwoScopesIsTwoPinsAndBothStayOffered)
{
    const std::vector<PinStatusEntry> entries{
        offeringEverything({0x92, PinScope::Df, {0x0D, 0xF5}}),
        offeringEverything({0x92, PinScope::Df, {0x0D, 0xF6}}),
        offeringEverything({0x92, PinScope::Application, {}}),
    };
    const auto records = toCredentialRecords(entries, {});
    ASSERT_EQ(records.size(), 3u);
    EXPECT_EQ(records[0].id, "0x92@0df5");
    EXPECT_EQ(records[1].id, "0x92@0df6");
    EXPECT_EQ(records[2].id, "0x92@app");
    for (const auto& record : records) {
        EXPECT_TRUE(record.canChange) << record.id;
        EXPECT_TRUE(record.unblockable) << record.id;
        EXPECT_TRUE(record.activatable) << record.id;
    }
}

TEST(CredentialRecordList, KeyActivationOfADuplicatedPinIsNotOfferedEither)
{
    const PinId shared{0x92, PinScope::Application, {}};
    KeyData key = keyUnder(shared, 0x11);
    key.activationPending = true;
    key.activatable = true;
    PinStatusEntry entry = offeringEverything(shared);
    entry.protects = {key.id};
    const std::vector<PinStatusEntry> entries{entry, entry};
    const std::vector<KeyData> keys{key};

    const auto records = toCredentialRecords(entries, keys);
    ASSERT_EQ(records.size(), 2u);
    for (const auto& record : records) {
        EXPECT_TRUE(record.keyActivationPending) << "the state of the key is still told";
        EXPECT_FALSE(record.keyActivatable);
    }
}

// --- the state of the key a PIN protects ------------------------------------

TEST(CredentialRecordMap, KeyActivationComesFromTheOneKeyThePinProtects)
{
    const PinId pin{0x92, PinScope::Application, {}};
    KeyData key = keyUnder(pin, 0x11);
    key.activationPending = true;
    key.activatable = true;
    key.activationGuidance = LocalizedText{.key = "core.pin.keyActivationIssuerOnly",
                                           .defaultText = "The signing key must be activated by the issuer."};
    PinStatusEntry entry = entryNamed(pin);
    entry.protects = {key.id};
    const std::vector<KeyData> keys{keyUnder({0x01, PinScope::Global, {}}, 0x22), key};

    const auto r = LibreSCRS::Agent::toCredentialRecord(entry, keys);
    ASSERT_TRUE(r.has_value());
    EXPECT_TRUE(r->keyActivationPending);
    EXPECT_TRUE(r->keyActivatable);
    EXPECT_EQ(r->keyActivationGuidanceKey, "core.pin.keyActivationIssuerOnly");
    EXPECT_EQ(r->keyActivationGuidanceFallback, "The signing key must be activated by the issuer.");
    EXPECT_EQ(r->activationKey, key.id) << "the record names the key its activation facts describe";
}

TEST(CredentialRecordMap, KeyActivationFollowsTheKeysOwnFlags)
{
    const PinId pin{0x92, PinScope::Application, {}};
    PinStatusEntry entry = entryNamed(pin);
    entry.protects = {keyId(0x11)};

    KeyData pendingOnly = keyUnder(pin, 0x11);
    pendingOnly.activationPending = true;
    auto r = LibreSCRS::Agent::toCredentialRecord(entry, std::vector<KeyData>{pendingOnly});
    ASSERT_TRUE(r.has_value());
    EXPECT_TRUE(r->keyActivationPending);
    EXPECT_FALSE(r->keyActivatable);

    KeyData active = keyUnder(pin, 0x11);
    r = LibreSCRS::Agent::toCredentialRecord(entry, std::vector<KeyData>{active});
    ASSERT_TRUE(r.has_value());
    EXPECT_FALSE(r->keyActivationPending);
    EXPECT_FALSE(r->keyActivatable);
    EXPECT_EQ(r->activationKey, active.id);
}

// A PIN that protects two keys: which key's state would the record tell? None
// is picked.
TEST(CredentialRecordMap, PinProtectingTwoKeysTellsNoKeyActivation)
{
    const PinId pin{0x92, PinScope::Application, {}};
    KeyData first = keyUnder(pin, 0x11);
    first.activationPending = true;
    first.activatable = true;
    first.activationGuidance = LocalizedText{.key = "k", .defaultText = "t"};
    KeyData second = keyUnder(pin, 0x22);
    PinStatusEntry entry = entryNamed(pin);
    entry.protects = {first.id, second.id};

    for (const auto& keys : {std::vector<KeyData>{first, second}, std::vector<KeyData>{second, first}}) {
        const auto r = LibreSCRS::Agent::toCredentialRecord(entry, keys);
        ASSERT_TRUE(r.has_value());
        EXPECT_FALSE(r->keyActivationPending);
        EXPECT_FALSE(r->keyActivatable);
        EXPECT_FALSE(r->keyActivationGuidanceKey.has_value());
        EXPECT_FALSE(r->keyActivationGuidanceFallback.has_value());
        EXPECT_FALSE(r->activationKey.has_value());
    }
}

TEST(CredentialRecordMap, PinProtectingNoDescribedKeyTellsNoKeyActivation)
{
    const PinId pin{0x92, PinScope::Application, {}};
    KeyData elsewhere = keyUnder({0x01, PinScope::Global, {}}, 0x22);
    elsewhere.activationPending = true;
    elsewhere.activatable = true;

    // The PIN names no key at all.
    auto r = LibreSCRS::Agent::toCredentialRecord(entryNamed(pin), std::vector<KeyData>{elsewhere});
    ASSERT_TRUE(r.has_value());
    EXPECT_FALSE(r->keyActivationPending);
    EXPECT_FALSE(r->keyActivatable);
    EXPECT_FALSE(r->activationKey.has_value());

    // The PIN names a key the card does not describe.
    PinStatusEntry naming = entryNamed(pin);
    naming.protects = {keyId(0x11)};
    r = LibreSCRS::Agent::toCredentialRecord(naming, std::vector<KeyData>{elsewhere});
    ASSERT_TRUE(r.has_value());
    EXPECT_FALSE(r->keyActivationPending);
    EXPECT_FALSE(r->keyActivatable);
    EXPECT_FALSE(r->activationKey.has_value());
}

// --- checked min/max length narrowing ---------------------------------------

TEST(CredentialRecordMap, LengthBoundsNarrowCheckedFromSizeT)
{
    auto e = entryWith(PinKind::UserPin, 0x01);
    e.minLength = std::size_t{4};
    e.maxLength = std::size_t{8};
    const auto r = toCredentialRecord(e);
    EXPECT_EQ(r.minLength, std::optional<int>{4});
    EXPECT_EQ(r.maxLength, std::optional<int>{8});

    // Unknown stays unknown.
    const auto bare = toCredentialRecord(entryWith(PinKind::UserPin, 0x01));
    EXPECT_FALSE(bare.minLength.has_value());
    EXPECT_FALSE(bare.maxLength.has_value());

    // The full int range narrows exactly.
    e.maxLength = static_cast<std::size_t>(std::numeric_limits<int>::max());
    EXPECT_EQ(toCredentialRecord(e).maxLength, std::optional<int>{std::numeric_limits<int>::max()});
}

TEST(CredentialRecordMap, LengthBeyondIntRangeFailsLoudly)
{
    auto e = entryWith(PinKind::UserPin, 0x01);
    e.maxLength = static_cast<std::size_t>(std::numeric_limits<int>::max()) + 1u;
    EXPECT_THROW(static_cast<void>(toCredentialRecord(e)), std::overflow_error);

    auto f = entryWith(PinKind::UserPin, 0x01);
    f.minLength = std::numeric_limits<std::size_t>::max();
    EXPECT_THROW(static_cast<void>(toCredentialRecord(f)), std::overflow_error);
}

// --- guidance split --------------------------------------------------------

TEST(CredentialRecordMap, GuidanceSplitsIntoKeyAndFallbackVerbatim)
{
    auto e = entryWith(PinKind::SignPin, 0x92);
    e.blockedGuidance =
        LocalizedText{.key = "core.pin.blockedContactIssuer", .defaultText = "Contact the issuer to recover this PIN."};
    KeyData key = keyUnder(e.id, 0x11);
    key.activationGuidance = LocalizedText{.key = "core.pin.keyActivationIssuerOnly",
                                           .defaultText = "The signing key must be activated by the issuer."};
    e.protects = {key.id};
    const auto r = LibreSCRS::Agent::toCredentialRecord(e, std::vector<KeyData>{key});
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(r->blockedGuidanceKey, "core.pin.blockedContactIssuer");
    EXPECT_EQ(r->blockedGuidanceFallback, "Contact the issuer to recover this PIN.");
    EXPECT_EQ(r->keyActivationGuidanceKey, "core.pin.keyActivationIssuerOnly");
    EXPECT_EQ(r->keyActivationGuidanceFallback, "The signing key must be activated by the issuer.");
}

TEST(CredentialRecordMap, AbsentGuidanceStaysDisengaged)
{
    const auto r = toCredentialRecord(entryWith(PinKind::SignPin, 0x92));
    EXPECT_FALSE(r.blockedGuidanceKey.has_value());
    EXPECT_FALSE(r.blockedGuidanceFallback.has_value());
    EXPECT_FALSE(r.keyActivationGuidanceKey.has_value());
    EXPECT_FALSE(r.keyActivationGuidanceFallback.has_value());
}

// --- full scalar field carry-over -------------------------------------------

TEST(CredentialRecordMap, FullyPopulatedEntryMapsFieldForField)
{
    PinStatusEntry e;
    e.label = "Signature PIN";
    e.id = PinId{.reference = 0x92, .scope = PinScope::Application, .dfPath = {}};
    e.kind = PinKind::SignPin;
    e.state = PinState::Operational;
    e.retriesLeft = 3;
    e.retriesMax = 5;
    e.usesLeft = 7;
    e.usesMax = 20;
    e.unblocksLeft = 2;
    e.minLength = std::size_t{6};
    e.maxLength = std::size_t{12};
    e.canChange = true;
    e.unblockable = true;
    e.activatable = true;
    e.recovery = PinRecovery::HolderViaPuk;
    KeyData key = keyUnder(e.id, 0x11);
    key.activationPending = true;
    key.activatable = true;
    e.protects = {key.id};

    const auto mapped = LibreSCRS::Agent::toCredentialRecord(e, std::vector<KeyData>{key});
    ASSERT_TRUE(mapped.has_value());
    const auto& r = *mapped;
    EXPECT_EQ(r.id, "0x92@app");
    EXPECT_EQ(r.pin, e.id);
    EXPECT_EQ(r.label, "Signature PIN");
    EXPECT_EQ(r.kind, "sign");
    EXPECT_EQ(r.state, "operational");
    EXPECT_EQ(r.retriesLeft, std::optional<int>{3});
    EXPECT_EQ(r.retriesMax, std::optional<int>{5});
    EXPECT_EQ(r.usesLeft, std::optional<int>{7});
    EXPECT_EQ(r.usesMax, std::optional<int>{20});
    EXPECT_EQ(r.unblocksLeft, std::optional<int>{2});
    EXPECT_EQ(r.minLength, std::optional<int>{6});
    EXPECT_EQ(r.maxLength, std::optional<int>{12});
    EXPECT_TRUE(r.canChange);
    EXPECT_TRUE(r.unblockable);
    EXPECT_TRUE(r.activatable);
    EXPECT_TRUE(r.keyActivationPending);
    EXPECT_TRUE(r.keyActivatable);
    EXPECT_EQ(r.recovery, "holderViaPuk");
}

// --- snapshot / mutation result / entry-error vocabulary --------------------

TEST(CredentialTypes, SnapshotDefaults)
{
    const CredentialSnapshot snapshot;
    EXPECT_TRUE(snapshot.records.empty());
    EXPECT_EQ(snapshot.version, 0u);
}

TEST(CredentialTypes, OpResultDefaults)
{
    const CredentialOpResult result;
    EXPECT_EQ(result.outcome, CredentialOutcome::Unspecified);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_FALSE(result.blocked);
}

TEST(CredentialTypes, EntryErrorVocabularyIsClosed)
{
    // Compile-level pin of the closed five-member vocabulary.
    constexpr std::array vocabulary{EntryError::UnknownVerb, EntryError::UnknownOption, EntryError::UnknownCredential,
                                    EntryError::InvalidCombination, EntryError::AmbiguousCredential};
    EXPECT_EQ(vocabulary.size(), 5u);
}
