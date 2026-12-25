// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Wire-record mapping table for the credential lifecycle types: one test per
// mapping rule (enum token tables, the id from the PinId, the listing rule for
// two entries under one PinId, the keys a PIN protects and the PIN that
// unblocks it,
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
#include <span>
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
using LibreSCRS::Agent::KeyIdentityBytes;
using LibreSCRS::Agent::ListingKey;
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
using LibreSCRS::Plugin::UnblockStyle;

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
    auto record = LibreSCRS::Agent::toCredentialRecord(e, {}, nullptr);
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

// A key of the listing, on offer or not.
ListingKey listed(KeyData key, bool offered = true)
{
    return ListingKey{.record = std::move(key), .offered = offered};
}

// The PUK that unblocks the PINs below, and the key they protect.
const PinId kPuk{0x81, PinScope::Global, {}};
constexpr std::uint8_t kProtectedFill = 0x77;

// A PIN that offers every mutation -- including an unblock by a PUK the wire
// can name, and an activation of a key on offer -- so a test can watch each
// one being closed. Pass offeredKeys() as the listing's keys.
PinStatusEntry offeringEverything(PinId id)
{
    PinStatusEntry e = entryNamed(std::move(id));
    e.state = PinState::Blocked;
    e.recovery = PinRecovery::HolderViaPuk;
    e.unblockStyle = UnblockStyle::ResetOnly;
    e.canChange = true;
    e.unblockable = true;
    e.unblockedBy = kPuk;
    e.activatable = true;
    e.protects = {keyId(kProtectedFill)};
    return e;
}

// A blocked PIN the holder can unblock now, and the PUK that does it.
PinStatusEntry blockedPin()
{
    PinStatusEntry e = entryNamed({0x92, PinScope::Application, {}});
    e.state = PinState::Blocked;
    e.recovery = PinRecovery::HolderViaPuk;
    e.unblockStyle = UnblockStyle::ResetOnly;
    e.unblockable = true;
    e.unblockedBy = kPuk;
    return e;
}

PinStatusEntry usablePuk()
{
    PinStatusEntry e = entryNamed(kPuk);
    e.kind = PinKind::Puk;
    e.state = PinState::Operational;
    e.usesLeft = 3;
    return e;
}

// The record of the first of @p entries, listed together.
CredentialRecord firstOf(const std::vector<PinStatusEntry>& entries)
{
    return toCredentialRecords(entries, {}).at(0);
}

std::vector<ListingKey> offeredKeys()
{
    return {listed(keyUnder({0x92, PinScope::Application, {}}, kProtectedFill))};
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
    EXPECT_FALSE(LibreSCRS::Agent::toCredentialRecord(entryNamed({0x92, PinScope::Df, {}}), {}, nullptr).has_value());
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
        usablePuk(),
    };
    const auto records = toCredentialRecords(entries, offeredKeys());
    ASSERT_EQ(records.size(), 4u) << "both are still listed";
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
        usablePuk(),
    };
    const auto records = toCredentialRecords(entries, offeredKeys());
    ASSERT_EQ(records.size(), 4u);
    EXPECT_EQ(records[0].id, "0x92@0df5");
    EXPECT_EQ(records[1].id, "0x92@0df6");
    EXPECT_EQ(records[2].id, "0x92@app");
    for (const auto& record : std::span{records}.first(3)) {
        EXPECT_TRUE(record.canChange) << record.id;
        EXPECT_TRUE(record.unblockable) << record.id;
        EXPECT_TRUE(record.activatable) << record.id;
    }
}

TEST(CredentialRecordList, DuplicatedPinIsNotUnblockableByAnyPin)
{
    const PinId shared{0x92, PinScope::Application, {}};
    const PinStatusEntry entry = offeringEverything(shared);
    const std::vector<PinStatusEntry> entries{entry, entry};

    const auto records = toCredentialRecords(entries, offeredKeys());
    ASSERT_EQ(records.size(), 2u);
    for (const auto& record : records) {
        EXPECT_FALSE(record.unblockable);
        EXPECT_FALSE(record.unblockedBy.has_value()) << "unblockedBy is present iff unblockable";
        EXPECT_FALSE(record.activatable);
        EXPECT_EQ(record.protects.size(), 1u) << "which keys it protects is still told";
    }
}

// --- the keys a PIN protects, and the PIN that unblocks it ------------------

TEST(CredentialRecordMap, ProtectsNamesTheListedKeysByIdentityInThePluginsOrder)
{
    const PinId pin{0x92, PinScope::Application, {}};
    PinStatusEntry entry = entryNamed(pin);
    entry.protects = {keyId(0x22), keyId(0x11), keyId(0x33), keyId(0x22)};
    const std::vector<ListingKey> keys{listed(keyUnder(pin, 0x11)), listed(keyUnder(pin, 0x22), /*offered=*/false)};

    const auto r = LibreSCRS::Agent::toCredentialRecord(entry, keys, nullptr);
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(r->protects, (std::vector<KeyIdentityBytes>{keyId(0x22).bytes, keyId(0x11).bytes}))
        << "a key the listing does not describe is left out, a repeat is named once, and a key not on offer "
           "is still one the PIN protects";
}

TEST(CredentialRecordMap, ActivatableNeedsThePluginAndAProtectedKeyOnOffer)
{
    const PinId pin{0x92, PinScope::Application, {}};
    PinStatusEntry entry = entryNamed(pin);
    entry.protects = {keyId(0x11)};

    const auto activatable = [&](bool lmActivatable, std::vector<ListingKey> keys) {
        PinStatusEntry e = entry;
        e.activatable = lmActivatable;
        const auto r = LibreSCRS::Agent::toCredentialRecord(e, keys, nullptr);
        EXPECT_TRUE(r.has_value());
        return r && r->activatable;
    };
    EXPECT_TRUE(activatable(true, {listed(keyUnder(pin, 0x11))}));
    EXPECT_FALSE(activatable(false, {listed(keyUnder(pin, 0x11))})) << "the plugin cannot run it";
    EXPECT_FALSE(activatable(true, {listed(keyUnder(pin, 0x11), /*offered=*/false)})) << "no key on offer";
    EXPECT_FALSE(activatable(true, {listed(keyUnder(pin, 0x22))})) << "the key on offer is not one it protects";
    EXPECT_FALSE(activatable(true, {})) << "no key at all";
}

TEST(CredentialRecordList, ABlockedPinItsUsablePukUnblocksIsUnblockable)
{
    for (const auto style : {UnblockStyle::ResetOnly, UnblockStyle::UnblockAndChange, UnblockStyle::SetsNewPin}) {
        PinStatusEntry pin = blockedPin();
        pin.unblockStyle = style;
        const auto r = firstOf({pin, usablePuk()});
        EXPECT_TRUE(r.unblockable);
        EXPECT_EQ(r.unblockedBy, std::optional<std::string>{"0x81"});
    }
    PinStatusEntry countless = usablePuk();
    countless.usesLeft.reset();
    countless.state = PinState::Unknown;
    EXPECT_TRUE(firstOf({blockedPin(), countless}).unblockable) << "a card that counts no uses sets no limit";
}

// `unblockable` says the step can be taken now, not that a way exists: what
// the step would refuse is not offered. `unblockedBy` goes with it.
TEST(CredentialRecordList, AnUnblockTheStepWouldRefuseIsNotOffered)
{
    using Change = void (*)(PinStatusEntry& pin, PinStatusEntry& puk);
    const std::pair<const char*, Change> refused[] = {
        {"operational", [](PinStatusEntry& pin, PinStatusEntry&) { pin.state = PinState::Operational; }},
        {"needs a change", [](PinStatusEntry& pin, PinStatusEntry&) { pin.state = PinState::NeedsChange; }},
        {"in transport", [](PinStatusEntry& pin, PinStatusEntry&) { pin.state = PinState::Transport; }},
        {"state not known", [](PinStatusEntry& pin, PinStatusEntry&) { pin.state = PinState::Unknown; }},
        {"by the issuer", [](PinStatusEntry& pin, PinStatusEntry&) { pin.recovery = PinRecovery::IssuerProcess; }},
        {"no recovery", [](PinStatusEntry& pin, PinStatusEntry&) { pin.recovery = PinRecovery::None; }},
        {"recovery not known", [](PinStatusEntry& pin, PinStatusEntry&) { pin.recovery = PinRecovery::Unknown; }},
        {"style not known", [](PinStatusEntry& pin, PinStatusEntry&) { pin.unblockStyle = UnblockStyle::Unknown; }},
        {"the plugin offers none", [](PinStatusEntry& pin, PinStatusEntry&) { pin.unblockable = false; }},
        {"no PUK named", [](PinStatusEntry& pin, PinStatusEntry&) { pin.unblockedBy.reset(); }},
        {"PUK not listed", [](PinStatusEntry&, PinStatusEntry& puk) { puk.id.reference = 0x82; }},
        {"PUK without a name",
         [](PinStatusEntry& pin, PinStatusEntry& puk) {
             puk.id = PinId{0x81, PinScope::Df, {}};
             pin.unblockedBy = puk.id;
         }},
        {"PUK blocked", [](PinStatusEntry&, PinStatusEntry& puk) { puk.state = PinState::Blocked; }},
        {"PUK used up", [](PinStatusEntry&, PinStatusEntry& puk) { puk.usesLeft = 0; }},
    };
    for (const auto& [why, change] : refused) {
        PinStatusEntry pin = blockedPin();
        PinStatusEntry puk = usablePuk();
        change(pin, puk);
        const auto r = firstOf({pin, puk});
        EXPECT_FALSE(r.unblockable) << why;
        EXPECT_FALSE(r.unblockedBy.has_value()) << why;
    }
    const auto twice = firstOf({blockedPin(), usablePuk(), usablePuk()});
    EXPECT_FALSE(twice.unblockable) << "a PUK listed twice names neither";
    EXPECT_FALSE(twice.unblockedBy.has_value());
}

// The snapshot's keys: one per key of the listing, in its order, activatable
// by the same rule over the key itself.
TEST(CredentialKeys, EachKeyIsActivatableByTheSameRule)
{
    const PinId pin{0x92, PinScope::Application, {}};
    KeyData canActivate = keyUnder(pin, 0x11);
    canActivate.activatable = true;
    KeyData notOffered = keyUnder(pin, 0x22);
    notOffered.activatable = true;
    KeyData cannot = keyUnder(pin, 0x33);
    std::vector<ListingKey> keys{listed(canActivate), listed(notOffered, /*offered=*/false), listed(cannot)};

    const auto out = LibreSCRS::Agent::toCredentialKeys(keys);
    ASSERT_EQ(out.size(), 3u);
    EXPECT_EQ(out[0].id, canActivate.id);
    EXPECT_TRUE(out[0].activatable);
    EXPECT_FALSE(out[1].activatable);
    EXPECT_FALSE(out[2].activatable);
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
    const auto r = toCredentialRecord(e);
    EXPECT_EQ(r.blockedGuidanceKey, "core.pin.blockedContactIssuer");
    EXPECT_EQ(r.blockedGuidanceFallback, "Contact the issuer to recover this PIN.");
}

TEST(CredentialRecordMap, AbsentGuidanceStaysDisengaged)
{
    const auto r = toCredentialRecord(entryWith(PinKind::SignPin, 0x92));
    EXPECT_FALSE(r.blockedGuidanceKey.has_value());
    EXPECT_FALSE(r.blockedGuidanceFallback.has_value());
}

// --- full scalar field carry-over -------------------------------------------

TEST(CredentialRecordMap, FullyPopulatedEntryMapsFieldForField)
{
    PinStatusEntry e;
    e.label = "Signature PIN";
    e.id = PinId{.reference = 0x92, .scope = PinScope::Application, .dfPath = {}};
    e.kind = PinKind::SignPin;
    e.state = PinState::Blocked;
    e.retriesLeft = 0;
    e.retriesMax = 5;
    e.usesLeft = 7;
    e.usesMax = 20;
    e.unblocksLeft = 2;
    e.minLength = std::size_t{6};
    e.maxLength = std::size_t{12};
    e.canChange = true;
    e.unblockable = true;
    e.unblockedBy = kPuk;
    e.unblockStyle = UnblockStyle::ResetOnly;
    e.activatable = true;
    e.recovery = PinRecovery::HolderViaPuk;
    KeyData key = keyUnder(e.id, 0x11);
    e.protects = {key.id};

    const PinStatusEntry puk = usablePuk();
    const auto mapped = LibreSCRS::Agent::toCredentialRecord(e, std::vector<ListingKey>{listed(key)}, &puk);
    ASSERT_TRUE(mapped.has_value());
    const auto& r = *mapped;
    EXPECT_EQ(r.id, "0x92@app");
    EXPECT_EQ(r.pin, e.id);
    EXPECT_EQ(r.label, "Signature PIN");
    EXPECT_EQ(r.kind, "sign");
    EXPECT_EQ(r.state, "blocked");
    EXPECT_EQ(r.retriesLeft, std::optional<int>{0});
    EXPECT_EQ(r.retriesMax, std::optional<int>{5});
    EXPECT_EQ(r.usesLeft, std::optional<int>{7});
    EXPECT_EQ(r.usesMax, std::optional<int>{20});
    EXPECT_EQ(r.unblocksLeft, std::optional<int>{2});
    EXPECT_EQ(r.minLength, std::optional<int>{6});
    EXPECT_EQ(r.maxLength, std::optional<int>{12});
    EXPECT_TRUE(r.canChange);
    EXPECT_TRUE(r.unblockable);
    EXPECT_TRUE(r.activatable);
    EXPECT_EQ(r.unblockedBy, std::optional<std::string>{"0x81"});
    EXPECT_EQ(r.protects, std::vector<KeyIdentityBytes>{key.id.bytes});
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
