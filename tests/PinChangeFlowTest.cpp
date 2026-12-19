// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Hermetic exercise of the PIN-management flow (first cut) and its entry
// validation. The flow runs synchronously on the test thread. The card is read
// through the production card view, over a plugin that lists the PINs of the
// snapshot or over a scripted card; the credential seam
// (FakeCredentialManager) and the multi-secret prompter seam (FakePrompter)
// are the shared tests/fakes doubles, seeded per case; no real card, bus, or
// prompter is involved. Covers:
//  - validatePinManageRequest: unknown verb / activateKey-combination / unknown
//    or absent (null-snapshot) credential.
//  - runPinManage change: prompt -> record-label + both secrets reach changePIN
//    -> PINResult maps to CredentialOpResult (incl. retriesLeft / blocked);
//    user-cancel short-circuits to UserCancelled with NO seam call; a card gone
//    at session acquisition maps to CardRemoved.
//  - runPinManage unblock / activate_pin: Unsupported WITHOUT prompting.
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include <LibreSCRS/Agent/OperationPhase.h> // OperationPhase (phase-sequence assertions)
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/PinChangeFlow.h>
#include "operations/CardView.h"
#include "operations/CredentialListFlow.h" // recordDecisions
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/value/CardReadSnapshot.h>  // seed the read cache for residency assertions
#include <LibreSCRS/Agent/value/SyncErrorTaxonomy.h> // the wire error an entry refusal goes out as

#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include "fakes/FakeCardViewSource.h"
#include "fakes/FakeCredentialManager.h"
#include "fakes/FakePrompter.h"
#include "fakes/CardScenarios.h"
#include "fakes/ScriptedCardPlugin.h"
#include <LibreSCRS/Agent/operations/LmSeams.h> // real routing seam for the deciding-plugin rigs

#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;

namespace {

namespace Scenarios = CardScenarios;

// `session`, when given, is the session the holder opens: a test that has to
// see what a plugin keeps for a session needs to know which one it is.
inline std::unique_ptr<CardSessionHolder> makeHolder(std::optional<LibreSCRS::SmartCard::OpenError> failWith,
                                                     CandidateList candidates = {},
                                                     std::shared_ptr<LibreSCRS::SmartCard::CardSession> session = {})
{
    auto factory = [failWith = std::move(failWith), session = std::move(session)](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        if (failWith) {
            return std::unexpected{*failWith};
        }
        if (session) {
            return session;
        }
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [candidates = std::move(candidates)](std::span<const std::uint8_t>,
                                                         LibreSCRS::SmartCard::CardSession&) { return candidates; };
    return std::make_unique<CardSessionHolder>("FakeReader", std::move(factory), std::move(resolver));
}

class RecordingPhaseSink final : public OperationPhaseSink
{
public:
    void setPhase(std::uint32_t phase) noexcept override
    {
        phases.push_back(phase);
    }
    std::vector<std::uint32_t> phases;
};

const LibreSCRS::Plugin::PinId kUserPin{0x01, LibreSCRS::Plugin::PinScope::Global, {}};

// A single-record snapshot: a changeable, non-unblockable UserPIN with 4..8
// length bounds, addressed by id "0x01".
// The key the snapshot's PIN protects, as the wire names it.
const LibreSCRS::Agent::KeyIdentityBytes kProtectedKeyIdentity = [] {
    LibreSCRS::Agent::KeyIdentityBytes id{};
    id.fill(0x3C);
    return id;
}();
const std::vector<std::uint8_t> kProtectedKey(kProtectedKeyIdentity.begin(), kProtectedKeyIdentity.end());

CredentialSnapshot makeSnapshot()
{
    CredentialRecord r;
    r.pin = kUserPin;
    r.id = "0x01";
    r.label = "UserPIN";
    r.kind = "user";
    r.state = "operational";
    r.retriesLeft = 3;
    r.minLength = 4;
    r.maxLength = 8;
    r.canChange = true;
    r.unblockable = false;
    r.activatable = false;
    r.protects = {kProtectedKeyIdentity};
    CredentialSnapshot s;
    s.records.push_back(std::move(r));
    s.version = 1;
    return s;
}

LibreSCRS::Plugin::PINResult pinResult(LibreSCRS::Plugin::PINResultOutcome outcome,
                                       std::optional<int> retriesLeft = std::nullopt, bool blocked = false)
{
    LibreSCRS::Plugin::PINResult r;
    r.outcome = outcome;
    r.retriesLeft = retriesLeft;
    r.blocked = blocked;
    return r;
}

// A plugin that lists the PINs of a snapshot as the card would: the card in
// the reader for the cases that drive the fake credential seam.
class ListingPinsPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    explicit ListingPinsPlugin(const CredentialSnapshot& snapshot)
    {
        setIdentity("listing-pins", 0);
        for (const auto& record : snapshot.records) {
            LibreSCRS::Plugin::PinStatusEntry entry;
            entry.id = record.pin;
            entry.label = record.label;
            entry.canChange = record.canChange;
            m_pins.push_back(std::move(entry));
        }
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return LibreSCRS::Plugin::CardCapabilities::PinManagement;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession&, GroupCallback) const override
    {
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }
    std::vector<LibreSCRS::Plugin::PinStatusEntry> doGetPINList(LibreSCRS::SmartCard::CardSession&) const override
    {
        return m_pins;
    }

private:
    std::vector<LibreSCRS::Plugin::PinStatusEntry> m_pins;
};

CardReadSnapshot makeReadSnapshotFixture()
{
    CardReadSnapshot snap;
    snap.cardType = "rs-eid";
    return snap;
}

struct Harness
{
    // Set BEFORE deps() to drive an acquire failure; the holder is built lazily.
    std::optional<LibreSCRS::SmartCard::OpenError> failWith;
    // Resolved candidate plugin list the holder hands the flow. Empty: one
    // plugin that lists the PINs of `snapshot`; the scripted-card rigs seed
    // their plugins here.
    CandidateList candidates;
    // The session the holder opens; empty for a fresh detached one.
    std::shared_ptr<LibreSCRS::SmartCard::CardSession> session;
    std::unique_ptr<CardSessionHolder> holder;
    FakeCardViewSource cardViews;
    FakeCredentialManager credentialManager;
    // When set, deps() binds THIS seam instead of `credentialManager` (the
    // REAL LmCredentialManager for the routing rigs).
    CredentialManager* seamOverride = nullptr;
    FakePrompter prompter;
    PromptSerializer serializer;
    CredentialCache cache;
    LibreSCRS::Agent::CredentialSnapshotCache snapshotCache;
    LibreSCRS::Agent::CardReadCache cardReadCache;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;
    CredentialSnapshot snapshot{makeSnapshot()};
    std::string cardKey = "card-A";
    std::string requester = "test-client";

    // Seed BOTH invalidatable caches for this card so a residency assertion can
    // check they are dropped (reached-card) or preserved (no card contact).
    void seedCaches()
    {
        snapshotCache.put(cardKey, makeSnapshot());
        cardReadCache.put(cardKey, makeReadSnapshotFixture());
    }
    [[nodiscard]] bool snapshotPresent()
    {
        return snapshotCache.get(cardKey).has_value();
    }
    [[nodiscard]] bool readPresent()
    {
        return cardReadCache.get(cardKey).has_value();
    }

    PinManageFlowDeps deps()
    {
        holder = makeHolder(
            failWith, candidates.empty() ? CandidateList{std::make_shared<ListingPinsPlugin>(snapshot)} : candidates,
            session);
        return PinManageFlowDeps{
            .holder = *holder,
            .cardViews = cardViews,
            .credentialManager = seamOverride != nullptr ? *seamOverride : credentialManager,
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .snapshotCache = snapshotCache,
            .cardReadCache = cardReadCache,
            .phaseSink = phaseSink,
            .snapshot = &snapshot,
            .cardKey = cardKey,
            .requester = requester,
            .reader = "FakeReader",
            .artifact = "",
            .token = source.token(),
            .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
        };
    }
};

PinManageRequest changeReq()
{
    return PinManageRequest{.cardKey = "card-A", .pinId = "0x01", .verb = "change", .activateKey = std::nullopt};
}

LibreSCRS::Secure::String secret(std::string_view value)
{
    return LibreSCRS::Secure::String{value};
}

// Binds the harness to a scripted card: its plugins are the candidates, its
// session is the one the holder opens, the snapshot is what a listing of the
// card gives, and the holder types the card's PIN and a new one.
void bindToCard(Harness& h, const Scenarios::CardScenario& card)
{
    h.candidates = card.candidates();
    h.session = card.session;
    const auto pins = card.plugin().getPINList(*card.session);
    std::vector<ListingKey> keys;
    for (auto& key : card.plugin().readKeys(*card.session)) {
        keys.push_back(ListingKey{.record = std::move(key), .offered = true, .pluginId = {}});
    }
    h.snapshot = CredentialSnapshot{};
    h.snapshot.records = toCredentialRecords(pins, keys);
    h.snapshot.version = 1;
    h.prompter.pinChangeResult =
        PinChangePromptResult{PromptStatus::Ok, secret(Scenarios::kPinValue), secret(Scenarios::kNewPinValue), ""};
    card.card->log.clear();
}

// The request that changes the PIN of the scripted card's key.
PinManageRequest changeReqFor(const Scenarios::CardScenario& card)
{
    return PinManageRequest{
        .cardKey = "card-A", .pinId = pinIdText(card.pin).value(), .verb = "change", .activateKey = std::nullopt};
}

} // namespace

// --- validatePinManageRequest ----------------------------------------------

TEST(ValidatePinManage, UnknownVerbRejected)
{
    const auto snap = makeSnapshot();
    PinManageRequest r{.cardKey = "card-A", .pinId = "0x01", .verb = "frobnicate", .activateKey = std::nullopt};
    const auto v = validatePinManageRequest(r, &snap);
    ASSERT_FALSE(v.has_value());
    EXPECT_EQ(v.error(), EntryError::UnknownVerb);
}

// A key named for any verb but activate_pin is refused before anything runs,
// a key the PIN protects included.
TEST(ValidatePinManage, ActivateKeyWithOtherVerbIsInvalidRequest)
{
    const auto snap = makeSnapshot();
    for (const char* verb : {"change", "unblock"}) {
        PinManageRequest r{.cardKey = "card-A", .pinId = "0x01", .verb = verb, .activateKey = kProtectedKey};
        const auto v = validatePinManageRequest(r, &snap);
        ASSERT_FALSE(v.has_value()) << verb;
        EXPECT_EQ(toSyncError(v.error()), LibreSCRS::Agent::Wire::SyncError::InvalidRequest) << verb;
    }
}

// The key to activate must be one the addressed PIN protects in the last
// listing; any other is refused at entry, without reading the card.
TEST(ValidatePinManage, ActivateKeyNotInProtectsIsInvalidRequest)
{
    const auto snap = makeSnapshot();
    std::vector<std::uint8_t> other = kProtectedKey;
    other.back() ^= 0x01;
    PinManageRequest r{.cardKey = "card-A", .pinId = "0x01", .verb = "activate_pin", .activateKey = other};
    const auto v = validatePinManageRequest(r, &snap);
    ASSERT_FALSE(v.has_value());
    EXPECT_EQ(toSyncError(v.error()), LibreSCRS::Agent::Wire::SyncError::InvalidRequest);

    auto unprotected = makeSnapshot();
    unprotected.records[0].protects.clear();
    r.activateKey = kProtectedKey;
    const auto none = validatePinManageRequest(r, &unprotected);
    ASSERT_FALSE(none.has_value()) << "a PIN that protects no key has no key to activate";
    EXPECT_EQ(toSyncError(none.error()), LibreSCRS::Agent::Wire::SyncError::InvalidRequest);
}

// A key identity is 32 bytes: any other length is refused at entry.
TEST(ValidatePinManage, ActivateKeyOfWrongLengthIsInvalidRequest)
{
    const auto snap = makeSnapshot();
    for (const std::size_t length : {std::size_t{0}, std::size_t{31}, std::size_t{33}}) {
        std::vector<std::uint8_t> key(kProtectedKey.begin(), kProtectedKey.end());
        key.resize(length, 0x3C);
        PinManageRequest r{.cardKey = "card-A", .pinId = "0x01", .verb = "activate_pin", .activateKey = key};
        const auto v = validatePinManageRequest(r, &snap);
        ASSERT_FALSE(v.has_value()) << length;
        EXPECT_EQ(toSyncError(v.error()), LibreSCRS::Agent::Wire::SyncError::InvalidRequest) << length;
    }
}

// The PIN is looked up before its keys: a key named for a PIN the listing does
// not know is an unknown PIN, not an invalid key.
TEST(ValidatePinManage, ActivateKeyForAnUnknownPinIsUnknownCredential)
{
    const auto snap = makeSnapshot();
    PinManageRequest r{.cardKey = "card-A", .pinId = "0x7f", .verb = "activate_pin", .activateKey = kProtectedKey};
    const auto v = validatePinManageRequest(r, &snap);
    ASSERT_FALSE(v.has_value());
    EXPECT_EQ(v.error(), EntryError::UnknownCredential);
}

TEST(ValidatePinManage, UnknownPinIdRejected)
{
    const auto snap = makeSnapshot();
    PinManageRequest r{.cardKey = "card-A", .pinId = "0x92@app", .verb = "change", .activateKey = std::nullopt};
    const auto v = validatePinManageRequest(r, &snap);
    ASSERT_FALSE(v.has_value());
    EXPECT_EQ(v.error(), EntryError::UnknownCredential);
}

TEST(ValidatePinManage, NullSnapshotRejected)
{
    // A client that never ran ListCredentials: no implicit list is run; the
    // call is rejected at entry.
    PinManageRequest r{.cardKey = "card-A", .pinId = "0x01", .verb = "change", .activateKey = std::nullopt};
    const auto v = validatePinManageRequest(r, nullptr);
    ASSERT_FALSE(v.has_value());
    EXPECT_EQ(v.error(), EntryError::UnknownCredential);
}

TEST(ValidatePinManage, ValidChangeAccepted)
{
    const auto snap = makeSnapshot();
    EXPECT_TRUE(validatePinManageRequest(changeReq(), &snap).has_value());
}

// Two PINs sharing one label (a card exposing the same PIN role in two
// directories): the card is addressed by the PinId, so each of the two is
// reachable and neither is taken for the other.
TEST(ValidatePinManage, TwoPinsSharingALabelAreBothAddressable)
{
    auto snap = makeSnapshot();
    CredentialRecord twin = snap.records[0];
    twin.pin = LibreSCRS::Plugin::PinId{0x01, LibreSCRS::Plugin::PinScope::Df, {0x0D, 0xF5}};
    twin.id = pinIdText(twin.pin).value(); // another id, SAME label
    snap.records.push_back(std::move(twin));
    ASSERT_NE(snap.records[0].id, snap.records[1].id);

    for (const auto& record : snap.records) {
        PinManageRequest r{.cardKey = "card-A", .pinId = record.id, .verb = "change", .activateKey = std::nullopt};
        const auto v = validatePinManageRequest(r, &snap);
        EXPECT_TRUE(v.has_value()) << "pinId " << record.id << " names one PIN, whatever its label";
    }
}

// Two records under ONE id (a listing that names one PinId twice) do not
// poison a mutation that addresses another record of the same snapshot.
TEST(ValidatePinManage, RecordStaysAddressableNextToADuplicatedPinId)
{
    auto snap = makeSnapshot(); // "UserPIN", under its own id
    CredentialRecord a;
    a.pin = LibreSCRS::Plugin::PinId{0x04, LibreSCRS::Plugin::PinScope::Global, {}};
    a.id = "0x04";
    a.label = "PUK";
    a.kind = "puk";
    CredentialRecord b = a;
    snap.records.push_back(std::move(a));
    snap.records.push_back(std::move(b));

    EXPECT_TRUE(validatePinManageRequest(changeReq(), &snap).has_value())
        << "a duplicated id elsewhere must not reject a record that has its own";
}

TEST(ValidatePinManage, ActivatePinWithActivateKeyAccepted)
{
    const auto snap = makeSnapshot();
    PinManageRequest r{.cardKey = "card-A", .pinId = "0x01", .verb = "activate_pin", .activateKey = kProtectedKey};
    EXPECT_TRUE(validatePinManageRequest(r, &snap).has_value());
}

// --- runPinManage: change --------------------------------------------------

TEST(RunPinManageChange, HappyPathPromptsAndDrivesSeamWithTheRecordsPinId)
{
    Harness h;
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1111"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};
    h.credentialManager.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::Ok, 3);

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_EQ(result.retriesLeft, 3);

    ASSERT_EQ(h.prompter.calls.size(), 1u);
    EXPECT_EQ(h.prompter.calls[0], FakePrompter::Kind::PinChange) << "the current+new PIN are collected in one modal";

    ASSERT_EQ(h.credentialManager.calls.size(), 1u);
    EXPECT_EQ(h.credentialManager.calls[0], FakeCredentialManager::Call::ChangePin);
    EXPECT_EQ(h.credentialManager.lastPin, std::optional{kUserPin}) << "the addressed record's PinId selects the PIN";
    EXPECT_TRUE(h.credentialManager.lastOldPin == LibreSCRS::Secure::String{"1111"});
    EXPECT_TRUE(h.credentialManager.lastNewPin == LibreSCRS::Secure::String{"2222"});
}

// Two PINs share a label. The change reaches the PIN whose id was addressed:
// the label says nothing about which of the two the card is asked to change.
TEST(RunPinManageChange, ChangeAddressesThePinOfTheRecordNotItsLabel)
{
    const LibreSCRS::Plugin::PinId inDirectory{0x01, LibreSCRS::Plugin::PinScope::Df, {0x0D, 0xF5}};
    Harness h;
    CredentialRecord twin = h.snapshot.records[0];
    twin.pin = inDirectory;
    twin.id = pinIdText(inDirectory).value();
    h.snapshot.records.push_back(std::move(twin));
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1111"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};
    h.credentialManager.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::Ok, 3);

    auto d = h.deps();
    const auto result = runPinManage(
        d, PinManageRequest{.cardKey = "card-A", .pinId = "0x01@0df5", .verb = "change", .activateKey = std::nullopt});

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    ASSERT_EQ(h.credentialManager.calls.size(), 1u);
    EXPECT_EQ(h.credentialManager.lastPin, std::optional{inDirectory})
        << "the second of two PINs with one label is the one that was addressed";
}

// A listing that names one PinId twice cannot say which of the two a mutation
// means: neither is offered, so the change is Unsupported before any prompt
// and nothing reaches the card.
TEST(RunPinManageChange, PinIdListedTwiceIsUnsupportedWithoutPrompting)
{
    LibreSCRS::Plugin::PinStatusEntry first;
    first.id = kUserPin;
    first.label = "UserPIN";
    first.kind = LibreSCRS::Plugin::PinKind::UserPin;
    first.canChange = true;
    LibreSCRS::Plugin::PinStatusEntry second = first;
    second.label = "UserPIN (again)";
    const std::vector<LibreSCRS::Plugin::PinStatusEntry> listed{first, second};

    Harness h;
    h.snapshot.records = toCredentialRecords(listed, {});
    ASSERT_EQ(h.snapshot.records.size(), 2u);
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1111"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};
    h.credentialManager.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::Ok, 3);
    h.seedCaches();

    auto d = h.deps();
    ASSERT_TRUE(validatePinManageRequest(changeReq(), &h.snapshot).has_value()) << "the id is known";
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(h.prompter.calls.empty()) << "no PIN is asked for a change that cannot be addressed";
    EXPECT_TRUE(h.credentialManager.calls.empty());
    EXPECT_TRUE(h.snapshotPresent()) << "no card contact, so nothing is invalidated";
}

TEST(RunPinManageChange, WrongOldPinPropagatesRetriesLeft)
{
    Harness h;
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"0000"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};
    h.credentialManager.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::InvalidPin, 2);

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::InvalidPin);
    EXPECT_EQ(result.retriesLeft, 2) << "retriesLeft describes the presented (old) PIN";
    EXPECT_FALSE(result.blocked);
}

TEST(RunPinManageChange, BlockedOutcomeCarriesBlockedFlag)
{
    Harness h;
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"0000"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};
    h.credentialManager.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::Blocked, 0, /*blocked=*/true);

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::Blocked);
    EXPECT_TRUE(result.blocked);
    EXPECT_EQ(result.retriesLeft, 0);
}

TEST(RunPinManageChange, UserCancelYieldsUserCancelledAndNoSeamCall)
{
    Harness h;
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Cancelled, std::nullopt, std::nullopt, ""};

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::UserCancelled);
    EXPECT_TRUE(h.credentialManager.calls.empty()) << "a cancelled prompt never touches the card";
    ASSERT_EQ(h.prompter.calls.size(), 1u);
    EXPECT_EQ(h.prompter.calls[0], FakePrompter::Kind::PinChange) << "the prompt was attempted";
}

// A BROKEN/ABSENT prompter (PromptStatus::Error) is NOT a user cancel: it maps
// to MissingFields — the same vocabulary KeyActivationFlow uses for an
// undelivered secret — which the wire maps to ErrorCode::PrompterError. Only a
// genuine user dismissal may finish Cancelled.
TEST(RunPinManageChange, PrompterErrorYieldsMissingFieldsNotUserCancelled)
{
    Harness h;
    h.prompter.pinChangeResult =
        PinChangePromptResult{PromptStatus::Error, std::nullopt, std::nullopt, "prompter gone"};
    h.seedCaches();

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::MissingFields)
        << "a dead prompter surfaces as PrompterError on the wire, never as a user cancel";
    EXPECT_TRUE(h.credentialManager.calls.empty()) << "an undelivered secret never touches the card";
    EXPECT_TRUE(h.snapshotPresent()) << "no card contact: the snapshot must be preserved";
    EXPECT_TRUE(h.readPresent());
}

// An Ok status whose secrets are nevertheless absent is the same undelivered-
// secret condition (transport/decode fault inside the prompter client): also
// MissingFields, not a cancel.
TEST(RunPinManageChange, OkStatusWithoutSecretsYieldsMissingFields)
{
    Harness h;
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, std::nullopt, std::nullopt, ""};

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::MissingFields);
    EXPECT_TRUE(h.credentialManager.calls.empty());
}

TEST(RunPinManageChange, CardGoneAtAcquisitionMapsToCardRemoved)
{
    Harness h;
    h.failWith = LibreSCRS::SmartCard::OpenError{LibreSCRS::SmartCard::OpenError::Kind::NoCardPresent,
                                                 LibreSCRS::LocalizedText{}, std::nullopt};
    // Seed an Ok prompt result to prove the card-removed classification wins
    // regardless of what the prompter would have returned.
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1111"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::CardRemoved);
    EXPECT_TRUE(h.credentialManager.calls.empty()) << "the mutation never reached the seam";
    EXPECT_TRUE(h.prompter.calls.empty()) << "no secret is collected once the card is gone";
}

// The change modal must go through the single agent-wide prompt slot: while
// another operation holds that slot, the change prompt must QUEUE (not fire),
// then run once the slot frees. Proves runPinManage wraps deps.prompter in a
// gated SerializingPrompter rather than calling the raw prompter directly.
TEST(RunPinManageChange, ChangePromptSerializesBehindHeldSlot)
{
    using namespace std::chrono_literals;
    Harness h;
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1111"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};
    h.credentialManager.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::Ok, 3);

    // Occupy the single agent-wide prompt slot from another "operation".
    LibreSCRS::CancelSource hogSource;
    std::mutex m;
    std::condition_variable cv;
    bool slotHeld = false;
    bool releaseSlot = false;
    std::thread slotHog([&] {
        // Same card key as the flow under test: the gate is per card, so a hog
        // on another key would not serialize anything and this test would pass
        // vacuously.
        h.serializer.serialize(
            h.cardKey, hogSource.token(),
            [&]() -> PromptResult {
                {
                    std::lock_guard lk(m);
                    slotHeld = true;
                }
                cv.notify_all();
                std::unique_lock lk(m);
                cv.wait(lk, [&] { return releaseSlot; });
                return PromptResult{PromptStatus::Ok, std::nullopt, ""};
            },
            [] { return PromptResult{PromptStatus::Cancelled, std::nullopt, ""}; });
    });
    {
        std::unique_lock lk(m);
        ASSERT_TRUE(cv.wait_for(lk, 2s, [&] { return slotHeld; })) << "the hog must hold the slot";
    }

    auto d = h.deps();
    std::atomic<bool> flowDone{false};
    CredentialOpResult result;
    std::thread flowT([&] {
        result = runPinManage(d, changeReq());
        flowDone = true;
    });

    // While the slot is held, the change flow must block at the gated prompt and
    // must NOT have completed — the change modal is queued, not stacked.
    std::this_thread::sleep_for(200ms);
    EXPECT_FALSE(flowDone.load()) << "the change flow must queue behind the held prompt slot, not fire immediately";

    // Release the slot; the flow then acquires it and drives the change to completion.
    {
        std::lock_guard lk(m);
        releaseSlot = true;
    }
    cv.notify_all();
    flowT.join();
    slotHog.join();

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    ASSERT_EQ(h.prompter.calls.size(), 1u);
    EXPECT_EQ(h.prompter.calls[0], FakePrompter::Kind::PinChange) << "the change prompt fired once the slot freed";
}

// The change modal must NAME what it acts on: the pin_label (the addressed
// record's role label) and the card_label (the card/token identity the flow
// carries — the human reader name), while the TITLE stays empty so the
// prompter renders its own localized action title ("Change PIN"), never a
// record label masquerading as the window title.
TEST(RunPinManageChange, ChangePromptCarriesCardAndPinLabelsAndLeavesTitleToThePrompter)
{
    Harness h;
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1111"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};
    h.credentialManager.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::Ok, 3);

    auto d = h.deps();
    static_cast<void>(runPinManage(d, changeReq()));

    ASSERT_EQ(h.prompter.calls.size(), 1u);
    const auto& opts = h.prompter.lastChangePromptOptions;
    EXPECT_EQ(opts.pinLabel, "UserPIN") << "the PIN role label rides its own option, not the title";
    EXPECT_EQ(opts.cardLabel, "FakeReader") << "the card/token identity rides card_label";
    EXPECT_TRUE(opts.title.empty()) << "the prompter owns the localized 'Change PIN' action title";
    EXPECT_EQ(opts.minLength, 4u);
    EXPECT_EQ(opts.maxLength, 8u);
}

// --- runPinManage: snapshot-bound mutation routing ---------------------------

// Two plugins read one card, and the first in priority does not list the
// PIN: the PIN is decided by the plugin that lists it, so the change goes to
// that plugin and to no other -- the first would otherwise intercept the
// mutation (its InvalidPin answer is final under first-non-Unsupported-wins
// routing). Drives the REAL LmCredentialManager over the scripted card.
TEST(RunPinManageChange, MutationGoesOnlyToThePluginThatDecidesForThePin)
{
    Scenarios::CardScenario card = Scenarios::Detail::twoPluginCard();
    Harness h;
    bindToCard(h, card);
    card.plugin(0).script.pinView = [](LibreSCRS::Plugin::PinStatusEntry&) { return false; };
    card.plugin(0).script.pinResults[CardEntry::ChangePin].push_back(
        pinResult(LibreSCRS::Plugin::PINResultOutcome::InvalidPin, 1));
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;

    auto d = h.deps();
    const auto result = runPinManage(d, changeReqFor(card));

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_EQ(h.cardViews.reads, std::vector{CardViewPurpose::PinManagement}) << "the card is read once, for its PINs";
    EXPECT_EQ(card.card->log.count("scripted-second", CardEntry::ChangePin), 1u)
        << "the plugin that lists the PIN answers the mutation";
    EXPECT_EQ(card.card->log.count("scripted-first", CardEntry::ChangePin), 0u)
        << "another candidate must not intercept a mutation for a PIN it does not list";
    EXPECT_TRUE(card.card->pin(card.pin).value == secret(Scenarios::kNewPinValue)) << "the card holds the new PIN";
}

// Control: two plugins that list the PIN alike leave the change to the first
// in priority, and the second is not asked -- the decision is the card
// view's, not a hardcoded reorder.
TEST(RunPinManageChange, PluginsThatAgreeLeaveTheChangeToTheFirstInPriority)
{
    Scenarios::CardScenario card = Scenarios::Detail::twoPluginCard();
    Harness h;
    bindToCard(h, card);
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;

    auto d = h.deps();
    const auto result = runPinManage(d, changeReqFor(card));

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_EQ(card.card->log.count("scripted-first", CardEntry::ChangePin), 1u);
    EXPECT_EQ(card.card->log.count("scripted-second", CardEntry::ChangePin), 0u);
}

// A PIN the snapshot names and the card in the reader no longer lists is not
// changed: Unsupported before any prompt, and nothing reaches the card.
TEST(RunPinManageChange, APinTheCardNoLongerListsIsUnsupportedWithoutPrompting)
{
    Scenarios::CardScenario card = Scenarios::Detail::signingCard();
    Harness h;
    bindToCard(h, card);
    card.plugin().script.pinView = [](LibreSCRS::Plugin::PinStatusEntry&) { return false; };
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;
    h.seedCaches();

    auto d = h.deps();
    const auto result = runPinManage(d, changeReqFor(card));

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(h.prompter.calls.empty()) << "no PIN is asked for a change the card cannot take";
    EXPECT_EQ(card.card->log.count(CardEntry::ChangePin), 0u);
    EXPECT_TRUE(h.snapshotPresent()) << "nothing changed on the card, so nothing is invalidated";
}

// The PIN the flow hands the card is the PinId of the addressed record, as
// the listing plugin published it, with the old value first and the new one
// second.
TEST(RunPinManageChange, TheCardIsAskedToChangeThePinTheRecordNames)
{
    Scenarios::CardScenario card = Scenarios::Detail::signingCard();
    Harness h;
    bindToCard(h, card);
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;

    auto d = h.deps();
    ASSERT_EQ(runPinManage(d, changeReqFor(card)).outcome, CredentialOutcome::Ok);

    const auto changes = card.card->log.count(CardEntry::ChangePin);
    ASSERT_EQ(changes, 1u);
    for (const CardCall& call : card.card->log.calls()) {
        if (call.entry == CardEntry::ChangePin) {
            EXPECT_EQ(call.pin, std::optional{card.pin});
            EXPECT_EQ(call.valueLengths,
                      (std::vector<std::size_t>{Scenarios::kPinValue.size(), Scenarios::kNewPinValue.size()}));
        }
    }
    EXPECT_TRUE(card.card->pin(card.pin).value == secret(Scenarios::kNewPinValue));
    EXPECT_TRUE(card.card->pin(card.puk).value == secret(Scenarios::kPukValue)) << "no other PIN was touched";
}

// --- runPinManage: cache invalidation is card-reach ground truth ------------

// A non-CardRemoved session-OPEN failure never reached the card: the snapshot +
// read caches must be PRESERVED and the outcome is the non-invalidating,
// non-card Unspecified (unified with KeyActivationFlow), NOT PluginError.
TEST(RunPinManageChange, NonCardRemovedOpenFailurePreservesCachesAndYieldsUnspecified)
{
    Harness h;
    h.failWith = LibreSCRS::SmartCard::OpenError{LibreSCRS::SmartCard::OpenError::Kind::ReaderUnavailable,
                                                 LibreSCRS::LocalizedText{}, std::nullopt};
    h.seedCaches();
    ASSERT_TRUE(h.snapshotPresent());
    ASSERT_TRUE(h.readPresent());

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::Unspecified) << "a pre-seam open failure is non-card Unspecified";
    EXPECT_TRUE(h.snapshotPresent()) << "no card contact: the snapshot must be preserved";
    EXPECT_TRUE(h.readPresent()) << "no card contact: the read cache must be preserved";
    EXPECT_TRUE(h.credentialManager.calls.empty()) << "the seam was never reached";
    EXPECT_TRUE(h.prompter.calls.empty()) << "no secret is collected on an open failure";
    EXPECT_TRUE(h.phaseSink.phases.empty()) << "an open failure precedes the AwaitingConsent phase";
}

// Happy path boundary: a completed change reached the card -> both caches drop,
// and the recorded phase sequence is exactly AwaitingConsent then Authenticating.
TEST(RunPinManageChange, HappyPathInvalidatesCachesAndRecordsPhaseSequence)
{
    Harness h;
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1111"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};
    h.credentialManager.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::Ok, 3);
    h.seedCaches();

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_FALSE(h.snapshotPresent()) << "a completed change reached the card: snapshot dropped";
    EXPECT_FALSE(h.readPresent()) << "a completed change reached the card: read cache dropped";
    ASSERT_EQ(h.phaseSink.phases.size(), 2u);
    EXPECT_EQ(h.phaseSink.phases[0], static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
    EXPECT_EQ(h.phaseSink.phases[1], static_cast<std::uint32_t>(OperationPhase::Authenticating));
}

// Cancel boundary: a prompter-only cancel never reached the card -> both caches
// preserved, and the flow stops at AwaitingConsent (never enters Authenticating).
TEST(RunPinManageChange, UserCancelPreservesCachesAndStopsAtConsentPhase)
{
    Harness h;
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Cancelled, std::nullopt, std::nullopt, ""};
    h.seedCaches();

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::UserCancelled);
    EXPECT_TRUE(h.snapshotPresent()) << "a prompter-only cancel must not invalidate the snapshot";
    EXPECT_TRUE(h.readPresent()) << "a prompter-only cancel must not invalidate the read cache";
    ASSERT_EQ(h.phaseSink.phases.size(), 1u) << "cancel stops at AwaitingConsent, before Authenticating";
    EXPECT_EQ(h.phaseSink.phases[0], static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
}

// --- runPinManage: capability gate (not verb-only) --------------------------

// The change short-circuit must gate on the record's OWN canChange capability,
// BEFORE prompting (prompt-before-capability, mirroring KeyActivationFlow). A
// non-canChange record answers Unsupported without ever raising a dialog — even
// with unblockable/activatable set, which must not influence the change path.
TEST(RunPinManageChange, NonCanChangeRecordIsUnsupportedWithoutPrompting)
{
    Harness h;
    h.snapshot.records[0].canChange = false;
    h.snapshot.records[0].unblockable = true; // flags ON: proves capability-aware, not verb-only
    h.snapshot.records[0].activatable = true;
    // Seed an Ok prompt + seam to prove NEITHER is reached.
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1111"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};
    h.credentialManager.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::Ok, 3);

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(h.prompter.calls.empty()) << "change on a non-canChange record must NOT prompt";
    EXPECT_TRUE(h.credentialManager.calls.empty()) << "change on a non-canChange record must NOT reach the seam";
    EXPECT_TRUE(h.phaseSink.phases.empty()) << "the capability gate precedes the AwaitingConsent phase";
}

// A canChange record still prompts and drives the seam (the gate does not block a
// capable change) — pins that the new gate is a capability test, not a verb test.
TEST(RunPinManageChange, CanChangeRecordStillPromptsAndDrivesSeam)
{
    Harness h; // makeSnapshot()'s record has canChange = true
    h.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1111"},
                                                       LibreSCRS::Secure::String{"2222"}, ""};
    h.credentialManager.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::Ok, 3);

    auto d = h.deps();
    const auto result = runPinManage(d, changeReq());

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    ASSERT_EQ(h.prompter.calls.size(), 1u);
    EXPECT_EQ(h.credentialManager.calls.size(), 1u);
}

// The unblock verb gates on the record's OWN unblockable capability before any
// prompt: an un-unblockable record answers Unsupported without prompting.
TEST(RunPinManageUnblock, NonUnblockableRecordIsUnsupportedWithoutPrompting)
{
    Harness h;
    h.snapshot.records[0].unblockable = false;
    PinManageRequest r{.cardKey = "card-A", .pinId = "0x01", .verb = "unblock", .activateKey = std::nullopt};

    auto d = h.deps();
    const auto result = runPinManage(d, r);

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(h.prompter.calls.empty()) << "unblock gates on !unblockable before prompting";
    EXPECT_TRUE(h.credentialManager.calls.empty());
}

// The activate_pin verb gates on the record's OWN activatable capability before
// any prompt: a non-activatable record answers Unsupported without prompting.
TEST(RunPinManageActivatePin, NonActivatableRecordIsUnsupportedWithoutPrompting)
{
    Harness h;
    h.snapshot.records[0].activatable = false;
    PinManageRequest r{.cardKey = "card-A", .pinId = "0x01", .verb = "activate_pin", .activateKey = kProtectedKey};

    auto d = h.deps();
    const auto result = runPinManage(d, r);

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(h.prompter.calls.empty()) << "activate_pin gates on !activatable before prompting";
    EXPECT_TRUE(h.credentialManager.calls.empty());
}

// --- runPinManage: non-change verbs (first-cut short-circuit) ---------------

TEST(RunPinManageUnblock, ShortCircuitsUnsupportedWithoutPrompting)
{
    Harness h;
    PinManageRequest r{.cardKey = "card-A", .pinId = "0x01", .verb = "unblock", .activateKey = std::nullopt};

    auto d = h.deps();
    const auto result = runPinManage(d, r);

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(h.prompter.calls.empty()) << "unblock must never prompt in this cut";
    EXPECT_TRUE(h.credentialManager.calls.empty()) << "unblock must never reach the seam in this cut";
}

TEST(RunPinManageActivatePin, ShortCircuitsUnsupportedWithoutPrompting)
{
    Harness h;
    PinManageRequest r{.cardKey = "card-A", .pinId = "0x01", .verb = "activate_pin", .activateKey = kProtectedKey};

    auto d = h.deps();
    const auto result = runPinManage(d, r);

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(h.prompter.calls.empty());
    EXPECT_TRUE(h.credentialManager.calls.empty());
}

// The plugin keeps a key's PIN deposited for the lease. Once the card's PIN
// has changed that deposit is the OLD PIN: presented again it would cost a try
// per signature. A successful change erases the deposit of that PIN, in every
// candidate; the next signature asks for the new one.
TEST(RunPinManageChange, ASuccessfulChangeErasesThePinDepositedForSigning)
{
    Scenarios::CardScenario card = Scenarios::Detail::twoPluginCard();
    Harness h;
    bindToCard(h, card);
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;
    for (const auto& plugin : card.plugins) {
        ASSERT_TRUE(plugin->depositPin(*card.session, card.pin, secret(Scenarios::kPinValue)));
        ASSERT_TRUE(plugin->depositPin(*card.session, card.puk, secret(Scenarios::kPukValue)));
    }
    card.card->log.clear();

    auto d = h.deps();
    ASSERT_EQ(runPinManage(d, changeReqFor(card)).outcome, CredentialOutcome::Ok);

    for (const auto& plugin : card.plugins) {
        EXPECT_FALSE(plugin->holdsDeposit(*card.session, card.pin))
            << plugin->pluginId() << " no longer keeps the PIN the card has replaced";
        EXPECT_TRUE(plugin->holdsDeposit(*card.session, card.puk))
            << plugin->pluginId() << " keeps what was deposited under another PIN";
    }
    std::size_t erasures = 0;
    for (const CardCall& call : card.card->log.calls()) {
        if (call.entry == CardEntry::DepositPin) {
            ++erasures;
            EXPECT_EQ(call.pin, std::optional{card.pin});
            EXPECT_EQ(call.valueLengths, std::vector<std::size_t>{0}) << "an erasure carries no value";
        }
    }
    EXPECT_EQ(erasures, card.plugins.size()) << "one erasure per candidate, and no deposit";
}

TEST(RunPinManageChange, ARefusedChangeLeavesTheDepositedPinAlone)
{
    // The card kept its PIN, so the deposit still matches it.
    Scenarios::CardScenario card = Scenarios::Detail::signingCard();
    Harness h;
    bindToCard(h, card);
    h.prompter.pinChangeResult =
        PinChangePromptResult{PromptStatus::Ok, secret(Scenarios::kWrongValue), secret(Scenarios::kNewPinValue), ""};
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;
    ASSERT_TRUE(card.plugin().depositPin(*card.session, card.pin, secret(Scenarios::kPinValue)));
    card.card->log.clear();

    auto d = h.deps();
    const auto result = runPinManage(d, changeReqFor(card));

    ASSERT_EQ(result.outcome, CredentialOutcome::InvalidPin);
    EXPECT_EQ(result.retriesLeft, 2);
    EXPECT_TRUE(card.plugin().holdsDeposit(*card.session, card.pin));
    EXPECT_EQ(card.card->log.count(CardEntry::DepositPin), 0u);
}

// --- runPinManage under the rules of secure messaging ------------------------
//
// Once a channel is up, the card gets the change the holder asked for and
// nothing else: no list is read again, and the change goes to the plugin that
// decided the PIN when the PINs were listed.

namespace {

// The card asks for a channel before a read, and none is ever raised.
Scenarios::CardScenario channelAnnouncedNeverRaised()
{
    Scenarios::CardScenario s = Scenarios::Detail::twoPluginCard();
    s.plugin(0).script.preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
    return s;
}

const std::vector<Scenarios::NamedScenario> kSecureMessagingModes{
    {"secureMessagingAlreadyEstablished", &Scenarios::secureMessagingAlreadyEstablished},
    {"firstReadRaisesLiveChannelAnnounced", &Scenarios::firstReadRaisesLiveChannelAnnounced},
    {"firstReadRaisesLiveChannelUnannounced", &Scenarios::firstReadRaisesLiveChannelUnannounced},
    {"firstReadRaisesFailedChannelAnnounced", &Scenarios::firstReadRaisesFailedChannelAnnounced},
    {"firstReadRaisesFailedChannelUnannounced", &Scenarios::firstReadRaisesFailedChannelUnannounced},
    {"channelAnnouncedNeverRaised", &channelAnnouncedNeverRaised},
};

// The snapshot the list flow makes of @p card: its read for the management
// of PINs, its listing, and what that read decided for each record.
CredentialSnapshot listedSnapshot(const Scenarios::CardScenario& card)
{
    const auto view =
        resolveCardView(*card.session, card.candidates(), CardViewPurpose::PinManagement, LibreSCRS::CancelToken{});
    const auto listing = LmCredentialManager{}.list(*view);
    CredentialSnapshot snapshot;
    snapshot.records = toCredentialRecords(listing.entries, listing.keys);
    recordDecisions(snapshot.records, *view);
    snapshot.version = 1;
    return snapshot;
}

class PinChangeUnderSecureMessaging : public ::testing::TestWithParam<Scenarios::NamedScenario>
{};

} // namespace

TEST_P(PinChangeUnderSecureMessaging, TheChangeIsTheOnlyCommandAndGoesToThePluginThatListedThePin)
{
    Scenarios::CardScenario card = GetParam().make();
    Harness h;
    h.snapshot = listedSnapshot(card);
    ASSERT_FALSE(h.snapshot.records.empty());
    h.candidates = card.candidates();
    h.session = card.session;
    h.prompter.pinChangeResult =
        PinChangePromptResult{PromptStatus::Ok, secret(Scenarios::kPinValue), secret(Scenarios::kNewPinValue), ""};
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;
    card.card->log.clear();

    auto d = h.deps();
    const auto result = runPinManage(d, changeReqFor(card));

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_TRUE(h.cardViews.reads.empty()) << "no read of the card's lists";
    for (const auto entry : {CardEntry::GetPinList, CardEntry::ReadCertificates, CardEntry::ReadKeys}) {
        EXPECT_EQ(card.card->log.count(entry), 0U) << describe(card.card->log.calls());
    }
    EXPECT_EQ(card.card->log.count("scripted-first", CardEntry::ChangePin), 1U);
    for (const CardCall& call : card.card->log.calls("scripted-second")) {
        // The one thing the second plugin is told: forget a deposit of the
        // old PIN -- which reaches no card.
        EXPECT_EQ(call.entry, CardEntry::DepositPin) << describe(card.card->log.calls("scripted-second"));
        EXPECT_EQ(call.valueLengths, std::vector<std::size_t>{0});
    }
    EXPECT_TRUE(card.card->pin(card.pin).value == secret(Scenarios::kNewPinValue));
}

INSTANTIATE_TEST_SUITE_P(EveryWay, PinChangeUnderSecureMessaging, ::testing::ValuesIn(kSecureMessagingModes),
                         [](const ::testing::TestParamInfo<Scenarios::NamedScenario>& info) {
                             return std::string{info.param.name};
                         });

// Under the rules of secure messaging a record whose PIN no plugin decided in
// the listing is changed by none: Unsupported, before any prompt, and the
// card gets nothing.
TEST(RunPinManageChange, UnderSecureMessagingARecordNoPluginDecidedIsUnsupportedWithoutPrompting)
{
    Scenarios::CardScenario card = Scenarios::secureMessagingAlreadyEstablished();
    Harness h;
    h.snapshot = listedSnapshot(card);
    for (auto& record : h.snapshot.records) {
        record.pinPluginId.clear();
    }
    h.candidates = card.candidates();
    h.session = card.session;
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;
    card.card->log.clear();

    auto d = h.deps();
    const auto result = runPinManage(d, changeReqFor(card));

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(h.prompter.calls.empty());
    EXPECT_TRUE(card.card->log.calls().empty()) << describe(card.card->log.calls());
}

// A channel that comes up after a plain listing puts the change under the
// rules of secure messaging all the same: the session carries it, or a
// plugin now says the card asks for one. No list is read, and the change
// goes to the plugin the listing recorded.
TEST(RunPinManageChange, SecureMessagingThatCameUpAfterThePlainListingReadsNoList)
{
    for (const bool standIn : {true, false}) {
        Scenarios::CardScenario card = Scenarios::Detail::twoPluginCard();
        Harness h;
        h.snapshot = listedSnapshot(card);
        ASSERT_FALSE(h.snapshot.records.empty());
        ASSERT_FALSE(h.snapshot.records.front().listedUnderSecureMessaging) << "the listing ran in plain";
        if (standIn) {
            LibreSCRS::SmartCard::Testing::installStandInChannel(
                *card.session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);
        } else {
            card.plugin(0).script.preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
        }
        h.candidates = card.candidates();
        h.session = card.session;
        h.prompter.pinChangeResult =
            PinChangePromptResult{PromptStatus::Ok, secret(Scenarios::kPinValue), secret(Scenarios::kNewPinValue), ""};
        LmCredentialManager realSeam;
        h.seamOverride = &realSeam;
        card.card->log.clear();

        auto d = h.deps();
        const auto result = runPinManage(d, changeReqFor(card));

        EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << "standIn=" << standIn;
        EXPECT_TRUE(h.cardViews.reads.empty()) << "standIn=" << standIn;
        for (const auto entry : {CardEntry::GetPinList, CardEntry::ReadCertificates, CardEntry::ReadKeys}) {
            EXPECT_EQ(card.card->log.count(entry), 0U) << "standIn=" << standIn << describe(card.card->log.calls());
        }
        EXPECT_EQ(card.card->log.count(CardEntry::ChangePin), 1U) << "standIn=" << standIn;
        EXPECT_EQ(card.card->log.count("scripted-first", CardEntry::ChangePin), 1U) << "standIn=" << standIn;
    }
}
