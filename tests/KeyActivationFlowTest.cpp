// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Hermetic exercise of runKeyActivation (increment #1 = the signing-key
// activation flow is fully wired, but no LM plugin overrides activateSigningKey
// yet, so the real seam answers Unsupported and the flow passes that through as
// a well-formed CredentialOpResult). Every seam is a Fake; the flow runs
// synchronously on the test thread. The card is a scripted one, read through
// the production card view; the FakeCredentialManager carries out the
// mutation, so the open/install-provider prelude runs without card hardware.
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include "operations/KeyActivationFlow.h"
#include "operations/CardView.h"
#include "operations/CredentialListFlow.h" // recordDecisions
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/value/CardReadSnapshot.h> // seed the read cache for residency assertions
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/Agent/value/PinIdText.h>

#include "fakes/FakeCardViewSource.h"
#include "fakes/FakeCredentialManager.h"
#include "fakes/FakePrompter.h"
#include "fakes/CardScenarios.h"
#include "fakes/ScriptedCardPlugin.h"
#include <LibreSCRS/Agent/operations/LmSeams.h> // real routing seam for the deciding-plugin rig

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <gtest/gtest.h>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;

namespace {

// `session`, when given, is the session the holder opens: a test whose card
// keeps state on its session needs the activation to find it.
std::unique_ptr<CardSessionHolder> makeHolder(std::optional<LibreSCRS::SmartCard::OpenError> failWith = std::nullopt,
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

CardReadSnapshot makeReadSnapshotFixture()
{
    CardReadSnapshot snap;
    snap.cardType = "rs-eid";
    return snap;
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

// The listing of a card whose PIN protects one key, as the list flow would
// have produced it. The key's activatable is the capability gate: false means
// the card cannot activate it, so the flow must answer Unsupported WITHOUT
// ever raising a PIN prompt.
CredentialSnapshot makeSignSnapshot(const CardScenarios::CardScenario& card, bool keyActivatable,
                                    LibreSCRS::Plugin::KeyId key)
{
    CredentialRecord r;
    r.pin = card.pin;
    r.id = "0x92@app";
    r.kind = "sign";
    r.label = "Qualified Signature PIN";
    r.state = "operational";
    r.minLength = 4;
    r.maxLength = 8;
    r.protects = {key.bytes};
    CredentialSnapshot snapshot;
    snapshot.records.push_back(std::move(r));
    snapshot.keys.push_back(CredentialKey{.id = key, .activatable = keyActivatable, .pluginId = {}, .pin = card.pin});
    snapshot.version = 1;
    return snapshot;
}

CredentialSnapshot makeSignSnapshot(const CardScenarios::CardScenario& card, bool keyActivatable)
{
    return makeSignSnapshot(card, keyActivatable, card.key);
}

struct Harness
{
    // Set BEFORE run() to drive an acquire failure; the holder is built lazily.
    std::optional<LibreSCRS::SmartCard::OpenError> failWith;
    // The card in the reader: its PIN protects a key that waits for activation.
    CardScenarios::CardScenario card = CardScenarios::operationalPinKeyPendingActivatable();
    // Resolved candidate plugin list the holder hands the flow.
    CandidateList candidates = card.candidates();
    // The session the holder opens; empty for a fresh detached one.
    std::shared_ptr<LibreSCRS::SmartCard::CardSession> holderSession;
    std::unique_ptr<CardSessionHolder> holder;
    FakeCardViewSource cardViews;
    FakeCredentialManager credentials;
    // When set, run() binds THIS seam instead of `credentials` (the REAL
    // LmCredentialManager for the routing rig).
    CredentialManager* seamOverride = nullptr;
    // The client's leave to take a step on the key's PIN first.
    std::function<bool()> mayManage = [] { return true; };
    FakePrompter prompter;
    PromptSerializer serializer;
    CredentialCache cache;
    LibreSCRS::Agent::CredentialSnapshotCache snapshotCache;
    LibreSCRS::Agent::CardReadCache cardReadCache;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;
    std::string cardKey = "card-A";

    std::optional<CredentialSnapshot> snapshot = makeSignSnapshot(card, /*keyActivatable=*/true);
    // The key the request names.
    LibreSCRS::Plugin::KeyId key = card.key;

    Harness()
    {
        // A collectable SIGN PIN by default; the capability-gated tests never
        // reach it, the seam-driven tests do.
        prompter.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"123456"}, ""};
    }

    // Seed BOTH invalidatable caches for this card so a residency assertion can
    // check they are dropped (reached-card) or preserved (no card contact).
    void seedCaches()
    {
        snapshotCache.put(cardKey, CredentialSnapshot{});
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

    CredentialOpResult run()
    {
        holder = makeHolder(failWith, candidates, holderSession);
        return runKeyActivation(KeyActivationFlowDeps{
            .holder = *holder,
            .cardViews = cardViews,
            .credentials = seamOverride != nullptr ? *seamOverride : credentials,
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .snapshotCache = snapshotCache,
            .cardReadCache = cardReadCache,
            .phaseSink = phaseSink,
            .snapshot = snapshot,
            .key = key,
            .cardKey = "card-A",
            .requester = "test-client",
            .reader = "FakeReader",
            .artifact = "signing-key",
            .token = source.token(),
            .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
            .mayManageCredentials = mayManage,
        });
    }
};

bool promptedForPin(const FakePrompter& p)
{
    for (const auto k : p.calls) {
        if (k == FakePrompter::Kind::Pin) {
            return true;
        }
    }
    return false;
}

bool calledSeam(const FakeCredentialManager& c)
{
    for (const auto k : c.calls) {
        if (k == FakeCredentialManager::Call::ActivateSigningKey) {
            return true;
        }
    }
    return false;
}

} // namespace

// (1) Capability gate: a key the listing says cannot be activated answers Unsupported
// and NEVER prompts (prompt-before-capability is forbidden) — nor touches the
// seam.
TEST(KeyActivationFlow, NotActivatableAnswersUnsupportedWithoutPrompting)
{
    Harness h;
    h.snapshot = makeSignSnapshot(h.card, /*keyActivatable=*/false);

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_FALSE(promptedForPin(h.prompter)) << "must not prompt for a key that cannot be activated";
    EXPECT_FALSE(calledSeam(h.credentials)) << "must not reach the seam for a key that cannot be activated";
}

// (1b) A key the last listing does not know is still a valid request: it is
// answered Unsupported, with no prompt and without reading the card. So is
// every key when no listing ran at all.
TEST(KeyActivationFlow, UnknownKeyIsUnsupportedWithoutPrompt)
{
    for (const bool listed : {true, false}) {
        Harness h;
        h.key.bytes.fill(0x5A);
        if (!listed) {
            h.key = h.card.key;
            h.snapshot.reset();
        }
        h.seedCaches();

        const auto result = h.run();

        EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported) << "listed=" << listed;
        EXPECT_FALSE(promptedForPin(h.prompter)) << "must not prompt for a key the listing does not know";
        EXPECT_FALSE(calledSeam(h.credentials));
        EXPECT_TRUE(h.cardViews.reads.empty()) << "the card is not read for a key nobody listed";
        EXPECT_TRUE(h.snapshotPresent()) << "no card contact, so nothing is invalidated";
    }
}

// (2) LM base default (no plugin overrides activateSigningKey): keyActivatable,
// so the flow prompts and reaches the seam, which answers Unsupported — the
// flow passes that valid outcome through.
TEST(KeyActivationFlow, SeamUnsupportedPassesThrough)
{
    Harness h;
    h.credentials.activateSigningKeyResult =
        LibreSCRS::Plugin::PINResult{.outcome = LibreSCRS::Plugin::PINResultOutcome::Unsupported};

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(promptedForPin(h.prompter));
    EXPECT_TRUE(calledSeam(h.credentials));
}

// (3) A plugin that activates: outcome Ok; the collected SIGN PIN is exactly
// what reached the seam, for the key the request names.
TEST(KeyActivationFlow, SeamOkPassesThrough)
{
    Harness h;
    h.credentials.activateSigningKeyResult =
        LibreSCRS::Plugin::PINResult{.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok};

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_EQ(h.credentials.lastSignPin, LibreSCRS::Secure::String{"123456"})
        << "the prompted SIGN PIN must be the exact secret handed to activateSigningKey";
    EXPECT_EQ(h.credentials.lastKey, std::optional{h.card.key})
        << "the activation names the key of the request, not one the seam picks";
}

// (4) Wrong SIGN PIN: retriesLeft rides the result and is attributed to the PIN
// that was presented (the SIGN PIN — the only PIN in this flow).
TEST(KeyActivationFlow, InvalidPinCarriesRetriesForTheSignPin)
{
    Harness h;
    h.credentials.activateSigningKeyResult = LibreSCRS::Plugin::PINResult{
        .retriesLeft = 2, .blocked = false, .outcome = LibreSCRS::Plugin::PINResultOutcome::InvalidPin};

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::InvalidPin);
    ASSERT_TRUE(result.retriesLeft.has_value());
    EXPECT_EQ(*result.retriesLeft, 2);
}

// (5) VERIFY succeeded but the card-side ACTIVATE failed: the KeyActivationFailed
// outcome is preserved verbatim (its wire mapping is a later task's job).
TEST(KeyActivationFlow, KeyActivationFailedPreservesOutcome)
{
    Harness h;
    h.credentials.activateSigningKeyResult =
        LibreSCRS::Plugin::PINResult{.outcome = LibreSCRS::Plugin::PINResultOutcome::KeyActivationFailed};

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::KeyActivationFailed);
}

// (6) The user dismissed the SIGN PIN dialog: UserCancelled, and the seam is
// never touched (no card-side retry budget is spent on a cancel).
TEST(KeyActivationFlow, PromptCancelledSkipsTheSeam)
{
    Harness h;
    h.prompter.pinResult = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::UserCancelled);
    EXPECT_FALSE(calledSeam(h.credentials)) << "a cancelled prompt must not reach the seam";
}

// (6b) The prompter answered Ok with nothing typed. That is a dismissal, not a
// PIN: an empty VERIFY is only a status query, which a card already verified
// for this PIN answers as success. Nothing is sent and nothing cached is dropped.
TEST(KeyActivationFlow, AnEmptyPinIsADismissalAndSendsNoVerify)
{
    Harness h;
    h.seedCaches();
    h.prompter.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{}, ""};

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::UserCancelled);
    EXPECT_FALSE(calledSeam(h.credentials)) << "an empty PIN must not reach the card";
    EXPECT_TRUE(h.snapshotPresent()) << "no card contact, so nothing is invalidated";
}

// (7) A non-CardRemoved session-OPEN failure never reached the card: the outcome
// is the non-invalidating, non-card Unspecified (SAME as PinChangeFlow), and the
// snapshot + read caches are PRESERVED.
TEST(KeyActivationFlow, NonCardRemovedOpenFailurePreservesCachesAndYieldsUnspecified)
{
    Harness h;
    h.failWith = LibreSCRS::SmartCard::OpenError{LibreSCRS::SmartCard::OpenError::Kind::ReaderUnavailable,
                                                 LibreSCRS::LocalizedText{}, std::nullopt};
    h.seedCaches();
    ASSERT_TRUE(h.snapshotPresent());
    ASSERT_TRUE(h.readPresent());

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Unspecified) << "a pre-seam open failure is non-card Unspecified";
    EXPECT_TRUE(h.snapshotPresent()) << "no card contact: the snapshot must be preserved";
    EXPECT_TRUE(h.readPresent()) << "no card contact: the read cache must be preserved";
    EXPECT_FALSE(calledSeam(h.credentials)) << "the seam was never reached";
}

// (8) Reaching the seam drops the stale snapshot + read caches: an activation
// moves on-card state, so a cached view of the card must not outlive it.
TEST(KeyActivationFlow, ReachingTheSeamInvalidatesCaches)
{
    Harness h;
    h.credentials.activateSigningKeyResult =
        LibreSCRS::Plugin::PINResult{.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok};
    h.seedCaches();
    ASSERT_TRUE(h.snapshotPresent());
    ASSERT_TRUE(h.readPresent());

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_TRUE(calledSeam(h.credentials)) << "the seam was reached";
    EXPECT_FALSE(h.snapshotPresent()) << "an activation drops the stale snapshot";
    EXPECT_FALSE(h.readPresent()) << "reached-card invalidation drops the read cache too";
}

// The key is resolved on the card in the reader, and a key the card does
// not offer there is not activated: Unsupported, before any prompt.
TEST(KeyActivationFlow, AKeyTheCardDoesNotOfferIsUnsupportedWithoutPrompting)
{
    Harness h;
    LibreSCRS::Plugin::KeyId unoffered;
    unoffered.bytes.fill(0x5A);
    h.snapshot = makeSignSnapshot(h.card, /*keyActivatable=*/true, unoffered);
    h.key = unoffered;
    h.seedCaches();

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_FALSE(promptedForPin(h.prompter)) << "must not prompt for a key the card does not offer";
    EXPECT_FALSE(calledSeam(h.credentials));
    EXPECT_EQ(h.cardViews.reads, std::vector{CardViewPurpose::KeyUse}) << "the card is read once, for its keys";
    EXPECT_TRUE(h.snapshotPresent()) << "nothing changed on the card, so nothing is invalidated";
}

// Two plugins read one card. The activation goes to the plugin that decides
// for the key in the card view, and to no other: its Unsupported is the
// answer, though the other plugin would have carried the activation out.
// Drives the REAL LmCredentialManager over the scripted card.
TEST(KeyActivationFlow, ActivationGoesOnlyToThePluginThatDecidesForTheKey)
{
    namespace Scenarios = CardScenarios;
    Harness h;
    h.card = Scenarios::decidingPluginAnswersUnsupported();
    // A key is activated alone only with a PIN out of transport mode.
    auto& pin = h.card.card->pin(h.card.pin);
    pin.lifecycle = LibreSCRS::Plugin::PinState::Operational;
    pin.value = LibreSCRS::Secure::String{std::string{Scenarios::kPinValue}};
    h.candidates = h.card.candidates();
    h.snapshot = makeSignSnapshot(h.card, /*keyActivatable=*/true);
    h.key = h.card.key;
    h.prompter.pinResult =
        PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{std::string{Scenarios::kPinValue}}, ""};
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_EQ(h.card.card->log.count("scripted-first", CardEntry::ActivateSigningKey), 1u)
        << "the plugin that decides answers the activation";
    EXPECT_EQ(h.card.card->log.count("scripted-second", CardEntry::ActivateSigningKey), 0u)
        << "another plugin must not carry out a mutation for a key it does not decide";
    const auto key = h.card.publishedKey(h.card.key);
    ASSERT_TRUE(key.has_value());
    EXPECT_TRUE(key->activationPending) << "nothing was activated";
}

// --- the activation under the rules of secure messaging ----------------------
//
// Once a channel is up, the card gets the activation and nothing else: no
// list is read again, and the activation goes to the plugin that decided the
// key when the PINs were listed.

namespace {

namespace Scenarios = CardScenarios;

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

// The listing of @p card as the list flow makes it.
CredentialSnapshot listingOf(const Scenarios::CardScenario& card)
{
    const auto view =
        resolveCardView(*card.session, card.candidates(), CardViewPurpose::PinManagement, LibreSCRS::CancelToken{});
    const auto listing = LmCredentialManager{}.list(*view);
    CredentialSnapshot snapshot;
    snapshot.records = toCredentialRecords(listing.entries, listing.keys);
    snapshot.keys = toCredentialKeys(listing.keys);
    recordDecisions(snapshot.records, *view);
    snapshot.version = 1;
    return snapshot;
}

// What the listing says of the key of @p card.
const CredentialKey* listedKey(const CredentialSnapshot& snapshot, const Scenarios::CardScenario& card)
{
    for (const auto& key : snapshot.keys) {
        if (key.id == card.key) {
            return &key;
        }
    }
    return nullptr;
}

// The record of the PIN of the key of @p card in its listing.
const CredentialRecord* listedPin(const CredentialSnapshot& snapshot, const Scenarios::CardScenario& card)
{
    for (const auto& record : snapshot.records) {
        if (record.pin == card.pin) {
            return &record;
        }
    }
    return nullptr;
}

class KeyActivationUnderSecureMessaging : public ::testing::TestWithParam<CardScenarios::NamedScenario>
{};

} // namespace

TEST_P(KeyActivationUnderSecureMessaging, TheActivationIsTheOnlyCommandAndGoesToThePluginThatListedTheKey)
{
    Harness h;
    h.card = GetParam().make();
    Scenarios::Detail::keyWaitsForActivation(h.card, true);
    h.candidates = h.card.candidates();
    h.snapshot = listingOf(h.card);
    h.key = h.card.key;
    const CredentialKey* key = listedKey(*h.snapshot, h.card);
    ASSERT_NE(key, nullptr) << "the listing describes the key";
    ASSERT_TRUE(key->activatable) << "the listing offers the activation it then runs";
    ASSERT_NE(listedPin(*h.snapshot, h.card), nullptr);
    ASSERT_EQ(listedPin(*h.snapshot, h.card)->protects, std::vector{h.card.key.bytes});
    h.prompter.pinResult =
        PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{std::string{Scenarios::kPinValue}}, ""};
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;
    // The session the listing ran on is the one the activation finds.
    const auto session = h.card.session;
    h.holderSession = session;
    h.card.card->log.clear();

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_TRUE(h.cardViews.reads.empty()) << "no read of the card's lists";
    for (const auto entry : {CardEntry::GetPinList, CardEntry::ReadCertificates, CardEntry::ReadKeys}) {
        EXPECT_EQ(h.card.card->log.count(entry), 0U) << describe(h.card.card->log.calls());
    }
    EXPECT_EQ(h.card.card->log.count("scripted-first", CardEntry::ActivateSigningKey), 1U);
    // The whole of what the deciding plugin is asked: a new call -- a PIN
    // verified first, a state read, a second step -- fails here.
    std::vector<CardEntry> deciding;
    for (const CardCall& call : h.card.card->log.calls("scripted-first")) {
        deciding.push_back(call.entry);
    }
    EXPECT_EQ(deciding, std::vector{CardEntry::ActivateSigningKey}) << describe(h.card.card->log.calls());
    EXPECT_TRUE(h.card.card->log.calls("scripted-second").empty())
        << describe(h.card.card->log.calls("scripted-second"));
    const auto published = h.card.publishedKey(h.card.key);
    ASSERT_TRUE(published.has_value());
    EXPECT_FALSE(published->activationPending) << "the key of the card is active now";
}

INSTANTIATE_TEST_SUITE_P(EveryWay, KeyActivationUnderSecureMessaging, ::testing::ValuesIn(kSecureMessagingModes),
                         [](const ::testing::TestParamInfo<CardScenarios::NamedScenario>& info) {
                             return std::string{info.param.name};
                         });

// The listing names the key under two PIN records: first another PIN that
// lists the key among those it protects, then the PIN the key is under. The
// dialog names the key's own PIN, with its bounds -- the PIN the card
// verifies for the key -- and never the first record that mentions the key.
TEST(KeyActivationFlow, UnderSecureMessagingTheDialogNamesThePinTheKeyIsUnder)
{
    Harness h;
    h.card = Scenarios::secureMessagingAlreadyEstablished();
    Scenarios::Detail::keyWaitsForActivation(h.card, true);
    h.candidates = h.card.candidates();
    h.snapshot = listingOf(h.card);
    h.key = h.card.key;
    const CredentialRecord* own = listedPin(*h.snapshot, h.card);
    ASSERT_NE(own, nullptr);
    ASSERT_EQ(own->minLength, std::optional<int>{6});
    CredentialRecord other = *own;
    other.pin = Scenarios::Detail::kUserPin;
    other.id = pinIdText(other.pin).value();
    other.label = "Another PIN";
    other.minLength = 4;
    other.maxLength = 4;
    h.snapshot->records.insert(h.snapshot->records.begin(), std::move(other));
    h.prompter.pinResult =
        PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{std::string{Scenarios::kPinValue}}, ""};
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;
    h.holderSession = h.card.session;
    h.card.card->log.clear();

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    const auto& o = h.prompter.lastPinPromptOptions;
    EXPECT_EQ(o.pinId, pinIdText(h.card.pin).value()) << "the dialog names the PIN the card verifies";
    EXPECT_EQ(o.minLength, 6U);
    EXPECT_EQ(o.maxLength, 8U);
    EXPECT_EQ(h.card.card->log.count("scripted-first", CardEntry::ActivateSigningKey), 1U)
        << describe(h.card.card->log.calls());
}

// The listing names the key under two records of the same PIN. Which of the
// two the card means is not known, so neither is picked by the order of the
// list: the activation is not offered, and nothing is asked or sent.
TEST(KeyActivationFlow, UnderSecureMessagingTwoRecordsOfTheKeysPinOfferNoActivation)
{
    Harness h;
    h.card = Scenarios::secureMessagingAlreadyEstablished();
    Scenarios::Detail::keyWaitsForActivation(h.card, true);
    h.candidates = h.card.candidates();
    h.snapshot = listingOf(h.card);
    h.key = h.card.key;
    const CredentialRecord* own = listedPin(*h.snapshot, h.card);
    ASSERT_NE(own, nullptr);
    ASSERT_NE(listedKey(*h.snapshot, h.card), nullptr);
    ASSERT_TRUE(listedKey(*h.snapshot, h.card)->activatable);
    CredentialRecord twin = *own;
    twin.label = "The same PIN, listed again";
    twin.minLength = 4;
    twin.maxLength = 4;
    h.snapshot->records.push_back(std::move(twin));
    h.prompter.pinResult =
        PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{std::string{Scenarios::kPinValue}}, ""};
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;
    h.holderSession = h.card.session;
    h.card.card->log.clear();

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(h.prompter.calls.empty()) << "no dialog of any kind";
    EXPECT_TRUE(h.cardViews.reads.empty());
    EXPECT_TRUE(h.card.card->log.calls().empty()) << describe(h.card.card->log.calls());
}

// A channel that comes up after a plain listing puts the activation under the
// rules of secure messaging all the same: the session carries it, or a
// plugin now says the card asks for one. No list is read, and the activation
// goes to the plugin the listing recorded.
TEST(KeyActivationFlow, SecureMessagingThatCameUpAfterThePlainListingReadsNoList)
{
    for (const bool standIn : {true, false}) {
        Harness h;
        h.card = Scenarios::Detail::twoPluginCard();
        Scenarios::Detail::keyWaitsForActivation(h.card, true);
        h.candidates = h.card.candidates();
        h.snapshot = listingOf(h.card);
        h.key = h.card.key;
        ASSERT_NE(listedPin(*h.snapshot, h.card), nullptr);
        ASSERT_FALSE(listedPin(*h.snapshot, h.card)->listedUnderSecureMessaging) << "the listing ran in plain";
        ASSERT_NE(listedKey(*h.snapshot, h.card), nullptr);
        ASSERT_TRUE(listedKey(*h.snapshot, h.card)->activatable);
        if (standIn) {
            LibreSCRS::SmartCard::Testing::installStandInChannel(
                *h.card.session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);
        } else {
            h.card.plugin(0).script.preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
        }
        h.prompter.pinResult =
            PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{std::string{Scenarios::kPinValue}}, ""};
        LmCredentialManager realSeam;
        h.seamOverride = &realSeam;
        h.holderSession = h.card.session;
        h.card.card->log.clear();

        const auto result = h.run();

        EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << "standIn=" << standIn;
        EXPECT_TRUE(h.cardViews.reads.empty()) << "standIn=" << standIn;
        for (const auto entry : {CardEntry::GetPinList, CardEntry::ReadCertificates, CardEntry::ReadKeys}) {
            EXPECT_EQ(h.card.card->log.count(entry), 0U) << "standIn=" << standIn << describe(h.card.card->log.calls());
        }
        EXPECT_EQ(h.card.card->log.count(CardEntry::ActivateSigningKey), 1U) << "standIn=" << standIn;
        EXPECT_EQ(h.card.card->log.count("scripted-first", CardEntry::ActivateSigningKey), 1U) << "standIn=" << standIn;
    }
}

// --- before the activation: the state of the PIN ------------------------------

namespace {

// The card in the reader is @p card, listed with its key on offer for
// activation.
void putIn(Harness& h, Scenarios::CardScenario card)
{
    h.card = std::move(card);
    h.candidates = h.card.candidates();
    h.snapshot = makeSignSnapshot(h.card, /*keyActivatable=*/true);
    h.key = h.card.key;
    h.card.card->log.clear();
}

std::size_t mutations(const Scenarios::CardScenario& card)
{
    std::size_t n = 0;
    for (const auto& call : card.card->log.calls()) {
        n += (call.entry == CardEntry::ChangePin || call.entry == CardEntry::UnblockPin ||
              call.entry == CardEntry::ActivateTransportPin || call.entry == CardEntry::ActivateSigningKey)
                 ? 1U
                 : 0U;
    }
    return n;
}

} // namespace

TEST(KeyActivationFlow, PromptNamesThePinTheKeyTheCardAndRetries)
{
    Harness h;
    putIn(h, Scenarios::operationalPinKeyPendingActivatable());
    h.prompter.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{Scenarios::kPinValue}, ""};
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    const auto& o = h.prompter.lastPinPromptOptions;
    EXPECT_EQ(o.purpose, LibreSCRS::PrompterWire::PromptPurpose::ActivateKey);
    EXPECT_EQ(o.pinKind, "sign");
    EXPECT_EQ(o.pinId, pinIdText(h.card.pin).value());
    EXPECT_EQ(o.keyLabel, "Signature key");
    EXPECT_EQ(o.cardLabel, "Signature key") << "the holder's name, never the reader's";
    EXPECT_EQ(o.retriesLeft, std::optional<std::uint32_t>{3});
    EXPECT_EQ(o.minLength, 6U);
    EXPECT_EQ(o.maxLength, 8U);
}

// The PIN has to be changed before the key can be: the change comes first,
// then the dialog that activates the key.
TEST(KeyActivationFlow, ActivatesTheKeyThenAsksToUse)
{
    Harness h;
    auto card = Scenarios::pinNeedsChangeChangeable();
    Scenarios::Detail::keyWaitsForActivation(card, true);
    putIn(h, std::move(card));
    h.prompter.pinChangeResult =
        PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{Scenarios::kPinValue},
                              LibreSCRS::Secure::String{Scenarios::kNewPinValue}, ""};
    h.prompter.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{Scenarios::kNewPinValue}, ""};
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_EQ(h.prompter.calls, (std::vector{FakePrompter::Kind::PinChange, FakePrompter::Kind::Pin}));
    EXPECT_EQ(h.card.card->log.count("scripted-first", CardEntry::ChangePin), 1u);
    EXPECT_EQ(h.card.card->log.count("scripted-first", CardEntry::ActivateSigningKey), 1u);
    const auto key = h.card.publishedKey(h.card.key);
    ASSERT_TRUE(key.has_value());
    EXPECT_FALSE(key->activationPending);
}

TEST(KeyActivationFlow, InactiveKeyEndsWithTheChannelsOwnRefusal)
{
    // Listed for activation; the card read now says the key cannot be.
    Harness h;
    putIn(h, Scenarios::operationalPinKeyPendingNotActivatable());
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_EQ(h.prompter.calls, (std::vector{FakePrompter::Kind::Notice}));
    EXPECT_EQ(h.prompter.lastNoticeKind, LibreSCRS::PrompterWire::NoticeKind::KeyNotActive);
    EXPECT_EQ(mutations(h.card), 0U);
}

TEST(KeyActivationFlow, BlockedPinEndsBlockedWithANotice)
{
    Harness h;
    auto card = Scenarios::blockedPinNoRecovery();
    Scenarios::Detail::keyWaitsForActivation(card, true);
    putIn(h, std::move(card));
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Blocked);
    EXPECT_EQ(h.prompter.calls, (std::vector{FakePrompter::Kind::Notice}));
    EXPECT_EQ(mutations(h.card), 0U);
}

TEST(KeyActivationFlow, ManageDeniedOffersNoPreparation)
{
    Harness h;
    auto card = Scenarios::pinNeedsChangeChangeable();
    Scenarios::Detail::keyWaitsForActivation(card, true);
    putIn(h, std::move(card));
    h.mayManage = [] { return false; };
    LmCredentialManager realSeam;
    h.seamOverride = &realSeam;

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_EQ(h.prompter.calls, (std::vector{FakePrompter::Kind::Notice}));
    EXPECT_EQ(h.prompter.lastNoticeKind, LibreSCRS::PrompterWire::NoticeKind::PinNeedsChange);
    EXPECT_EQ(mutations(h.card), 0U);
}

// --- a channel that rises in the step before the activation -----------------

namespace {

// The production seam, with a card that raises its channel inside a step,
// unannounced: the session carries secure messaging from that call on.
class ChannelRaisingSeam final : public CredentialManager
{
public:
    CredentialListing list(const CardView& view) override
    {
        return m_seam.list(view);
    }
    LibreSCRS::Plugin::PINResult changePIN(LibreSCRS::SmartCard::CardSession& session,
                                           const LibreSCRS::Plugin::CardPlugin& plugin,
                                           const LibreSCRS::Plugin::PinId& pin, const LibreSCRS::Secure::String& oldPin,
                                           const LibreSCRS::Secure::String& newPin) override
    {
        auto answer = m_seam.changePIN(session, plugin, pin, oldPin, newPin);
        raise(session);
        return answer;
    }
    LibreSCRS::Plugin::PINResult unblockPIN(LibreSCRS::SmartCard::CardSession& session,
                                            const LibreSCRS::Plugin::CardPlugin& plugin,
                                            const LibreSCRS::Plugin::PinId& pin, const LibreSCRS::Plugin::PinId& puk,
                                            const LibreSCRS::Secure::String& pukValue,
                                            const LibreSCRS::Secure::String& newPin) override
    {
        auto answer = m_seam.unblockPIN(session, plugin, pin, puk, pukValue, newPin);
        raise(session);
        return answer;
    }
    LibreSCRS::Plugin::PINResult activateTransportPin(LibreSCRS::SmartCard::CardSession& session,
                                                      const LibreSCRS::Plugin::CardPlugin& plugin,
                                                      const LibreSCRS::Plugin::PinId& pin,
                                                      const LibreSCRS::Secure::String& transportValue,
                                                      const LibreSCRS::Secure::String& newPin) override
    {
        auto answer = m_seam.activateTransportPin(session, plugin, pin, transportValue, newPin);
        raise(session);
        return answer;
    }
    LibreSCRS::Plugin::PINResult activateSigningKey(LibreSCRS::SmartCard::CardSession& session,
                                                    const LibreSCRS::Plugin::CardPlugin& plugin,
                                                    const LibreSCRS::Plugin::KeyId& key,
                                                    const LibreSCRS::Secure::String& signPin) override
    {
        return m_seam.activateSigningKey(session, plugin, key, signPin);
    }

private:
    static void raise(LibreSCRS::SmartCard::CardSession& session)
    {
        LibreSCRS::SmartCard::Testing::installStandInChannel(
            session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);
    }
    LmCredentialManager m_seam;
};

} // namespace

// The change the PIN needed raised the card's channel: nothing is read under
// it, and the activation follows with no count of tries in its dialog.
TEST(KeyActivationFlow, AChannelThatRisesInTheChangeReadsNothingAfterIt)
{
    Harness h;
    auto card = Scenarios::pinNeedsChangeChangeable();
    Scenarios::Detail::keyWaitsForActivation(card, true);
    putIn(h, std::move(card));
    h.holderSession = h.card.session;
    h.prompter.pinChangeResult =
        PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{Scenarios::kPinValue},
                              LibreSCRS::Secure::String{Scenarios::kNewPinValue}, ""};
    h.prompter.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{Scenarios::kNewPinValue}, ""};
    ChannelRaisingSeam seam;
    h.seamOverride = &seam;

    const auto result = h.run();

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << describe(h.card.card->log.calls());
    EXPECT_EQ(h.prompter.calls, (std::vector{FakePrompter::Kind::PinChange, FakePrompter::Kind::Pin}));
    EXPECT_EQ(h.cardViews.reads.size(), 1U) << "only the read before the step";
    EXPECT_EQ(h.card.card->log.count(CardEntry::ActivateSigningKey), 1U);
    EXPECT_EQ(h.prompter.lastPinPromptOptions.retriesLeft, std::nullopt);
}

// The transport PIN taken into use raised the card's channel. What the read
// before said of that PIN no longer holds: the activation is not refused for
// a transport state the step ended.
TEST(KeyActivationFlow, AChannelThatRisesInTheTransportStepStillActivatesTheKey)
{
    Harness h;
    auto card = Scenarios::transportPinActivatableKeyActive();
    card.card->key(card.key).record.activatable = true;
    putIn(h, std::move(card));
    h.holderSession = h.card.session;
    h.prompter.pinChangeResult =
        PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{Scenarios::kTransportValue},
                              LibreSCRS::Secure::String{Scenarios::kNewPinValue}, ""};
    h.prompter.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{Scenarios::kNewPinValue}, ""};
    ChannelRaisingSeam seam;
    h.seamOverride = &seam;

    (void)h.run();

    EXPECT_EQ(h.prompter.calls, (std::vector{FakePrompter::Kind::PinChange, FakePrompter::Kind::Pin}));
    EXPECT_EQ(h.cardViews.reads.size(), 1U) << "only the read before the step";
    EXPECT_EQ(h.card.card->log.count(CardEntry::ActivateTransportPin), 1U);
    EXPECT_EQ(h.card.card->log.count(CardEntry::ActivateSigningKey), 1U) << describe(h.card.card->log.calls());
    EXPECT_EQ(h.prompter.lastPinPromptOptions.retriesLeft, std::nullopt);
}
