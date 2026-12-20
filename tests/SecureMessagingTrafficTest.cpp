// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// What the card is asked while its session runs under secure messaging.
//
// A plain command under secure messaging ends the channel, and a card that
// stays in it answers the next one with an error. Wrapping every command is
// the card session's work: these tests cannot see a command, only the plugin
// calls that lead to one. What they hold is the agent's part: under secure
// messaging each flow calls only the plugin entries a flow called before --
// the certificates of each candidate up to the first that has some, that
// candidate's keys, the operation and the deposit of its PIN -- and nothing
// of any candidate after it. No list of PINs, no state, no step.
//
// Every flow runs through production code: the card view, the preparation
// before the PIN, the signer and its engine, the raw operations. Each test
// compares the whole call log with the calls it allows, so a call nobody
// listed fails it.
#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/config/ConfigStore.h>
#include <LibreSCRS/Agent/crypto/Mechanism.h>
#include <LibreSCRS/Agent/operations/BatchSignFlow.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/CertReadFlow.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/operations/OperationBase.h> // OperationPhaseSink
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/operations/SignFlow.h>
#include <LibreSCRS/Agent/operations/SigningEngineProvider.h>
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/Agent/value/PinIdText.h>
#include "operations/CardView.h"
#include "operations/CredentialListFlow.h" // recordDecisions
#include "operations/LmRawCrypto.h"        // bindLmRawCrypto
#include "operations/RawCryptoFlow.h"
#include "util/Sha256Hex.h"

#include "TestCertMint.h"
#include "fakes/CardScenarios.h"
#include "fakes/FakeCardViewSource.h"
#include "fakes/ScratchDir.h"
#include "fakes/ScriptedCardPlugin.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <ostream>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
namespace Scenarios = LibreSCRS::Agent::Operations::CardScenarios;
using LibreSCRS::PrompterWire::NoticeKind;
using LibreSCRS::PrompterWire::PromptPurpose;
using Scenarios::CardScenario;

namespace {

constexpr std::string_view kFirst = "scripted-first";
constexpr std::string_view kSecond = "scripted-second";

// --- the flows -------------------------------------------------------------------

enum class Flow : std::uint8_t { CertificateList, Sign, Batch, RawSign, RawDerive };

constexpr Flow kEveryFlow[] = {Flow::CertificateList, Flow::Sign, Flow::Batch, Flow::RawSign, Flow::RawDerive};
constexpr Flow kEveryOperation[] = {Flow::Sign, Flow::Batch, Flow::RawSign, Flow::RawDerive};

std::string_view nameOf(Flow flow)
{
    switch (flow) {
    case Flow::CertificateList:
        return "certificate list";
    case Flow::Sign:
        return "sign";
    case Flow::Batch:
        return "batch";
    case Flow::RawSign:
        return "raw sign";
    case Flow::RawDerive:
        return "raw derive";
    }
    return "?";
}

// The two documents of a batch.
constexpr std::size_t kBatchDocuments = 2;

// How often a request of @p flow reads the card: once, and a batch once per
// document, each signature against the card in the reader then.
std::size_t readsOf(Flow flow)
{
    return flow == Flow::Batch ? kBatchDocuments : 1U;
}

// The reads of the card a request of @p flow makes: a listing of
// certificates, or the use of a key at each read of an operation.
[[nodiscard]] std::vector<CardViewPurpose> readsFor(Flow flow)
{
    return std::vector<CardViewPurpose>(
        readsOf(flow), flow == Flow::CertificateList ? CardViewPurpose::CertificateListing : CardViewPurpose::KeyUse);
}

// What the plugin that decides is asked under secure messaging, in order: at
// each of @p reads its certificates and its keys, then, for an operation, the
// PIN deposited and the operation itself. A batch the card stops reads fewer
// than its documents. With @p refused, the card refused every operation of
// the request, and each is followed by the erase of its deposit, which
// reaches no card.
std::vector<CardEntry> decidingCalls(Flow flow, std::size_t reads, bool refused = false)
{
    std::vector<CardEntry> calls;
    for (std::size_t i = 0; i < reads; ++i) {
        calls.insert(calls.end(), {CardEntry::ReadCertificates, CardEntry::ReadKeys});
        switch (flow) {
        case Flow::CertificateList:
            break;
        case Flow::Sign:
        case Flow::Batch:
        case Flow::RawSign:
            calls.insert(calls.end(), {CardEntry::DepositPin, CardEntry::Sign});
            if (refused) {
                calls.push_back(CardEntry::DepositPin);
            }
            break;
        case Flow::RawDerive:
            calls.insert(calls.end(), {CardEntry::DepositPin, CardEntry::Decipher});
            if (refused) {
                calls.push_back(CardEntry::DepositPin);
            }
            break;
        }
    }
    return calls;
}

std::vector<CardEntry> decidingCalls(Flow flow)
{
    return decidingCalls(flow, readsOf(flow));
}

// Every entry a flow may call under secure messaging: the certificates, the
// keys, the operation and the deposit, and nothing else.
std::set<CardEntry> allowedEntries(Flow flow)
{
    const auto calls = decidingCalls(flow);
    return {calls.begin(), calls.end()};
}

// --- the prompter ----------------------------------------------------------------

struct Asked
{
    enum class Form : std::uint8_t { Pin, PinChange, Notice, Can, Mrz } form;
    PromptOptions options;
    std::optional<NoticeKind> notice;
};

// Answers every PIN dialog with `pin`, and records every dialog with its
// options. A step's dialog is answered too: a test that sees one fails on
// the log, not on a dialog left hanging.
class RecordingPrompter final : public PrompterClientBase
{
public:
    std::vector<Asked> log;
    std::string pin{Scenarios::kPinValue};

    PromptResult requestPin(const PromptOptions& options) override
    {
        log.push_back({Asked::Form::Pin, options, std::nullopt});
        return {PromptStatus::Ok, LibreSCRS::Secure::String{pin}, ""};
    }
    PinChangePromptResult requestPinChange(const PromptOptions& options) override
    {
        log.push_back({Asked::Form::PinChange, options, std::nullopt});
        return {PromptStatus::Ok, LibreSCRS::Secure::String{pin}, LibreSCRS::Secure::String{Scenarios::kNewPinValue},
                ""};
    }
    PromptStatus showNotice(NoticeKind kind, const PromptOptions& options) override
    {
        log.push_back({Asked::Form::Notice, options, kind});
        return PromptStatus::Ok;
    }
    PromptResult requestCan(const PromptOptions& options) override
    {
        log.push_back({Asked::Form::Can, options, std::nullopt});
        return {PromptStatus::Error, std::nullopt, "no access number here"};
    }
    PromptResult requestMrz(const PromptOptions& options) override
    {
        log.push_back({Asked::Form::Mrz, options, std::nullopt});
        return {PromptStatus::Error, std::nullopt, "no MRZ here"};
    }

    [[nodiscard]] std::vector<const Asked*> of(Asked::Form form) const
    {
        std::vector<const Asked*> out;
        for (const auto& asked : log) {
            if (asked.form == form) {
                out.push_back(&asked);
            }
        }
        return out;
    }
};

class NullPhaseSink final : public OperationPhaseSink
{
public:
    void setPhase(std::uint32_t) noexcept override {}
};

class AdvisoryTrust final : public TrustVerifier
{
public:
    TrustVerdict verify(std::span<const std::uint8_t>, std::span<const std::vector<std::uint8_t>>) override
    {
        return {CertTrustStatus::Unknown, {}};
    }
};

std::unique_ptr<CardSessionHolder> holderOver(const CardScenario& card)
{
    auto factory = [session = card.session](const std::string&)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return session;
    };
    auto resolver = [candidates = card.candidates()](std::span<const std::uint8_t>,
                                                     LibreSCRS::SmartCard::CardSession&) { return candidates; };
    return std::make_unique<CardSessionHolder>("Scripted reader", std::move(factory), std::move(resolver));
}

// The snapshot the list flow keeps of @p card, read as it reads it.
CredentialSnapshot listingOf(const CardScenario& card)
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

// An ECDH peer on the card key's curve.
std::vector<std::uint8_t> peerPoint()
{
    return LibreSCRS::Agent::Test::encodedPublicPoint(LibreSCRS::Agent::Test::ecKey("P-256").get());
}

// One card and everything a flow runs through, the signing engine included.
class Rig
{
public:
    explicit Rig(CardScenario scenario)
        : card(std::move(scenario)), m_dir(LibreSCRS::Agent::Testing::makeScratchDir("la-sm-traffic")),
          m_config(m_dir / "agent.conf", m_dir / "cache")
    {
        (void)m_config.setTsaUrls(std::vector<std::string>{});
        m_engine = std::make_unique<SigningEngineProvider>(m_config);
        m_signer = std::make_unique<LmSigner>(*m_engine);
    }
    ~Rig()
    {
        m_signer.reset();
        m_engine.reset();
        std::error_code ignored;
        std::filesystem::remove_all(m_dir, ignored);
    }
    Rig(const Rig&) = delete;
    Rig& operator=(const Rig&) = delete;

    CardScenario card;
    FakeCardViewSource cardViews;
    RecordingPrompter prompter;
    // The card's latest listing, as the agent keeps it; none: never listed.
    std::optional<CredentialSnapshot> listing;

    [[nodiscard]] bool engineReady() const
    {
        return m_engine->snapshot().engine != nullptr;
    }

    // Runs @p flow once, as a new request; whether it ended Ok.
    bool run(Flow flow)
    {
        m_holder = holderOver(card);
        switch (flow) {
        case Flow::CertificateList:
            return certificateList();
        case Flow::Sign:
            return sign();
        case Flow::Batch:
            return batch();
        case Flow::RawSign:
            return raw(Mechanism::EcdsaSign, std::vector<std::uint8_t>(32, 0x5A));
        case Flow::RawDerive:
            return raw(Mechanism::EcdhDerive, peerPoint());
        }
        return false;
    }

private:
    SignParams params() const
    {
        SignParams p;
        p.certId = sha256Hex(card.certificate);
        p.inputDocument = {'a', ' ', 'd', 'o', 'c', 'u', 'm', 'e', 'n', 't'};
        p.format = "cades";
        p.level = "b-b";
        p.packaging = "enveloped";
        return p;
    }

    bool certificateList()
    {
        CertReadFlow flow{CertReadFlowDeps{
            .holder = *m_holder,
            .cardViews = cardViews,
            .certReader = m_certReader,
            .trustVerifier = m_trust,
            .prompter = prompter,
            .serializer = m_serializer,
            .cache = m_cache,
            .phaseSink = m_phaseSink,
            .cardKey = "card-A",
            .reader = "Scripted reader",
            .requester = "test-client",
            .artifact = "certificates",
            .token = m_source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
        }};
        const auto result = flow.run();
        return result.outcome == CertReadFlow::Outcome::Ok && !result.certs.empty();
    }

    bool sign()
    {
        SignFlow flow{SignFlowDeps{
            .holder = *m_holder,
            .cardViews = cardViews,
            .signer = *m_signer,
            .credentialManager = m_credentials,
            .prompter = prompter,
            .serializer = m_serializer,
            .cache = m_cache,
            .phaseSink = m_phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .params = params(),
            .token = m_source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
            .mayManageCredentials = [] { return true; },
            .cardChanged = [] {},
            .listing = [this] { return listing; },
        }};
        return flow.run().outcome == SignFlow::Outcome::Ok;
    }

    bool batch()
    {
        std::vector<BatchDocumentInput> documents;
        for (std::size_t i = 0; i < kBatchDocuments; ++i) {
            documents.push_back(BatchDocumentInput{"document-" + std::to_string(i) + ".bin",
                                                   {'d', 'o', 'c', static_cast<std::uint8_t>('0' + i)}});
        }
        BatchSignFlow flow{BatchSignFlowDeps{
            .holder = *m_holder,
            .cardViews = cardViews,
            .signer = *m_signer,
            .credentialManager = m_credentials,
            .prompter = prompter,
            .serializer = m_serializer,
            .cache = m_cache,
            .phaseSink = m_phaseSink,
            .pinHolder = m_pinHolder,
            .cardKey = "card-A",
            .requester = "test-client",
            .params = params(),
            .documents = std::move(documents),
            .token = m_source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
            .mayManageCredentials = [] { return true; },
            .cardChanged = [] {},
            .listing = [this] { return listing; },
        }};
        return flow.run().outcome == BatchSignFlow::Outcome::Ok;
    }

    bool raw(Mechanism mechanism, const std::vector<std::uint8_t>& input)
    {
        RawCryptoFlowDeps deps{
            .holder = *m_holder,
            .cardViews = cardViews,
            .credentialManager = m_credentials,
            .prompter = prompter,
            .serializer = m_serializer,
            .cache = m_cache,
            .phaseSink = m_phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .key = card.key,
            .preflight = {},
            .signOp = {},
            .decryptOp = {},
            .deriveOp = {},
            .token = m_source.token(),
            .anyPinVerified = {},
            .isPinVerified = {},
            .markPinVerified = {},
            .clearPinVerified = {},
            .allowPrompt = [] { return true; },
            .promptBudgetLeft = [] { return true; },
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
            .mayManageCredentials = [] { return true; },
            .cardChanged = [] {},
            .listing = [this] { return listing; },
        };
        bindLmRawCrypto(deps);
        RawCryptoFlow flow{std::move(deps)};
        const auto result = mechanism == Mechanism::EcdhDerive ? flow.runDerive(input) : flow.runSign(mechanism, input);
        return result.outcome == RawCryptoFlow::Outcome::Ok;
    }

    std::filesystem::path m_dir;
    Config::ConfigStore m_config;
    std::unique_ptr<SigningEngineProvider> m_engine;
    std::unique_ptr<LmSigner> m_signer;
    std::unique_ptr<CardSessionHolder> m_holder;
    LmCertificateReader m_certReader;
    AdvisoryTrust m_trust;
    LmCredentialManager m_credentials;
    PromptSerializer m_serializer;
    CredentialCache m_cache;
    NullPhaseSink m_phaseSink;
    LibreSCRS::CancelSource m_source;
    BatchPinHolder m_pinHolder;
};

// --- the ways a session comes to run under secure messaging -----------------------

// A card under secure messaging, and which of its candidates the rules let a
// flow reach: those it passes over with one certificate read, the one that
// decides, and every other, which nothing may touch.
struct SecureMessagingCard
{
    std::string_view name;
    CardScenario (*make)();
    std::vector<std::string_view> passedOver;
    std::string_view deciding;
};

void PrintTo(const SecureMessagingCard& card, std::ostream* os)
{
    *os << card.name;
}

// (a) the channel is there before the first call.
const SecureMessagingCard kEstablished{"established", &Scenarios::secureMessagingAlreadyEstablished, {}, kFirst};
// (b) the first certificate read raises it, and the card said it would.
const SecureMessagingCard kLiveAnnounced{"liveAnnounced", &Scenarios::firstReadRaisesLiveChannelAnnounced, {}, kFirst};
const SecureMessagingCard kFailedAnnounced{
    "failedAnnounced", &Scenarios::firstReadRaisesFailedChannelAnnounced, {}, kFirst};
// (c) the first certificate read raises it, and nobody said it would.
const SecureMessagingCard kLiveUnannounced{
    "liveUnannounced", &Scenarios::firstReadRaisesLiveChannelUnannounced, {}, kFirst};
const SecureMessagingCard kFailedUnannounced{
    "failedUnannounced", &Scenarios::firstReadRaisesFailedChannelUnannounced, {}, kFirst};
// (d) the card asks for a channel and none comes up.
const SecureMessagingCard kRequiredNoCertificates{
    "requiredFirstWithoutCertificates", &Scenarios::channelRequiredFirstCandidateWithoutCertificates, {}, kSecond};
const SecureMessagingCard kRequiredReadFails{
    "requiredFirstReadFails", &Scenarios::channelRequiredFirstReadFailsBeforeChannel, {kFirst}, kSecond};
// (e) the first candidate raises the channel and has nothing.
const SecureMessagingCard kEmptyFirstView{
    "emptyFirstView", &Scenarios::emptyFirstViewUnderSecureMessaging, {kFirst}, kSecond};

const std::vector<SecureMessagingCard> kEverySecureMessagingCard{
    kEstablished,       kLiveAnnounced,          kFailedAnnounced,   kLiveUnannounced,
    kFailedUnannounced, kRequiredNoCertificates, kRequiredReadFails, kEmptyFirstView,
};

std::string testNameOf(const ::testing::TestParamInfo<SecureMessagingCard>& info)
{
    return std::string{info.param.name};
}

[[nodiscard]] std::vector<CardEntry> entriesOf(const CardScenario& card, std::string_view pluginId)
{
    std::vector<CardEntry> out;
    for (const auto& call : card.card->log.calls(pluginId)) {
        out.push_back(call.entry);
    }
    return out;
}

// The whole log of one request of @p flow against what the rules allow: every
// call is one of the calls listed for its candidate, a candidate passed over
// had its certificates read once and nothing else, the deciding one exactly
// the calls of the flow, and every other candidate nothing at all. @p reads:
// how often the request read the card; by default every read of the flow.
void expectOnlyTheAllowedCalls(const CardScenario& card, const SecureMessagingCard& sm, Flow flow,
                               std::optional<std::size_t> reads = std::nullopt, bool refused = false)
{
    const std::size_t times = reads.value_or(readsOf(flow));
    SCOPED_TRACE(std::string{nameOf(flow)});
    const auto allowed = allowedEntries(flow);
    for (const CardCall& call : card.card->log.calls()) {
        const bool passedOver = std::ranges::find(sm.passedOver, call.pluginId) != sm.passedOver.end();
        if (passedOver) {
            EXPECT_EQ(call.entry, CardEntry::ReadCertificates) << "a candidate passed over: " << describe(call);
        } else if (call.pluginId == sm.deciding) {
            EXPECT_TRUE(allowed.contains(call.entry)) << "not a call of this flow: " << describe(call);
        } else {
            ADD_FAILURE() << "a candidate after the first with data: " << describe(call);
        }
    }
    for (const auto passed : sm.passedOver) {
        EXPECT_EQ(entriesOf(card, passed), std::vector<CardEntry>(times, CardEntry::ReadCertificates))
            << passed << ": one certificate read for each read of the card";
    }
    const auto deciding = card.card->log.calls(sm.deciding);
    EXPECT_EQ(entriesOf(card, sm.deciding), decidingCalls(flow, times, refused)) << describe(deciding);
    // An erase of a deposit follows an operation, and carries no value.
    for (std::size_t i = 1; i < deciding.size(); ++i) {
        if (deciding[i].entry == CardEntry::DepositPin &&
            (deciding[i - 1].entry == CardEntry::Sign || deciding[i - 1].entry == CardEntry::Decipher)) {
            EXPECT_EQ(deciding[i].valueLengths, std::vector<std::size_t>{0}) << "an erase: " << describe(deciding);
        }
    }
    EXPECT_EQ(card.card->log.count(CardEntry::GetPinList), 0U);
}

[[nodiscard]] std::size_t mutations(const CardScenario& card)
{
    std::size_t n = 0;
    for (const auto entry : {CardEntry::ChangePin, CardEntry::UnblockPin, CardEntry::ActivateTransportPin,
                             CardEntry::ActivateSigningKey}) {
        n += card.card->log.count(entry);
    }
    return n;
}

} // namespace

// --- each flow, under each way to secure messaging ------------------------------

TEST(SecureMessagingTraffic, CertificateListUnderSecureMessagingReadsOnlyTheFirstView)
{
    for (const auto& sm : kEverySecureMessagingCard) {
        SCOPED_TRACE(std::string{sm.name});
        Rig rig{sm.make()};

        EXPECT_TRUE(rig.run(Flow::CertificateList)) << "the certificates are listed as they were";
        expectOnlyTheAllowedCalls(rig.card, sm, Flow::CertificateList);
        EXPECT_EQ(rig.cardViews.reads, readsFor(Flow::CertificateList)) << "the card is read once";
        EXPECT_TRUE(rig.prompter.log.empty());
    }
}

TEST(SecureMessagingTraffic, SignUnderSecureMessagingCallsOnlyCertificatesKeysDepositAndSign)
{
    for (const auto& sm : kEverySecureMessagingCard) {
        for (const Flow flow : {Flow::Sign, Flow::Batch}) {
            SCOPED_TRACE(std::string{sm.name} + ", " + std::string{nameOf(flow)});
            Rig rig{sm.make()};
            ASSERT_TRUE(rig.engineReady());

            EXPECT_TRUE(rig.run(flow));
            expectOnlyTheAllowedCalls(rig.card, sm, flow);
            EXPECT_EQ(rig.cardViews.reads, readsFor(flow)) << "no read but the signature's own";
            EXPECT_EQ(rig.prompter.of(Asked::Form::Pin).size(), 1U) << "one PIN dialog, of the operation";
            EXPECT_EQ(rig.prompter.log.size(), 1U);
        }
    }
}

TEST(SecureMessagingTraffic, RawSignUnderSecureMessagingCallsOnlyCertificatesKeysDepositAndSign)
{
    for (const auto& sm : kEverySecureMessagingCard) {
        SCOPED_TRACE(std::string{sm.name});
        Rig rig{sm.make()};

        EXPECT_TRUE(rig.run(Flow::RawSign));
        expectOnlyTheAllowedCalls(rig.card, sm, Flow::RawSign);
        EXPECT_EQ(rig.cardViews.reads, readsFor(Flow::RawSign));
        EXPECT_EQ(rig.prompter.of(Asked::Form::Pin).size(), 1U);
        EXPECT_EQ(rig.prompter.log.size(), 1U);
    }
}

// --- the steps before the PIN ------------------------------------------------------

namespace {

// A row of the table that decides what comes before the PIN dialog, as a card
// in that state. Under secure messaging no row offers a step.
struct PreparationRow
{
    std::string_view name;
    CardScenario (*make)();
    // The read shows the key waiting for activation: a notice ends the
    // operation before its PIN dialog.
    bool endsWithANotice;
    // Every operation of the request ends Ok: the card takes the PIN as it
    // is, with no step before it.
    bool expectedOk;
};

void PrintTo(const PreparationRow& row, std::ostream* os)
{
    *os << row.name;
}

const PreparationRow kPreparationRows[] = {
    {"unblock", &Scenarios::blockedPinHolderRecoveryResetOnly, false, false},
    {"unblockAndSet", &Scenarios::blockedPinHolderRecoverySetsNewPin, false, false},
    {"blocked", &Scenarios::blockedPinNoRecovery, false, false},
    {"change", &Scenarios::pinNeedsChangeChangeable, false, false},
    {"needsChange", &Scenarios::pinNeedsChangeNotChangeable, false, false},
    {"activatePin", &Scenarios::transportPinActivatableKeyActive, false, false},
    {"activatePinAndKey", &Scenarios::transportPinKeyPendingActivatable, true, false},
    {"transport", &Scenarios::transportPinNotActivatable, false, false},
    {"activateKey", &Scenarios::operationalPinKeyPendingActivatable, true, false},
    {"keyNotActive", &Scenarios::operationalPinKeyPendingNotActivatable, true, false},
    {"use", &Scenarios::operationalPinActiveKey, false, true},
};

// How the rules of secure messaging come to hold on a card of one plugin.
struct Rules
{
    std::string_view name;
    // The session carries a live channel before the first call.
    bool channelOnTheSession = false;
    // The card says it asks for a channel.
    bool announced = false;
    // The first certificate read raises a channel, live or failed.
    ChannelOnCertificateRead raised = ChannelOnCertificateRead::None;
};

const Rules kEveryRules[] = {
    {"channel on the session", true, false, ChannelOnCertificateRead::None},
    {"asked for, never raised", false, true, ChannelOnCertificateRead::None},
    {"raised live, announced", false, true, ChannelOnCertificateRead::Live},
    {"raised failed, announced", false, true, ChannelOnCertificateRead::Failed},
    {"raised live, unannounced", false, false, ChannelOnCertificateRead::Live},
    {"raised failed, unannounced", false, false, ChannelOnCertificateRead::Failed},
};

// The deciding plugin of every card of the table: the only one.
const SecureMessagingCard kOnePlugin{"one plugin", nullptr, {}, kFirst};

class SecureMessagingPreparation : public ::testing::TestWithParam<PreparationRow>
{};

} // namespace

// Each row of the table, on a card whose plugin reads the state even under
// secure messaging and whose latest listing says what step the PIN needs: no
// step, no list of PINs, no state read again. What the read says of the key
// may end the operation with a notice; nothing else is asked.
TEST_P(SecureMessagingPreparation, PreparationUnderSecureMessagingCallsNothingOnTheCard)
{
    const PreparationRow& row = GetParam();
    for (const Rules& rules : kEveryRules) {
        for (const Flow flow : kEveryOperation) {
            SCOPED_TRACE(std::string{nameOf(flow)} + ", " + std::string{rules.name});
            Rig rig{row.make()};
            // The listing was made before the card ran under the rules: it
            // knows the PIN's state.
            rig.listing = listingOf(rig.card);
            rig.card.card->log.clear();
            rig.card.plugin().script.readsStateUnderSecureMessaging = true;
            if (rules.channelOnTheSession) {
                LibreSCRS::SmartCard::Testing::installStandInChannel(
                    *rig.card.session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);
            }
            if (rules.announced) {
                rig.card.plugin().script.preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
            }
            rig.card.plugin().script.channel = rules.raised;
            if (rules.raised != ChannelOnCertificateRead::None) {
                ASSERT_FALSE(rig.card.session->carriesSecureMessaging()) << "no channel before the first read";
            }

            const bool ok = rig.run(flow);
            EXPECT_EQ(ok, row.expectedOk);

            EXPECT_EQ(mutations(rig.card), 0U) << describe(rig.card.card->log.calls());
            EXPECT_EQ(rig.card.card->log.count(CardEntry::GetPinList), 0U);
            // Each read is an operation's own: none follows a step. A batch
            // stops at a document the card refuses.
            const std::size_t operations =
                rig.card.card->log.count(CardEntry::Sign) + rig.card.card->log.count(CardEntry::Decipher);
            EXPECT_EQ(rig.cardViews.count(CardViewPurpose::KeyUse), rig.cardViews.reads.size());
            EXPECT_EQ(rig.cardViews.reads.size(), row.endsWithANotice ? 1U : operations) << "no read after a step";
            EXPECT_LE(rig.cardViews.reads.size(), readsOf(flow));
            EXPECT_TRUE(rig.prompter.of(Asked::Form::PinChange).empty()) << "no step dialog";
            for (const Asked* asked : rig.prompter.of(Asked::Form::Pin)) {
                EXPECT_EQ(asked->options.purpose, PromptPurpose::Use) << "no step dialog";
            }
            if (row.endsWithANotice) {
                EXPECT_FALSE(ok);
                EXPECT_EQ(rig.card.card->log.entries(), (std::vector{CardEntry::ReadCertificates, CardEntry::ReadKeys}))
                    << "a notice adds no call: " << describe(rig.card.card->log.calls());
                EXPECT_EQ(rig.prompter.of(Asked::Form::Notice).size(), 1U);
            } else {
                // The whole log, call by call, for the reads the request made.
                expectOnlyTheAllowedCalls(rig.card, kOnePlugin, flow, rig.cardViews.reads.size(), !ok);
                EXPECT_EQ(rig.prompter.of(Asked::Form::Pin).size(), 1U) << "the PIN is asked for as usual";
                EXPECT_TRUE(rig.prompter.of(Asked::Form::Notice).empty());
            }
        }
    }
}

INSTANTIATE_TEST_SUITE_P(EveryRow, SecureMessagingPreparation, ::testing::ValuesIn(kPreparationRows),
                         [](const ::testing::TestParamInfo<PreparationRow>& info) {
                             return std::string{info.param.name};
                         });

// A key that waits for activation, read as waiting under secure messaging:
// the notice says so, and the card is asked nothing for it -- not the PIN,
// not the operation.
TEST(SecureMessagingTraffic, NoticeUnderSecureMessagingCallsNothingOnTheCard)
{
    for (const auto& sm : kEverySecureMessagingCard) {
        for (const bool activatable : {true, false}) {
            for (const Flow flow : kEveryOperation) {
                SCOPED_TRACE(std::string{sm.name} + ", " + std::string{nameOf(flow)} +
                             (activatable ? ", activatable" : ", not activatable"));
                CardScenario card = sm.make();
                Scenarios::Detail::keyWaitsForActivation(card, activatable);
                for (const auto& plugin : card.plugins) {
                    plugin->script.readsStateUnderSecureMessaging = true;
                }
                Rig rig{std::move(card)};

                EXPECT_FALSE(rig.run(flow));

                ASSERT_EQ(rig.prompter.log.size(), 1U);
                EXPECT_EQ(rig.prompter.log.front().form, Asked::Form::Notice);
                EXPECT_EQ(rig.prompter.log.front().notice, NoticeKind::KeyNotActive);
                for (const CardCall& call : rig.card.card->log.calls()) {
                    const bool passedOver = std::ranges::find(sm.passedOver, call.pluginId) != sm.passedOver.end();
                    EXPECT_TRUE(passedOver || call.pluginId == sm.deciding) << describe(call);
                }
                EXPECT_EQ(entriesOf(rig.card, sm.deciding),
                          (std::vector{CardEntry::ReadCertificates, CardEntry::ReadKeys}))
                    << describe(rig.card.card->log.calls(sm.deciding));
                for (const auto passed : sm.passedOver) {
                    EXPECT_EQ(entriesOf(rig.card, passed), std::vector{CardEntry::ReadCertificates});
                }
            }
        }
    }
}

// --- what is never read ----------------------------------------------------------

// The PINs are listed only when a client asks for the list. An operation reads
// none under secure messaging, also when the agent keeps a listing of the
// card.
TEST(SecureMessagingTraffic, PinListIsNotReadOnTheOperationPathUnderSecureMessaging)
{
    for (const auto& sm : kEverySecureMessagingCard) {
        for (const bool listed : {false, true}) {
            for (const Flow flow : kEveryOperation) {
                SCOPED_TRACE(std::string{sm.name} + ", " + std::string{nameOf(flow)} +
                             (listed ? ", listed before" : ", never listed"));
                Rig rig{sm.make()};
                if (listed) {
                    rig.listing = listingOf(Scenarios::Detail::twoPluginCard());
                }

                EXPECT_TRUE(rig.run(flow));

                EXPECT_EQ(rig.card.card->log.count(CardEntry::GetPinList), 0U) << describe(rig.card.card->log.calls());
                EXPECT_EQ(rig.cardViews.count(CardViewPurpose::PinManagement), 0U);
                expectOnlyTheAllowedCalls(rig.card, sm, flow);
            }
        }
    }
}

namespace {

class SecureMessagingCandidates : public ::testing::TestWithParam<SecureMessagingCard>
{};

} // namespace

// Under secure messaging the first candidate with data is the last one
// touched, in every flow. One passed over for having nothing had its
// certificates read once, and nothing else.
TEST_P(SecureMessagingCandidates, NoCandidateAfterTheFirstWithDataIsTouchedUnderSecureMessaging)
{
    const SecureMessagingCard& sm = GetParam();
    for (const Flow flow : kEveryFlow) {
        Rig rig{sm.make()};

        EXPECT_TRUE(rig.run(flow)) << nameOf(flow);

        expectOnlyTheAllowedCalls(rig.card, sm, flow);
        for (const auto& plugin : rig.card.plugins) {
            const auto id = plugin->pluginId();
            const bool reached = id == sm.deciding || std::ranges::find(sm.passedOver, id) != sm.passedOver.end();
            if (!reached) {
                EXPECT_TRUE(rig.card.card->log.calls(id).empty())
                    << nameOf(flow) << ": " << describe(rig.card.card->log.calls(id));
            }
        }
    }
}

// (a)-(c) and (e): the ways to a channel in which a candidate after the first
// with data exists to be left alone.
INSTANTIATE_TEST_SUITE_P(EveryWay, SecureMessagingCandidates,
                         ::testing::Values(kEstablished, kLiveAnnounced, kFailedAnnounced, kLiveUnannounced,
                                           kFailedUnannounced, kEmptyFirstView),
                         testNameOf);

// --- what the PIN dialog says -----------------------------------------------------

namespace {

class SecureMessagingPrompt : public ::testing::TestWithParam<SecureMessagingCard>
{};

} // namespace

// The PIN dialog under secure messaging names the PIN as the agent's latest
// listing of the card did -- its kind, label and bounds -- and never with a
// count of tries: the listing is from another session, and a wrong PIN since
// is not in it. With no listing the kind is unknown. Nothing is read for it.
TEST_P(SecureMessagingPrompt, PromptUnderSecureMessagingUsesOnlyCachedPinFacts)
{
    const SecureMessagingCard& sm = GetParam();
    for (const Flow flow : kEveryOperation) {
        SCOPED_TRACE(std::string{nameOf(flow)});
        {
            // Never listed.
            Rig rig{sm.make()};
            rig.card.card->log.clear();
            EXPECT_TRUE(rig.run(flow));
            expectOnlyTheAllowedCalls(rig.card, sm, flow);

            const auto dialogs = rig.prompter.of(Asked::Form::Pin);
            ASSERT_EQ(dialogs.size(), 1U);
            const PromptOptions& o = dialogs.front()->options;
            EXPECT_EQ(o.pinKind, "unknown");
            EXPECT_EQ(o.pinId, pinIdText(rig.card.pin).value());
            EXPECT_FALSE(o.keyLabel.empty());
            EXPECT_TRUE(o.pinLabel.empty());
            EXPECT_FALSE(o.retriesLeft.has_value());
            EXPECT_FALSE(o.retriesMax.has_value());
            EXPECT_EQ(rig.card.card->log.count(CardEntry::GetPinList), 0U);
        }
        {
            // Listed earlier, outside secure messaging, with every try left.
            const CardScenario earlier = Scenarios::Detail::twoPluginCard();
            Rig rig{sm.make()};
            ASSERT_EQ(earlier.key, rig.card.key) << "the same card, listed in another session";
            rig.listing = listingOf(earlier);
            const auto record = std::ranges::find(rig.listing->records, rig.card.pin, &CredentialRecord::pin);
            ASSERT_NE(record, rig.listing->records.end());
            ASSERT_NE(record->kind, "unknown");
            ASSERT_FALSE(record->label.empty());
            ASSERT_EQ(record->retriesLeft, 3);
            ASSERT_EQ(record->retriesMax, 3);
            ASSERT_TRUE(record->minLength.has_value());
            ASSERT_TRUE(record->maxLength.has_value());

            // A request with a wrong PIN spends a try the listing does not know of.
            rig.prompter.pin = std::string{Scenarios::kWrongValue};
            rig.card.card->log.clear();
            EXPECT_FALSE(rig.run(flow));
            // The card refused the PIN at the first signature: one read,
            // its deposit and its operation, nothing after it.
            expectOnlyTheAllowedCalls(rig.card, sm, flow, 1U, /*refused=*/true);
            ASSERT_EQ(rig.card.card->pin(rig.card.pin).retriesLeft, 2) << "the card took the try";
            EXPECT_EQ(rig.prompter.of(Asked::Form::Pin).size(), 1U)
                << "a wrong PIN ends the request; no dialog of it follows";

            // The next request.
            rig.prompter.pin = std::string{Scenarios::kPinValue};
            rig.prompter.log.clear();
            rig.card.card->log.clear();
            EXPECT_TRUE(rig.run(flow));
            expectOnlyTheAllowedCalls(rig.card, sm, flow);

            const auto dialogs = rig.prompter.of(Asked::Form::Pin);
            ASSERT_EQ(dialogs.size(), 1U);
            const PromptOptions& o = dialogs.front()->options;
            EXPECT_EQ(o.pinKind, record->kind);
            EXPECT_EQ(o.pinLabel, record->label);
            EXPECT_EQ(o.minLength, static_cast<std::uint32_t>(*record->minLength));
            EXPECT_EQ(o.maxLength, static_cast<std::uint32_t>(*record->maxLength));
            EXPECT_FALSE(o.retriesLeft.has_value()) << "the listing's 3 of 3 is not what the card holds now";
            EXPECT_FALSE(o.retriesMax.has_value());
            EXPECT_EQ(rig.card.card->log.count(CardEntry::GetPinList), 0U);
        }
    }
}

// A channel on the session, and (d): the card asks for a channel the session
// does not carry -- the read's decision, not the session, says the rules hold.
INSTANTIATE_TEST_SUITE_P(SessionAndDecision, SecureMessagingPrompt,
                         ::testing::Values(kEstablished, kRequiredNoCertificates, kRequiredReadFails), testNameOf);

// --- a channel the first read raises ----------------------------------------------

namespace {

class SecureMessagingRaisedByTheRead : public ::testing::TestWithParam<SecureMessagingCard>
{};

} // namespace

// The session carries no channel when the flow starts; the first certificate
// read raises it, announced or not, and it stays up or fails. Every flow
// takes the rules from that call on: no second candidate, no list of PINs.
TEST_P(SecureMessagingRaisedByTheRead, SecureMessagingRaisedByTheFirstReadIsHonouredByEveryFlow)
{
    const SecureMessagingCard& sm = GetParam();
    for (const Flow flow : kEveryFlow) {
        Rig rig{sm.make()};
        ASSERT_FALSE(rig.card.session->carriesSecureMessaging()) << "no channel before the first read";

        EXPECT_TRUE(rig.run(flow)) << nameOf(flow);

        expectOnlyTheAllowedCalls(rig.card, sm, flow);
        EXPECT_TRUE(rig.card.card->log.calls(kSecond).empty()) << nameOf(flow);
    }
}

// (b) and (c), each with a channel that stays up and one that fails.
INSTANTIATE_TEST_SUITE_P(BothWays, SecureMessagingRaisedByTheRead,
                         ::testing::Values(kLiveAnnounced, kFailedAnnounced, kLiveUnannounced, kFailedUnannounced),
                         testNameOf);

// --- without secure messaging ------------------------------------------------------

namespace {

// What a card of one plugin is asked without secure messaging by one request
// of @p flow that ends Ok: the listing of certificates reads its certificates
// and keys; an operation reads every list at each read, then deposits the PIN
// and runs.
std::vector<CardEntry> plainCalls(Flow flow)
{
    std::vector<CardEntry> calls;
    for (std::size_t i = 0; i < readsOf(flow); ++i) {
        calls.insert(calls.end(), {CardEntry::ReadCertificates, CardEntry::ReadKeys});
        if (flow == Flow::CertificateList) {
            continue;
        }
        calls.insert(calls.end(), {CardEntry::GetPinList, CardEntry::DepositPin,
                                   flow == Flow::RawDerive ? CardEntry::Decipher : CardEntry::Sign});
    }
    return calls;
}

} // namespace

// Nothing of a listing of certificates comes from the PINs, and one plugin
// has no second reading of them to agree with: they are not read. Every
// operation still reads them, for the state of the key's PIN.
TEST(SecureMessagingTraffic, WithoutSecureMessagingOnlyTheCertificateListOfOnePluginReadsNoPins)
{
    for (const Flow flow : kEveryFlow) {
        SCOPED_TRACE(std::string{nameOf(flow)});
        Rig rig{Scenarios::operationalPinActiveKey()};
        ASSERT_EQ(rig.card.candidates().size(), 1U);
        ASSERT_TRUE(rig.engineReady());

        EXPECT_TRUE(rig.run(flow));

        EXPECT_EQ(rig.card.card->log.entries(), plainCalls(flow)) << describe(rig.card.card->log.calls());
        EXPECT_EQ(rig.cardViews.reads, readsFor(flow));
    }
}

// Two plugins can read a key's PIN differently, and that decides whether the
// key is offered: the listing of certificates reads the PINs of both.
TEST(SecureMessagingTraffic, WithoutSecureMessagingTheCertificateListOfTwoPluginsReadsTheirPins)
{
    Rig rig{Scenarios::twoPluginsAgree()};
    ASSERT_EQ(rig.card.candidates().size(), 2U);

    EXPECT_TRUE(rig.run(Flow::CertificateList));

    const std::vector everyList{CardEntry::ReadCertificates, CardEntry::ReadKeys, CardEntry::GetPinList};
    std::vector<CardEntry> expected = everyList;
    expected.insert(expected.end(), everyList.begin(), everyList.end());
    EXPECT_EQ(rig.card.card->log.entries(), expected) << describe(rig.card.card->log.calls());
    EXPECT_EQ(entriesOf(rig.card, kFirst), everyList);
    EXPECT_EQ(entriesOf(rig.card, kSecond), everyList);
    EXPECT_EQ(rig.cardViews.reads, readsFor(Flow::CertificateList));
}
