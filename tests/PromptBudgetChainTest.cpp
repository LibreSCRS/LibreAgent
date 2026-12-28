// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// How long ONE request may keep a holder in front of dialogs.
//
// kMaxSequentialPromptBudget is a number; what makes it true is this file. It
// drives the three seams that collect credentials -- the read flows' shared
// provider, SignFlow's unified provider, BatchSignFlow's -- and the explicit
// PIN change with a prompter that RECORDS the order of prompt kinds, and
// asserts that the deadlines of one request's chain add up to no more than the
// budget. A new chain that exceeded it would break a case here rather than
// quietly outliving whatever transport carries its prompts.
//
// The chains one request can run:
//   - an operation: two preparation steps and then the PIN (or a notice in
//     its place), after the channel secret, CAN or MRZ, on a card that asks
//     for one: MRZ + change + change + PIN is the longest chain and sets the
//     budget;
//   - an explicit step: the channel secret, if any, and the step.
#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include <LibreSCRS/Agent/operations/BatchSignFlow.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include "operations/FlowPrelude.h"
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/operations/OperationBase.h> // OperationPhaseSink
#include <LibreSCRS/Agent/operations/PinChangeFlow.h>
#include <LibreSCRS/Agent/pkcs11/AgentClient.h> // kInteractiveTimeoutSecs
#include <LibreSCRS/Agent/operations/PromptPolicy.h>
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/operations/SignFlow.h>

#include "fakes/CardScenarios.h"
#include "fakes/FakeCardViewSource.h"
#include "fakes/FakeCredentialManager.h"
#include "fakes/SigningCardFixture.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/Auth/PaceSecretKind.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/AppletAid.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <numeric>
#include <sstream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;

namespace {

// The prompt kind a seam actually asked for, in the order it asked. Counting
// calls per kind would not answer the question: the budget is about a CHAIN,
// so what matters is which kinds one request runs one after the other.
class RecordingPrompter final : public PrompterClientBase
{
public:
    std::vector<PromptKind> chain;
    int totalCalls = 0;

    PromptResult pinResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1234"}, ""};
    PromptResult canResult{PromptStatus::Ok, LibreSCRS::Secure::String{"123456"}, ""};
    PromptResult mrzResult{PromptStatus::Ok, LibreSCRS::Secure::String{"123456"}, ""};

    PromptResult requestPin(const PromptOptions&) override
    {
        record(PromptKind::Pin);
        if (!pins.empty()) {
            auto next = std::move(pins.front());
            pins.pop_front();
            return next;
        }
        return pinResult;
    }
    PromptResult requestCan(const PromptOptions&) override
    {
        record(PromptKind::Can);
        return canResult;
    }
    PromptResult requestMrz(const PromptOptions&) override
    {
        record(PromptKind::Mrz);
        return mrzResult;
    }
    // Answers for the change dialogs, in order; past them, the default below.
    std::deque<PinChangePromptResult> changes;
    // Answers for the PIN dialogs, in order; past them, pinResult.
    std::deque<PromptResult> pins;

    PinChangePromptResult requestPinChange(const PromptOptions&) override
    {
        record(PromptKind::ChangePin);
        if (!changes.empty()) {
            auto next = std::move(changes.front());
            changes.pop_front();
            return next;
        }
        PinChangePromptResult r;
        r.status = PromptStatus::Ok;
        r.current = LibreSCRS::Secure::String{"1234"};
        r.newPin = LibreSCRS::Secure::String{"5678"};
        return r;
    }
    PromptStatus showNotice(LibreSCRS::PrompterWire::NoticeKind, const PromptOptions&) override
    {
        record(PromptKind::Notice);
        return PromptStatus::Ok;
    }

private:
    void record(PromptKind k)
    {
        chain.push_back(k);
        ++totalCalls;
    }
};

// Drop // line comments and /* */ blocks so a doc comment that NAMES a
// function is not counted as a call to it.
std::string stripComments(const std::string& source)
{
    std::string code;
    code.reserve(source.size());
    for (std::size_t i = 0; i < source.size(); ++i) {
        if (source[i] == '/' && i + 1 < source.size() && source[i + 1] == '/') {
            while (i < source.size() && source[i] != '\n') {
                ++i;
            }
        } else if (source[i] == '/' && i + 1 < source.size() && source[i + 1] == '*') {
            i += 2;
            while (i + 1 < source.size() && !(source[i] == '*' && source[i + 1] == '/')) {
                ++i;
            }
            ++i;
            continue;
        }
        if (i < source.size()) {
            code.push_back(source[i]);
        }
    }
    return code;
}

std::chrono::milliseconds chainCost(const std::vector<PromptKind>& chain)
{
    return std::accumulate(chain.begin(), chain.end(), std::chrono::milliseconds{0},
                           [](std::chrono::milliseconds acc, PromptKind k) { return acc + deadlineFor(k); });
}

class RecordingPhaseSink final : public OperationPhaseSink
{
public:
    void setPhase(std::uint32_t) noexcept override {}
};

std::unique_ptr<CardSessionHolder> makeHolder()
{
    auto factory = [](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [](std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) {
        return SigningCard::candidates();
    };
    return std::make_unique<CardSessionHolder>("FakeReader", std::move(factory), std::move(resolver));
}

LibreSCRS::Auth::AuthRequirement canRequirement()
{
    return LibreSCRS::Auth::AuthRequirement::forPaceSecret(LibreSCRS::Auth::PaceSecretKind::Can,
                                                           LibreSCRS::LocalizedText{});
}

LibreSCRS::Auth::AuthRequirement mrzRequirement()
{
    return LibreSCRS::Auth::AuthRequirement::forPaceSecret(LibreSCRS::Auth::PaceSecretKind::Mrz,
                                                           LibreSCRS::LocalizedText{});
}

LibreSCRS::Auth::AuthRequirement signingRequirement()
{
    return LibreSCRS::Auth::AuthRequirement::forSigning();
}

// Drives the channel-establishment secret and then the signing PIN through
// whatever provider the flow installed -- the chain a real signature runs.
class ChainDrivingSigner final : public Signer
{
public:
    // The channel secret this signer asks for. Mrz is what the budget assert
    // is measured against: an Mrz -> Pin chain is 360 s and does not fit.
    LibreSCRS::Auth::PaceSecretKind channelKind = LibreSCRS::Auth::PaceSecretKind::Can;
    // False: the channel is the card view's to raise, or there is none.
    bool asksForTheChannel = true;
    int calls = 0;

    SignOutcome sign(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&, const SignParams& params,
                     const ResolvedKey&, LibreSCRS::Auth::CredentialProvider credentials,
                     LibreSCRS::CancelToken) override
    {
        ++calls;
        if (asksForTheChannel) {
            (void)credentials(channelKind == LibreSCRS::Auth::PaceSecretKind::Mrz ? mrzRequirement()
                                                                                  : canRequirement());
        }
        (void)credentials(signingRequirement());
        SignOutcome out;
        out.status = SignOutcome::Status::Ok;
        out.signedDocumentBytes = params.inputDocument;
        out.resolvedFormat = params.format;
        out.resolvedLevel = params.level;
        return out;
    }
};

SignParams baseParams()
{
    SignParams p;
    p.certId = SigningCard::certId();
    p.inputDocument = {'%', 'P', 'D', 'F'};
    p.format = "pades";
    p.level = "b-b";
    p.packaging = "enveloped";
    p.displayName = "doc.pdf";
    return p;
}

// --- the three seams, each returning the chain ONE request ran --------------

// The read flows' shared provider, built exactly as every read flow builds it.
std::vector<PromptKind> runReadSeam(RecordingPrompter& prompter)
{
    CredentialCache cache;
    PromptSerializer serializer;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;
    const std::string cardKey = "card-read";
    auto attempts = std::make_shared<AttemptContext>(
        LibreSCRS::Agent::PublishedRefusalGeneration{cache.refusalGenerationFor(cardKey)});
    auto prompterFailed = std::make_shared<std::atomic<bool>>(false);

    const auto before = prompter.chain.size();
    auto provider =
        FlowPrelude::makeReadCredentialProvider(cache, prompter, serializer, phaseSink, cardKey, "test-client",
                                                "identity", source.token(), attempts, prompterFailed);
    // A contactless card asks for the channel secret first.
    const auto channel = provider(canRequirement());
    EXPECT_EQ(channel.status, LibreSCRS::Auth::CredentialResult::Status::Ok);
    // ... and a plugin that then wants a PIN gets no dialog from THIS seam:
    // the read provider serves only the cacheable channel secrets, so a read
    // chain is one prompt long however many times the card asks.
    (void)provider(signingRequirement());

    return {prompter.chain.begin() + static_cast<std::ptrdiff_t>(before), prompter.chain.end()};
}

std::vector<PromptKind> runSignSeam(RecordingPrompter& prompter, LibreSCRS::Auth::PaceSecretKind channelKind)
{
    auto holder = makeHolder();
    FakeCardViewSource cardViews;
    ChainDrivingSigner signer;
    signer.channelKind = channelKind;
    LmCredentialManager steps;
    PromptSerializer serializer;
    CredentialCache cache;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;

    const auto before = prompter.chain.size();
    SignFlow flow{SignFlowDeps{
        .holder = *holder,
        .cardViews = cardViews,
        .signer = signer,
        .credentialManager = steps,
        .prompter = prompter,
        .serializer = serializer,
        .cache = cache,
        .phaseSink = phaseSink,
        .cardKey = "card-sign",
        .requester = "test-client",
        .params = baseParams(),
        .token = source.token(),
        .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
    }};
    (void)flow.run();
    EXPECT_EQ(signer.calls, 1);

    return {prompter.chain.begin() + static_cast<std::ptrdiff_t>(before), prompter.chain.end()};
}

std::vector<PromptKind> runBatchSeam(RecordingPrompter& prompter)
{
    auto holder = makeHolder();
    FakeCardViewSource cardViews;
    ChainDrivingSigner signer;
    LmCredentialManager steps;
    PromptSerializer serializer;
    CredentialCache cache;
    RecordingPhaseSink phaseSink;
    BatchPinHolder pinHolder;
    LibreSCRS::CancelSource source;
    std::vector<BatchDocumentInput> documents{BatchDocumentInput{"invoice-1.pdf", {0x01}},
                                              BatchDocumentInput{"invoice-2.pdf", {0x02}}};

    const auto before = prompter.chain.size();
    BatchSignFlow flow{BatchSignFlowDeps{
        .holder = *holder,
        .cardViews = cardViews,
        .signer = signer,
        .credentialManager = steps,
        .prompter = prompter,
        .serializer = serializer,
        .cache = cache,
        .phaseSink = phaseSink,
        .pinHolder = pinHolder,
        .cardKey = "card-batch",
        .requester = "test-client",
        .params = baseParams(),
        .documents = documents,
        .token = source.token(),
        .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
    }};
    (void)flow.run();
    EXPECT_EQ(signer.calls, 2) << "both documents were signed under one consent";

    return {prompter.chain.begin() + static_cast<std::ptrdiff_t>(before), prompter.chain.end()};
}

// The card view of a card that raises its channel on the first read: the
// channel secret is asked for there, and the session carries secure
// messaging from then on.
class ChannelOnFirstReadCardViews final : public CardViewSource
{
public:
    LibreSCRS::Auth::PaceSecretKind channelKind = LibreSCRS::Auth::PaceSecretKind::Mrz;
    FakeCardViewSource resolved;

    std::shared_ptr<const CardView> read(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                                         const CandidateList& candidates,
                                         LibreSCRS::Auth::CredentialProvider credentials,
                                         LibreSCRS::CancelToken token) override
    {
        raiseTheChannel(session, credentials);
        return resolved.read(session, candidates, std::move(credentials), std::move(token));
    }
    std::shared_ptr<const CardView> readForKeyUse(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                                                  const CandidateList& candidates,
                                                  LibreSCRS::Auth::CredentialProvider credentials,
                                                  LibreSCRS::CancelToken token, const KeySelector& key) override
    {
        raiseTheChannel(session, credentials);
        return resolved.readForKeyUse(session, candidates, std::move(credentials), std::move(token), key);
    }
    std::shared_ptr<const CardView> readForCertificateListing(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&,
                                                              const CandidateList&, LibreSCRS::Auth::CredentialProvider,
                                                              LibreSCRS::CancelToken) override
    {
        ADD_FAILURE() << "an operation lists no certificates";
        return std::make_shared<const CardView>(std::vector<CardView::PluginView>{}, CardView::ReadFacts{});
    }
    std::shared_ptr<const CardView>
    readForPinManagement(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                         const CandidateList& candidates, LibreSCRS::Auth::CredentialProvider credentials,
                         LibreSCRS::CancelToken token) override
    {
        return resolved.readForPinManagement(session, candidates, std::move(credentials), std::move(token));
    }

private:
    void raiseTheChannel(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                         const LibreSCRS::Auth::CredentialProvider& credentials) const
    {
        if (session && !session->carriesSecureMessaging()) {
            (void)credentials(channelKind == LibreSCRS::Auth::PaceSecretKind::Mrz ? mrzRequirement()
                                                                                  : canRequirement());
            LibreSCRS::SmartCard::Testing::installStandInChannel(
                *session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);
        }
    }
};

// One signature over @p card, its steps before the PIN taken through the
// production seam: the chain that request ran. @p cardViews reads the card;
// the signer asks for the PIN alone.
std::vector<PromptKind> runPreparedSignSeam(RecordingPrompter& prompter, const CardScenarios::CardScenario& card,
                                            CardViewSource& cardViews)
{
    auto factory = [](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [candidates = card.candidates()](std::span<const std::uint8_t>,
                                                     LibreSCRS::SmartCard::CardSession&) { return candidates; };
    CardSessionHolder holder{"FakeReader", std::move(factory), std::move(resolver)};
    ChainDrivingSigner signer;
    signer.asksForTheChannel = false;
    LmCredentialManager steps;
    PromptSerializer serializer;
    CredentialCache cache;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;
    SignParams params = baseParams();
    params.certId = sha256Hex(card.certificate);

    const auto before = prompter.chain.size();
    SignFlow flow{SignFlowDeps{
        .holder = holder,
        .cardViews = cardViews,
        .signer = signer,
        .credentialManager = steps,
        .prompter = prompter,
        .serializer = serializer,
        .cache = cache,
        .phaseSink = phaseSink,
        .cardKey = "card-prepared",
        .requester = "test-client",
        .params = std::move(params),
        .token = source.token(),
        .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
        .mayManageCredentials = [] { return true; },
        .cardChanged = {},
    }};
    (void)flow.run();

    return {prompter.chain.begin() + static_cast<std::ptrdiff_t>(before), prompter.chain.end()};
}

PinChangePromptResult twoSecrets(std::string_view first, std::string_view second)
{
    return PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{first}, LibreSCRS::Secure::String{second},
                                 ""};
}

// Blocked, and to be changed once unblocked: the holder unblocks it keeping
// its value, then changes it -- two steps, each in a change dialog.
CardScenarios::CardScenario unblockThenChange()
{
    auto s = CardScenarios::blockedPinHolderRecoveryNewPinOptional();
    s.card->pin(s.pin).lifecycle = LibreSCRS::Plugin::PinState::NeedsChange;
    return s;
}

void scriptUnblockThenChange(RecordingPrompter& prompter)
{
    PinChangePromptResult keep{PromptStatus::Ok, LibreSCRS::Secure::String{CardScenarios::kPukValue}, std::nullopt, ""};
    keep.newPinEntered = false;
    prompter.changes.push_back(std::move(keep));
    prompter.changes.push_back(twoSecrets(CardScenarios::kPinValue, CardScenarios::kNewPinValue));
    prompter.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{CardScenarios::kNewPinValue}, ""};
}

// A plugin that lists one changeable PIN: the card of an explicit change.
const LibreSCRS::Plugin::PinId kChangedPin{0x01, LibreSCRS::Plugin::PinScope::Global, {}};

class OneChangeablePinPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    OneChangeablePinPlugin()
    {
        setIdentity("one-changeable-pin", 0);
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
        LibreSCRS::Plugin::PinStatusEntry entry;
        entry.id = kChangedPin;
        entry.label = "UserPIN";
        entry.canChange = true;
        return {entry};
    }
};

// The card view of an explicit change, read with the provider the flow
// installs on the session. A card that opens its channel asks that provider
// for the channel secret -- here while the PINs are first read; the same
// provider answers if the channel is opened inside the change itself.
class ChannelSecretCardViews final : public CardViewSource
{
public:
    LibreSCRS::Auth::PaceSecretKind channelKind = LibreSCRS::Auth::PaceSecretKind::Can;
    FakeCardViewSource resolved;

    std::shared_ptr<const CardView> read(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                                         const CandidateList& candidates,
                                         LibreSCRS::Auth::CredentialProvider credentials,
                                         LibreSCRS::CancelToken token) override
    {
        return resolved.read(session, candidates, std::move(credentials), std::move(token));
    }
    std::shared_ptr<const CardView> readForKeyUse(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                                                  const CandidateList& candidates,
                                                  LibreSCRS::Auth::CredentialProvider credentials,
                                                  LibreSCRS::CancelToken token, const KeySelector& key) override
    {
        return resolved.readForKeyUse(session, candidates, std::move(credentials), std::move(token), key);
    }
    std::shared_ptr<const CardView> readForCertificateListing(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&,
                                                              const CandidateList&, LibreSCRS::Auth::CredentialProvider,
                                                              LibreSCRS::CancelToken) override
    {
        ADD_FAILURE() << "a change of a PIN lists no certificates";
        return std::make_shared<const CardView>(std::vector<CardView::PluginView>{}, CardView::ReadFacts{});
    }
    std::shared_ptr<const CardView>
    readForPinManagement(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                         const CandidateList& candidates, LibreSCRS::Auth::CredentialProvider credentials,
                         LibreSCRS::CancelToken token) override
    {
        // The channel opens once per session, and the session carries it from
        // then on: a read after the change finds it open and asks for
        // nothing.
        if (session && !session->carriesSecureMessaging()) {
            (void)credentials(channelKind == LibreSCRS::Auth::PaceSecretKind::Mrz ? mrzRequirement()
                                                                                  : canRequirement());
            LibreSCRS::SmartCard::Testing::installStandInChannel(
                *session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);
        }
        return resolved.readForPinManagement(session, candidates, std::move(credentials), std::move(token));
    }
};

std::vector<PromptKind> runExplicitChangeSeam(RecordingPrompter& prompter, LibreSCRS::Auth::PaceSecretKind channelKind)
{
    auto factory = [](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [](std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) {
        return CandidateList{std::make_shared<OneChangeablePinPlugin>()};
    };
    CardSessionHolder holder{"FakeReader", std::move(factory), std::move(resolver)};
    ChannelSecretCardViews cardViews;
    cardViews.channelKind = channelKind;
    FakeCredentialManager credentialManager;
    credentialManager.changePinResult.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok;
    PromptSerializer serializer;
    CredentialCache cache;
    LibreSCRS::Agent::CredentialSnapshotCache snapshotCache;
    LibreSCRS::Agent::CardReadCache cardReadCache;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;

    CredentialRecord record;
    record.pin = kChangedPin;
    record.id = "0x01";
    record.label = "UserPIN";
    record.kind = "user";
    record.state = "operational";
    record.canChange = true;
    CredentialSnapshot snapshot;
    snapshot.records.push_back(std::move(record));
    snapshot.version = 1;

    const auto before = prompter.chain.size();
    PinManageFlowDeps deps{
        .holder = holder,
        .cardViews = cardViews,
        .credentialManager = credentialManager,
        .prompter = prompter,
        .serializer = serializer,
        .cache = cache,
        .snapshotCache = snapshotCache,
        .cardReadCache = cardReadCache,
        .phaseSink = phaseSink,
        .snapshot = &snapshot,
        .cardKey = "card-change",
        .requester = "test-client",
        .reader = "FakeReader",
        .artifact = "",
        .token = source.token(),
        .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
    };
    const auto result = runPinManage(
        deps, PinManageRequest{.cardKey = "card-change", .pinId = "0x01", .verb = "change", .activateKey = {}});
    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_EQ(credentialManager.calls,
              (std::vector<FakeCredentialManager::Call>{FakeCredentialManager::Call::ChangePin}));

    return {prompter.chain.begin() + static_cast<std::ptrdiff_t>(before), prompter.chain.end()};
}

} // namespace

TEST(PromptBudgetChain, ReadingACardStaysWithinTheBudget)
{
    RecordingPrompter prompter;
    const auto chain = runReadSeam(prompter);

    EXPECT_EQ(chain, (std::vector<PromptKind>{PromptKind::Can}))
        << "the read provider serves the channel secret and refuses a PIN without prompting";
    EXPECT_LE(chainCost(chain), kMaxSequentialPromptBudget);
}

TEST(PromptBudgetChain, SigningOneDocumentStaysWithinTheBudget)
{
    RecordingPrompter prompter;
    const auto chain = runSignSeam(prompter, LibreSCRS::Auth::PaceSecretKind::Can);

    EXPECT_EQ(chain, (std::vector<PromptKind>{PromptKind::Can, PromptKind::Pin}));
    EXPECT_LE(chainCost(chain), kMaxSequentialPromptBudget);
}

TEST(PromptBudgetChain, SigningABatchStaysWithinTheBudget)
{
    RecordingPrompter prompter;
    const auto chain = runBatchSeam(prompter);

    EXPECT_EQ(chain, (std::vector<PromptKind>{PromptKind::Can, PromptKind::Pin}))
        << "the second document reuses the consent the first one collected";
    EXPECT_LE(chainCost(chain), kMaxSequentialPromptBudget);
}

// The budget bounds what these three seams do, which is only a bound on the
// agent if they are ALL of the seams that collect credentials. That is a
// question about the SOURCE, not about a recording: a fourth call site raises
// no dialog in this binary until someone drives it, and would sit unmeasured
// behind a green run. So this case counts the call sites on disk.
//
// Structural, because the thing being counted is a call site and not a
// behaviour: every production caller of CredentialCache::requestCredential
// must be one of the three this file drives. A new one breaks this case, which
// is where a fourth chain gets added and the budget re-derived.
TEST(PromptBudgetChain, ThreeProductionCallSitesCollectCredentials)
{
    const std::filesystem::path root{LIBREAGENT_SRC_DIR};
    ASSERT_TRUE(std::filesystem::is_directory(root)) << "source tree not wired: " << LIBREAGENT_SRC_DIR;

    std::map<std::string, int> found;
    int filesRead = 0;
    for (const auto& entry : std::filesystem::recursive_directory_iterator{root}) {
        if (!entry.is_regular_file()) {
            continue;
        }
        const auto ext = entry.path().extension().string();
        if (ext != ".cpp" && ext != ".h") {
            continue;
        }
        std::ifstream in{entry.path()};
        ASSERT_TRUE(in.good()) << "unreadable source: " << entry.path();
        std::stringstream buffer;
        buffer << in.rdbuf();
        ++filesRead;
        const auto code = stripComments(buffer.str());
        // Count the CALLS, not the mentions: the doc comments around these
        // sites name the function too, which is why the comments come out
        // first.
        std::size_t at = 0;
        int calls = 0;
        const std::string needle = ".requestCredential(";
        while ((at = code.find(needle, at)) != std::string::npos) {
            ++calls;
            at += needle.size();
        }
        if (calls > 0) {
            found.emplace(std::filesystem::relative(entry.path(), root).generic_string(), calls);
        }
    }

    // A grep that read nothing would agree with every expectation below.
    ASSERT_GT(filesRead, 20) << "the scan found almost no sources -- it is measuring the wrong tree";

    const std::map<std::string, int> expected{
        {"operations/BatchSignFlow.cpp", 1},
        {"operations/FlowPrelude.cpp", 1},
        {"operations/SignFlow.cpp", 1},
    };
    EXPECT_EQ(found, expected) << "every production caller must be one of the three chains measured above";
}

// One prompter across all three seams: the dialogs they raise, in order, are
// exactly the three chains and nothing else. Asserting the WHOLE sequence
// rather than its length is what makes an unplanned dialog visible -- a count
// compared against a sum of slices of the same recording cannot fail.
TEST(PromptBudgetChain, TheThreeSeamsRaiseExactlyTheseDialogs)
{
    RecordingPrompter prompter;
    (void)runReadSeam(prompter);
    (void)runSignSeam(prompter, LibreSCRS::Auth::PaceSecretKind::Can);
    (void)runBatchSeam(prompter);

    EXPECT_EQ(prompter.chain, (std::vector<PromptKind>{PromptKind::Can, PromptKind::Can, PromptKind::Pin,
                                                       PromptKind::Can, PromptKind::Pin}));
    EXPECT_LE(chainCost(prompter.chain), 3 * kMaxSequentialPromptBudget) << "three requests, three budgets";
}

// A request runs at most two preparation steps and then asks for the PIN -- or,
// when it cannot go on, shows a notice in its place. Both endings occur, driven
// through the signature's own seam, and fit.
TEST(PromptBudgetChain, TwoPreparationStepsThenPinFitTheBudget)
{
    RecordingPrompter prompter;
    scriptUnblockThenChange(prompter);
    const auto card = unblockThenChange();
    FakeCardViewSource cardViews;
    const auto thenPin = runPreparedSignSeam(prompter, card, cardViews);

    EXPECT_EQ(thenPin, (std::vector<PromptKind>{PromptKind::ChangePin, PromptKind::ChangePin, PromptKind::Pin}));
    EXPECT_EQ(chainCost(thenPin), std::chrono::milliseconds{420'000});
    EXPECT_LE(chainCost(thenPin), kMaxSequentialPromptBudget);

    RecordingPrompter noticing;
    scriptUnblockThenChange(noticing);
    auto pending = unblockThenChange();
    CardScenarios::Detail::keyWaitsForActivation(pending, false);
    FakeCardViewSource pendingViews;
    const auto thenNotice = runPreparedSignSeam(noticing, pending, pendingViews);

    EXPECT_EQ(thenNotice, (std::vector<PromptKind>{PromptKind::ChangePin, PromptKind::ChangePin, PromptKind::Notice}));
    EXPECT_LE(chainCost(thenNotice), kMaxSequentialPromptBudget);
}

// The longest chain a request can raise: the channel's MRZ, two steps and the
// PIN. The budget is exactly that long, and no third step is ever offered.
TEST(PromptBudgetChain, MrzThenTwoPreparationStepsThenPinIsTheWholeBudget)
{
    RecordingPrompter prompter;
    scriptUnblockThenChange(prompter);
    auto card = unblockThenChange();
    ChannelOnFirstReadCardViews cardViews;
    const auto chain = runPreparedSignSeam(prompter, card, cardViews);

    EXPECT_EQ(chain, (std::vector<PromptKind>{PromptKind::Mrz, PromptKind::ChangePin, PromptKind::ChangePin,
                                              PromptKind::Pin}));
    EXPECT_EQ(chainCost(chain), kMaxSequentialPromptBudget);
}

// Under secure messaging the channel secret may be the MRZ; the signature that
// follows still fits.
TEST(PromptBudgetChain, MrzAlternativeThenPinFitsTheBudget)
{
    RecordingPrompter prompter;
    const auto chain = runSignSeam(prompter, LibreSCRS::Auth::PaceSecretKind::Mrz);

    EXPECT_EQ(chain, (std::vector<PromptKind>{PromptKind::Mrz, PromptKind::Pin}));
    EXPECT_EQ(chainCost(chain), std::chrono::milliseconds{360'000});
    EXPECT_LE(chainCost(chain), kMaxSequentialPromptBudget);
    EXPECT_LE(deadlineFor(PromptKind::Mrz) + deadlineFor(PromptKind::Notice), kMaxSequentialPromptBudget)
        << "the MRZ and then a notice in place of the PIN";
}

TEST(PromptBudgetChain, CanThenExplicitChangeFitsTheBudget)
{
    RecordingPrompter prompter;
    const auto chain = runExplicitChangeSeam(prompter, LibreSCRS::Auth::PaceSecretKind::Can);

    EXPECT_EQ(chain, (std::vector<PromptKind>{PromptKind::Can, PromptKind::ChangePin}));
    EXPECT_EQ(chainCost(chain), std::chrono::milliseconds{300'000});
    EXPECT_LE(chainCost(chain), kMaxSequentialPromptBudget);
}

// The explicit change serves its channel secret through the read provider,
// and that provider serves an MRZ as readily as a CAN: nothing on the path
// refuses it. So MRZ + change can occur, and it has to fit.
TEST(PromptBudgetChain, ExplicitChangeAfterMrzIsWithinTheBudgetOrCannotOccur)
{
    RecordingPrompter prompter;
    const auto chain = runExplicitChangeSeam(prompter, LibreSCRS::Auth::PaceSecretKind::Mrz);

    ASSERT_EQ(chain, (std::vector<PromptKind>{PromptKind::Mrz, PromptKind::ChangePin}))
        << "the chain occurs; were it refused, this case would assert that instead";
    EXPECT_EQ(chainCost(chain), std::chrono::milliseconds{480'000});
    EXPECT_LE(chainCost(chain), kMaxSequentialPromptBudget);
}

// The bound is not vacuous: a third preparation step after the channel's
// secret does not fit, which is why a request that would need one ends with the
// notice instead. A card that needs three -- blocked, in transport underneath,
// its key activation failing once -- gets two and the notice.
TEST(PromptBudgetChain, ThreePreparationStepsDoNotFit)
{
    const std::vector<PromptKind> three{PromptKind::Mrz, PromptKind::ChangePin, PromptKind::ChangePin,
                                        PromptKind::ChangePin, PromptKind::Pin};
    EXPECT_GT(chainCost(three), kMaxSequentialPromptBudget);

    RecordingPrompter prompter;
    prompter.pins.push_back(PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{CardScenarios::kPukValue}, ""});
    prompter.changes.push_back(twoSecrets(CardScenarios::kTransportValue, CardScenarios::kNewPinValue));
    const auto card = CardScenarios::blockedTransportPinKeyActivationFailsOnce();
    FakeCardViewSource cardViews;
    const auto chain = runPreparedSignSeam(prompter, card, cardViews);

    EXPECT_EQ(chain, (std::vector<PromptKind>{PromptKind::Pin, PromptKind::ChangePin, PromptKind::Notice}))
        << "the unblock, the activation, and the notice in place of the third step";
    EXPECT_LE(chainCost(chain), kMaxSequentialPromptBudget);
}

// The module's transport carries a request through all of its prompting, so
// it must outlive the longest chain.
TEST(PromptBudgetChain, BudgetFitsTheModuleTransport)
{
    EXPECT_LE(kMaxSequentialPromptBudget, std::chrono::seconds{LibreSCRS::Pkcs11Agent::kInteractiveTimeoutSecs});
}
