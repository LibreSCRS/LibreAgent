// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Hermetic exercise of SignFlow's CHANNEL-ESTABLISHMENT half -- the CAN/MRZ
// branch of its hand-rolled credential provider. That branch is the one that
// routes through CredentialCache, so it owns the card's rejection detection,
// this operation's PACE attempt allowance, and the eviction a real rejection
// must trigger. Every seam is a Fake; the flow runs synchronously on the test
// thread, and the fake signer drives the INSTALLED provider on the real path
// (production LM invokes it inside the signing walk on a channel cache miss),
// so nothing here asserts against a provider the test built.
//
// Deliberately mirrors BatchSignFlowTest's harness: the two flows carry the
// same provider preamble, and a matching pair of tests is what catches them
// drifting apart. The signing-PIN branch and the terminal status mapping are
// covered against the LM seam elsewhere (LmSeamsRoutingTest) and by the batch
// flow's own suite.
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/operations/OperationBase.h> // Phase enum, OperationPhaseSink
#include <LibreSCRS/Agent/operations/PromptPolicy.h>  // kMaxPaceAttempts
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/operations/SignFlow.h>
#include <LibreSCRS/Agent/value/PinIdText.h>
#include <LibreSCRS/Agent/wire/ErrorCode.h>

#include "fakes/CardScenarios.h"
#include "fakes/ListedPin.h"
#include "fakes/FakeCardViewSource.h"
#include "operations/CardView.h"
#include "util/Sha256Hex.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <LibreSCRS/Auth/ErrorKeys.h> // ErrorKeys::preReadAuthFailed (the card's rejection signal)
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
#include <cstddef>
#include <cstdint>
#include <functional>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;

namespace {

std::unique_ptr<CardSessionHolder> makeHolder(CandidateList candidates)
{
    auto factory = [](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [candidates = std::move(candidates)](std::span<const std::uint8_t>,
                                                         LibreSCRS::SmartCard::CardSession&) { return candidates; };
    return std::make_unique<CardSessionHolder>("FakeReader", std::move(factory), std::move(resolver));
}

class FakePrompter final : public PrompterClientBase
{
public:
    int pinCalls = 0;
    PromptResult pinResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1234"}, ""};

    // Every PIN dialog, in order.
    std::vector<PromptOptions> pinOptions;
    // How many dialogs the card view had been read for when each opened.
    std::function<void()> onPin;
    std::vector<LibreSCRS::PrompterWire::NoticeKind> notices;

    PromptResult requestPin(const PromptOptions& options) override
    {
        ++pinCalls;
        pinOptions.push_back(options);
        if (onPin) {
            onPin();
        }
        return pinResult;
    }
    LibreSCRS::Agent::PromptStatus showNotice(LibreSCRS::PrompterWire::NoticeKind kind, const PromptOptions&) override
    {
        notices.push_back(kind);
        return PromptStatus::Ok;
    }
    // Counts REAL CAN dialogs, telling them apart from a silent cache replay
    // and from a request the cap refused before it ever got here. That
    // distinction is the whole measurement: a wired-but-inert cap and a working
    // one produce the same final status and differ only in this number.
    int canCalls = 0;
    PromptResult canResult{PromptStatus::Ok, LibreSCRS::Secure::String{"123456"}, ""};
    PromptOptions lastCanOptions;

    PromptResult requestCan(const PromptOptions& options) override
    {
        ++canCalls;
        lastCanOptions = options;
        return canResult;
    }
    PromptResult requestMrz(const PromptOptions&) override
    {
        return {};
    }
};

class RecordingPhaseSink final : public OperationPhaseSink
{
public:
    void setPhase(std::uint32_t phase) noexcept override
    {
        phases.push_back(phase);
    }
    std::vector<std::uint32_t> phases;
};

LibreSCRS::Auth::AuthRequirement canReq(bool rejected)
{
    return LibreSCRS::Auth::AuthRequirement::forPaceSecret(LibreSCRS::Auth::PaceSecretKind::Can,
                                                           rejected ? LibreSCRS::Auth::ErrorKeys::preReadAuthFailed()
                                                                    : LibreSCRS::LocalizedText{});
}

// Models the terminal signing op. Before asking for the PIN it drives one CAN
// requirement per entry in `canScript`, each entry saying whether that
// requirement carries the card's rejection signal (true) or no reason at all
// (false) -- the two shapes LM actually produces inside ONE activation.
class FakeSigner final : public Signer
{
public:
    int calls = 0;
    std::string cardPin = "1234";
    std::vector<bool> canScript;
    std::vector<LibreSCRS::Auth::CredentialResult> canResults;

    // The key each call was handed.
    std::vector<ResolvedKey> keys;
    // Run at the start of each call, before anything else.
    std::function<void()> onSign;
    // Set: what the signing walk ends with once the PIN was given.
    std::optional<SignOutcome::Status> answer;

    SignOutcome sign(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&, const SignParams& params,
                     const ResolvedKey& key, LibreSCRS::Auth::CredentialProvider credentials,
                     LibreSCRS::CancelToken) override
    {
        ++calls;
        keys.push_back(key);
        if (onSign) {
            onSign();
        }
        for (const bool rejected : canScript) {
            canResults.push_back(credentials(canReq(rejected)));
        }

        const auto req = LibreSCRS::Auth::AuthRequirement::forSigning();
        const auto result = credentials(req);
        if (result.status == LibreSCRS::Auth::CredentialResult::Status::UserCancelled) {
            SignOutcome out;
            out.status = SignOutcome::Status::Cancelled;
            return out;
        }
        if (result.status != LibreSCRS::Auth::CredentialResult::Status::Ok) {
            SignOutcome out;
            out.status = SignOutcome::Status::CommunicationError;
            return out;
        }
        if (answer) {
            SignOutcome out;
            out.status = *answer;
            return out;
        }
        const auto* pin = result.find(LibreSCRS::PrompterWire::kKindPin);
        if (pin == nullptr || std::string{pin->view()} != cardPin) {
            SignOutcome out;
            out.status = SignOutcome::Status::AuthFailed;
            return out;
        }
        SignOutcome out;
        out.status = SignOutcome::Status::Ok;
        out.signedDocumentBytes = params.inputDocument;
        out.signedDocumentBytes.push_back(0xAA); // trivial "signature" marker
        out.resolvedFormat = params.format;
        out.resolvedLevel = params.level;
        out.chainComplete = true;
        return out;
    }
};

struct Harness
{
    // The card in the reader: one key under an operational PIN.
    CardScenarios::CardScenario card = CardScenarios::operationalPinActiveKey();
    FakeCardViewSource cardViews;
    std::unique_ptr<CardSessionHolder> holder;
    FakePrompter prompter;
    PromptSerializer serializer;
    CredentialCache cache;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;
    FakeSigner signer;
    // The steps before the PIN, through the production seam.
    LmCredentialManager credentialManager;
    // The client's leave to take such a step.
    std::function<bool()> mayManage = [] { return true; };
    int cardChanges = 0;
    // The card's latest listing, as the agent keeps it.
    std::optional<CredentialSnapshot> listing;

    SignParams baseParams() const
    {
        SignParams p;
        p.certId = sha256Hex(card.certificate);
        p.inputDocument = {0x01};
        p.format = "pades";
        p.level = "b-b";
        p.packaging = "enveloped";
        return p;
    }

    SignFlow make()
    {
        return make(baseParams());
    }
    SignFlow make(SignParams params)
    {
        holder = makeHolder(card.candidates());
        return SignFlow{SignFlowDeps{
            .holder = *holder,
            .cardViews = cardViews,
            .signer = signer,
            .credentialManager = credentialManager,
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .phaseSink = phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .params = std::move(params),
            .token = source.token(),
            // Read from the cache here, the way OperationLauncher::depsFor does at publish.
            .refusalGenerationAtPublish =
                LibreSCRS::Agent::PublishedRefusalGeneration{cache.refusalGenerationFor("card-A")},
            .mayManageCredentials = mayManage,
            .cardChanged = [this] { ++cardChanges; },
            .listing = [this] { return listing; },
        }};
    }
};

// One cold request followed by @p rejections rejection-signalled ones.
std::vector<bool> coldThenRejections(std::size_t rejections)
{
    std::vector<bool> script{false};
    script.insert(script.end(), rejections, true);
    return script;
}

} // namespace

// --- the card's rejection signal, and this operation's allowance -------------

// The channel-establishment secret carries this operation's own AttemptContext,
// so it shares the PACE cap with the read flows: three genuine rejections
// exhaust THIS operation's allowance and a fourth request must be refused
// before raising a dialog -- not merely wired to a counter that stays at zero.
TEST(SignFlow, ThePaceCapBitesOnTheChannelEstablishmentPath)
{
    Harness h;
    h.signer.canScript = coldThenRejections(kMaxPaceAttempts);

    const auto r = h.make().run();
    EXPECT_EQ(r.outcome, SignFlow::Outcome::Ok) << "the uncached PIN half is untouched by the channel cap";

    ASSERT_EQ(h.signer.canResults.size(), kMaxPaceAttempts + 1);
    for (std::size_t i = 0; i < kMaxPaceAttempts; ++i) {
        EXPECT_EQ(h.signer.canResults[i].status, LibreSCRS::Auth::CredentialResult::Status::Ok)
            << "request " << i << " should still be allowed to ask";
    }
    EXPECT_EQ(h.prompter.canCalls, static_cast<int>(kMaxPaceAttempts))
        << "each of the first three requests raised a real dialog";
    EXPECT_EQ(h.signer.canResults.back().status, LibreSCRS::Auth::CredentialResult::Status::Error)
        << "the fourth request must be refused, not prompted -- the whole point of the cap";
}

TEST(SignFlow, AWindowThatClosedEmptyAfterPublishSilencesThisOperation)
{
    // The operation was published (its generation read) BEFORE another window
    // for this card closed empty. It must not raise a window of its own.
    Harness h;
    h.signer.canScript = {false};
    auto flow = h.make();
    h.cache.noteRefusal("card-A", CredentialCache::RefusalKind::Cancelled);

    (void)flow.run();

    EXPECT_EQ(h.prompter.canCalls, 0) << "the decline that landed after publish covers this operation";
    ASSERT_EQ(h.signer.canResults.size(), 1u);
    EXPECT_EQ(h.signer.canResults[0].status, LibreSCRS::Auth::CredentialResult::Status::UserCancelled);
}

TEST(SignFlow, EachRejectionMovesTheRetryContextByExactlyOne)
{
    // The number the dialog shows is the observable. Rejection N must produce
    // prompt N+1: never a jump (one rejected value counted twice) and never a
    // stall (a provider that detects nothing, which looks perfectly healthy
    // right up until the cap silently never bites). Three requests, and the
    // claim is checked on the LAST -- with two, "first" and "last" agree by
    // accident.
    Harness h;
    h.signer.canScript = coldThenRejections(2);

    (void)h.make().run();

    ASSERT_EQ(h.prompter.canCalls, 3) << "cold, then a re-prompt after each of the two rejections";
    EXPECT_EQ(h.prompter.lastCanOptions.attempt, 3u) << "two distinct rejections -> the third attempt, not the fifth";
    EXPECT_EQ(h.prompter.lastCanOptions.lastError, LibreSCRS::Auth::ErrorKeys::preReadAuthFailed().key)
        << "the re-prompt says why it is asking again";
}

TEST(SignFlow, EmptyReasonReinvocationsAreNotRejectionsAndReplayTheCache)
{
    // The provider must key on the card's REJECTION SIGNAL, never on invocation
    // counting. Same-kind re-invocations carrying no reason at all (a PACE->BAC
    // fallback, a multi-candidate walk) are not rejections: the collected value
    // is still live and is replayed from cache, silently, however many arrive.
    Harness h;
    h.cache.putCan("card-A", LibreSCRS::Secure::String{"123456"});
    h.signer.canScript = {false, false, false, false};

    (void)h.make().run();

    ASSERT_EQ(h.signer.canResults.size(), 4u);
    for (std::size_t i = 0; i < h.signer.canResults.size(); ++i) {
        EXPECT_EQ(h.signer.canResults[i].status, LibreSCRS::Auth::CredentialResult::Status::Ok)
            << "request " << i << " is served from cache";
    }
    EXPECT_EQ(h.prompter.canCalls, 0) << "not one of them raised a dialog";
    EXPECT_TRUE(h.cache.getCan("card-A").has_value()) << "and none of them evicted a value the card never rejected";
}

TEST(SignFlow, ARejectionSignalAfterAnUnansweredWindowIsNotARejection)
{
    // Measured on a live agent, on the read path this flow's provider mirrors:
    // when the previous prompt yielded NOTHING -- the clock closed it, or the
    // holder dismissed it -- no secret ever reached the card. Its activation
    // fails anyway and it re-invokes carrying the SAME reason a genuinely wrong
    // value earns. Acting on it there evicts a value nobody supplied, spends
    // one of the three PACE attempts, and puts "the value entered was not
    // accepted" in front of a holder who entered nothing.
    //
    // The empty window is SEEDED rather than produced by a live expiry on
    // purpose: a real one also bumps the card's refusal generation, and the
    // queued-refusal gate would then silence the follow-up before the predicate
    // under test was ever consulted. This isolates the predicate.
    Harness h;
    h.cache.putCan("card-A", LibreSCRS::Secure::String{"123456"});
    h.cache.noteLastPromptYieldedNothing("card-A", true);
    h.signer.canScript = {true}; // the card's rejection signal, first thing

    (void)h.make().run();

    EXPECT_TRUE(h.cache.getCan("card-A").has_value())
        << "nothing was presented, so nothing was rejected -- the cached secret must survive";
    EXPECT_EQ(h.prompter.canCalls, 0) << "and the surviving secret is served from cache, with no dialog";
    ASSERT_EQ(h.signer.canResults.size(), 1u);
    EXPECT_EQ(h.signer.canResults[0].status, LibreSCRS::Auth::CredentialResult::Status::Ok);
}

TEST(SignFlow, ARejectionSignalAfterAnAnsweredWindowStillEvicts)
{
    // The companion that keeps the test above from passing vacuously. Identical
    // setup except that the last prompt DID yield a secret, which is the whole
    // difference: this one is a real rejection, so the cached value is evicted
    // and a fresh dialog is raised.
    Harness h;
    h.cache.putCan("card-A", LibreSCRS::Secure::String{"000000"});
    h.cache.noteLastPromptYieldedNothing("card-A", false);
    h.signer.canScript = {true};

    (void)h.make().run();

    EXPECT_EQ(h.prompter.canCalls, 1) << "a real rejection re-prompts";
    EXPECT_EQ(h.prompter.lastCanOptions.attempt, 2u) << "and the re-prompt is numbered as the second attempt";
    ASSERT_TRUE(h.cache.getCan("card-A").has_value());
    EXPECT_EQ(h.cache.getCan("card-A")->view(), std::string_view{"123456"})
        << "the rejected value was evicted; what is cached now is what the fresh dialog collected";
}

// --- the key the flow resolved is the key that signs ---------------------------

// The flow reads the card once and hands the signer the key that read resolved:
// its record and its certificate, and the plugin that decides for it -- which
// here is not the first plugin of the card, as the first makes nothing of it.
TEST(SignFlow, SignerReceivesTheKeyTheFlowResolved)
{
    Harness h;
    h.card = CardScenarios::firstPluginListsNothing();

    const auto r = h.make().run();

    ASSERT_EQ(r.outcome, SignFlow::Outcome::Ok);
    ASSERT_EQ(h.signer.keys.size(), 1U);
    const ResolvedKey& key = h.signer.keys.front();
    EXPECT_EQ(key.record.id, h.card.key);
    EXPECT_EQ(key.certificate.derBytes, h.card.certificate);
    ASSERT_NE(key.plugin, nullptr);
    EXPECT_EQ(key.plugin->pluginId(), "scripted-second") << "the card's view";
    EXPECT_FALSE(key.cardCertificates.empty());
}

// Between the last read of the card and the signature nothing reads the card
// again: one resolution, and no list read by anyone after it.
TEST(SignFlow, CardIsResolvedOnceBetweenTheLastReadAndTheSignature)
{
    Harness h;
    std::size_t callsAfterRead = 0;
    std::size_t callsAtSign = 0;
    h.cardViews.onRead = [&](const CardView&) { callsAfterRead = h.card.card->log.calls().size(); };
    h.signer.onSign = [&] { callsAtSign = h.card.card->log.calls().size(); };

    const auto r = h.make().run();

    ASSERT_EQ(r.outcome, SignFlow::Outcome::Ok);
    EXPECT_EQ(h.cardViews.reads, std::vector{CardViewPurpose::KeyUse});
    EXPECT_GT(callsAfterRead, 0U) << "the read did read the card";
    EXPECT_EQ(callsAtSign, callsAfterRead) << describe(h.card.card->log.calls());
}

// A certificate the card does not offer is refused before anyone is asked for
// a PIN, and the signer is never called.
TEST(SignFlow, CertificateTheCardDoesNotOfferIsKeyNotFoundWithoutAPrompt)
{
    Harness h;
    SignParams params = h.baseParams();
    params.certId = sha256Hex(std::vector<std::uint8_t>{0x30, 0x00}); // a certificate this card does not hold

    const auto r = h.make(std::move(params)).run();

    EXPECT_EQ(r.outcome, SignFlow::Outcome::Error);
    EXPECT_EQ(r.code, ErrorCode::KeyNotFound);
    EXPECT_EQ(h.signer.calls, 0);
    EXPECT_EQ(h.prompter.pinCalls, 0);
}

// The card's view names two keys for one certificate: there is no verdict,
// with or without secure messaging, and nothing is asked for.
TEST(SignFlow, CertificateTheCardsViewNamesTwoKeysForIsKeyAmbiguousWithoutAPrompt)
{
    for (const bool secureMessaging : {false, true}) {
        SCOPED_TRACE(secureMessaging);
        Harness h;
        h.card = CardScenarios::certificateListedUnderTwoKeys();
        if (secureMessaging) {
            LibreSCRS::SmartCard::Testing::installStandInChannel(
                *h.card.session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);
        }

        const auto r = h.make().run();

        EXPECT_EQ(r.outcome, SignFlow::Outcome::Error);
        EXPECT_EQ(r.code, ErrorCode::KeyAmbiguous);
        EXPECT_EQ(h.signer.calls, 0);
        EXPECT_EQ(h.prompter.pinCalls, 0);
    }
}

// The card's view finds no key for the certificate; the plugin after it would
// pair it. The view decides: no key, and nothing is asked.
TEST(SignFlow, CertificateTheCardsViewPairsWithNoKeyIsKeyNotFoundWithoutAPrompt)
{
    Harness h;
    h.card = CardScenarios::twoPluginsPairCertificateAsProvenAndUnpaired();
    std::ranges::reverse(h.card.plugins);

    const auto r = h.make().run();

    EXPECT_EQ(r.outcome, SignFlow::Outcome::Error);
    EXPECT_EQ(r.code, ErrorCode::KeyNotFound);
    EXPECT_EQ(h.signer.calls, 0);
    EXPECT_EQ(h.prompter.pinCalls, 0);
}

// --- before the PIN: the state of the PIN and of the key ---------------------

namespace {

constexpr std::string_view kHolder = "Signature key"; // the subject of the scripted certificate

std::vector<LibreSCRS::Agent::Operations::CardEntry> mutationsOf(const CardScenarios::CardScenario& card)
{
    std::vector<CardEntry> out;
    for (const auto& call : card.card->log.calls()) {
        if (call.entry == CardEntry::ChangePin || call.entry == CardEntry::UnblockPin ||
            call.entry == CardEntry::ActivateTransportPin || call.entry == CardEntry::ActivateSigningKey) {
            out.push_back(call.entry);
        }
    }
    return out;
}

} // namespace

TEST(SignFlow, PromptNamesThePinTheKeyTheCardAndRetries)
{
    Harness h;
    h.signer.cardPin = std::string{CardScenarios::kPinValue};
    h.prompter.pinResult = {PromptStatus::Ok, LibreSCRS::Secure::String{CardScenarios::kPinValue}, ""};

    const auto r = h.make().run();

    ASSERT_EQ(r.outcome, SignFlow::Outcome::Ok);
    ASSERT_EQ(h.prompter.pinOptions.size(), 1U);
    const auto& o = h.prompter.pinOptions.front();
    EXPECT_EQ(o.purpose, LibreSCRS::PrompterWire::PromptPurpose::Use);
    EXPECT_EQ(o.pinKind, "sign");
    EXPECT_EQ(o.pinId, pinIdText(h.card.pin).value());
    EXPECT_EQ(o.pinLabel, "Signature PIN");
    EXPECT_EQ(o.keyLabel, "Signature key");
    EXPECT_EQ(o.cardLabel, kHolder) << "the holder's name, never the reader's";
    EXPECT_EQ(o.retriesLeft, std::optional<std::uint32_t>{3});
    EXPECT_TRUE(o.retriesMax.has_value());
    EXPECT_EQ(o.minLength, 6U) << "the bounds of the PIN's record";
    EXPECT_EQ(o.maxLength, 8U);
}

TEST(SignFlow, ActivatesTheKeyThenAsksToUse)
{
    Harness h;
    h.card = CardScenarios::operationalPinKeyPendingActivatable();
    h.signer.cardPin = std::string{CardScenarios::kPinValue};
    h.prompter.pinResult = {PromptStatus::Ok, LibreSCRS::Secure::String{CardScenarios::kPinValue}, ""};

    const auto r = h.make().run();

    ASSERT_EQ(r.outcome, SignFlow::Outcome::Ok);
    ASSERT_EQ(h.prompter.pinOptions.size(), 2U);
    EXPECT_EQ(h.prompter.pinOptions[0].purpose, LibreSCRS::PrompterWire::PromptPurpose::ActivateKey);
    EXPECT_EQ(h.prompter.pinOptions[1].purpose, LibreSCRS::PrompterWire::PromptPurpose::Use);
    EXPECT_EQ(mutationsOf(h.card), (std::vector{CardEntry::ActivateSigningKey}));
    EXPECT_EQ(h.signer.calls, 1);
    EXPECT_EQ(h.cardChanges, 1) << "what the agent keeps of the card's lists is stale";
}

TEST(SignFlow, InactiveKeyEndsWithTheChannelsOwnRefusal)
{
    Harness h;
    h.card = CardScenarios::operationalPinKeyPendingNotActivatable();

    const auto r = h.make().run();

    EXPECT_EQ(r.outcome, SignFlow::Outcome::Error);
    EXPECT_EQ(r.code, ErrorCode::KeyNotActive);
    EXPECT_EQ(h.prompter.notices, (std::vector{LibreSCRS::PrompterWire::NoticeKind::KeyNotActive}));
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.signer.calls, 0);
    EXPECT_TRUE(mutationsOf(h.card).empty());
}

TEST(SignFlow, SeamKeyNotActiveMapsToCode21)
{
    Harness h;
    h.signer.answer = SignOutcome::Status::KeyNotActive;
    h.prompter.pinResult = {PromptStatus::Ok, LibreSCRS::Secure::String{CardScenarios::kPinValue}, ""};

    const auto r = h.make().run();

    EXPECT_EQ(r.outcome, SignFlow::Outcome::Error);
    EXPECT_EQ(static_cast<int>(r.code), 21);
    EXPECT_EQ(r.code, ErrorCode::KeyNotActive);
}

TEST(SignFlow, PinIsNotRequestedFromLmBeforeTheStateIsRead)
{
    // A PIN nobody can use: the signer, which would ask for it, is never
    // reached; the state on the card decided first.
    for (auto make : {&CardScenarios::blockedPinNoRecovery, &CardScenarios::pinNeedsChangeNotChangeable,
                      &CardScenarios::transportPinNotActivatable}) {
        Harness h;
        h.card = make();

        const auto r = h.make().run();

        EXPECT_EQ(r.outcome, SignFlow::Outcome::Error);
        EXPECT_EQ(h.signer.calls, 0);
        EXPECT_EQ(h.prompter.pinCalls, 0);
        EXPECT_EQ(h.prompter.notices.size(), 1U);
    }

    // A usable one: the card was read before the PIN dialog opened.
    Harness h;
    h.signer.cardPin = std::string{CardScenarios::kPinValue};
    h.prompter.pinResult = {PromptStatus::Ok, LibreSCRS::Secure::String{CardScenarios::kPinValue}, ""};
    std::size_t readsAtThePrompt = 0;
    h.prompter.onPin = [&h, &readsAtThePrompt] { readsAtThePrompt = h.cardViews.reads.size(); };
    EXPECT_EQ(h.make().run().outcome, SignFlow::Outcome::Ok);
    EXPECT_GE(readsAtThePrompt, 1U);
}

TEST(SignFlow, BlockedPinEndsCredentialBlockedWithANotice)
{
    Harness h;
    h.card = CardScenarios::blockedPinNoRecovery();

    const auto r = h.make().run();

    EXPECT_EQ(r.code, ErrorCode::CredentialBlocked);
    EXPECT_EQ(h.prompter.notices, (std::vector{LibreSCRS::PrompterWire::NoticeKind::PinBlocked}));
}

TEST(SignFlow, ManageDeniedOffersNoPreparation)
{
    Harness h;
    h.card = CardScenarios::operationalPinKeyPendingActivatable();
    h.mayManage = [] { return false; };

    const auto r = h.make().run();

    EXPECT_EQ(r.code, ErrorCode::KeyNotActive);
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_TRUE(mutationsOf(h.card).empty());
    EXPECT_EQ(h.cardChanges, 0);
}

// A state no step here mends ends the signature with one code; the message
// names which state it was.
TEST(SignFlow, EachStateNoStepMendsEndsWithAMessageOfItsOwn)
{
    const std::vector<std::pair<CardScenarios::CardScenario (*)(), std::string>> cases{
        {&CardScenarios::pinNeedsChangeNotChangeable, "op.pin_needs_change"},
        {&CardScenarios::transportPinNotActivatable, "op.pin_transport"},
        {&CardScenarios::operationalPinKeyPendingNotActivatable, "op.key_not_active"},
    };
    for (const auto& [make, msgKey] : cases) {
        Harness h;
        h.card = make();

        const auto r = h.make().run();

        EXPECT_EQ(r.code, ErrorCode::KeyNotActive) << msgKey;
        EXPECT_EQ(r.msgKey, msgKey);
        EXPECT_FALSE(r.msgFallback.empty()) << msgKey;
    }
}

// Under the rules of secure messaging the read lists no PIN: the dialog names
// the key's PIN as the card's listing did, without its count of tries.
TEST(SignFlow, PromptUnderSecureMessagingNamesThePinAsTheListingDid)
{
    Harness h;
    h.card.plugin().script.preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
    h.listing = ListedPin::listing(h.card.pin, h.card.key);
    h.signer.cardPin = std::string{CardScenarios::kPinValue};
    h.prompter.pinResult = {PromptStatus::Ok, LibreSCRS::Secure::String{CardScenarios::kPinValue}, ""};

    const auto r = h.make().run();

    ASSERT_EQ(r.outcome, SignFlow::Outcome::Ok);
    ASSERT_EQ(h.prompter.pinOptions.size(), 1U);
    const auto& o = h.prompter.pinOptions.front();
    EXPECT_EQ(o.pinKind, "sign");
    EXPECT_EQ(o.pinId, pinIdText(h.card.pin).value());
    EXPECT_EQ(o.pinLabel, ListedPin::kLabel);
    EXPECT_EQ(o.minLength, static_cast<std::uint32_t>(ListedPin::kMinLength));
    EXPECT_EQ(o.maxLength, static_cast<std::uint32_t>(ListedPin::kMaxLength));
    EXPECT_EQ(o.retriesLeft, std::nullopt);
    EXPECT_EQ(o.retriesMax, std::nullopt);

    Harness unlisted;
    unlisted.card.plugin().script.preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
    unlisted.signer.cardPin = std::string{CardScenarios::kPinValue};
    unlisted.prompter.pinResult = {PromptStatus::Ok, LibreSCRS::Secure::String{CardScenarios::kPinValue}, ""};
    ASSERT_EQ(unlisted.make().run().outcome, SignFlow::Outcome::Ok);
    ASSERT_EQ(unlisted.prompter.pinOptions.size(), 1U);
    EXPECT_EQ(unlisted.prompter.pinOptions.front().pinKind, "unknown") << "no listing: the kind is not known";
}
