// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Every PIN dialog says what it is for. The agent's one prompt gate raises no
// PIN or PIN-change dialog whose request does not name a purpose that fits it,
// so a bare "Enter PIN" cannot reach the holder through any flow. A notice
// carries no secret in either direction, and an answer that leaves the new PIN
// unentered counts only for the request that allowed it.
//
// And every place that raises such a dialog -- the signature, the batch, the
// raw operations, the activation of a key and the explicit PIN step -- names
// the PIN it asks for and, where the dialog is for a key, the key.
#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <LibreSCRS/Agent/operations/PromptPolicy.h>
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include <LibreSCRS/Agent/crypto/Mechanism.h>
#include <LibreSCRS/Agent/operations/BatchSignFlow.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/operations/OperationBase.h> // OperationPhaseSink
#include <LibreSCRS/Agent/operations/PinChangeFlow.h>
#include <LibreSCRS/Agent/operations/SignFlow.h>
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/Agent/value/PinIdText.h>
#include "operations/CardView.h"
#include "operations/CredentialListFlow.h" // recordDecisions
#include "operations/KeyActivationFlow.h"
#include "operations/RawCryptoFlow.h"
#include "operations/SerializingPrompter.h"
#include "util/Sha256Hex.h"

#include "fakes/CardScenarios.h"
#include "fakes/FakeCardViewSource.h"
#include "fakes/FakeLogSink.h"
#include "fakes/FakePrompter.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <ostream>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
using LibreSCRS::PrompterWire::NoticeKind;
using LibreSCRS::PrompterWire::PromptPurpose;

namespace {

PromptOptions withPurpose(std::optional<PromptPurpose> purpose)
{
    PromptOptions options;
    options.purpose = purpose;
    return options;
}

PinChangePromptResult bothSecretsTyped()
{
    PinChangePromptResult r;
    r.status = PromptStatus::Ok;
    r.current = LibreSCRS::Secure::String{"1111"};
    r.newPin = LibreSCRS::Secure::String{"22222"};
    return r;
}

[[nodiscard]] bool loggedAnError(const FakeLogSink& sink)
{
    return std::ranges::any_of(sink.lines, [](const auto& line) { return line.first == LibreSCRS::log::Level::Error; });
}

struct Gate
{
    PromptSerializer serializer;
    FakePrompter inner;
    LibreSCRS::CancelSource source;
    SerializingPrompter gated{serializer, inner, source.token(), "card-A"};
};

} // namespace

// A request with no purpose, or with one that belongs to the two-field form,
// never reaches the prompter; the refusal is an error and is logged.
TEST(PromptPurposeGate, PinPromptWithoutPurposeIsNotForwarded)
{
    FakeLogSink sink;
    sink.install();
    Gate g;
    g.inner.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1234"}, ""};

    const auto bare = g.gated.requestPin(PromptOptions{});
    EXPECT_EQ(bare.status, PromptStatus::Error);
    EXPECT_FALSE(bare.secret.has_value());
    EXPECT_TRUE(loggedAnError(sink)) << "the refusal is logged";

    for (const auto wrong : {PromptPurpose::Change, PromptPurpose::ActivatePin}) {
        EXPECT_EQ(g.gated.requestPin(withPurpose(wrong)).status, PromptStatus::Error)
            << "a purpose of the change form does not fit a single field";
    }
    EXPECT_TRUE(g.inner.calls.empty()) << "no dialog was raised for a request without a fitting purpose";

    for (const auto fitting : {PromptPurpose::Use, PromptPurpose::ActivateKey, PromptPurpose::Unblock}) {
        EXPECT_EQ(g.gated.requestPin(withPurpose(fitting)).status, PromptStatus::Ok);
    }
    EXPECT_EQ(g.inner.calls.size(), 3U);
    EXPECT_EQ(g.inner.lastPinPromptOptions.purpose, PromptPurpose::Unblock) << "the purpose reaches the prompter";
}

TEST(PromptPurposeGate, ChangePromptWithoutPurposeIsNotForwarded)
{
    FakeLogSink sink;
    sink.install();
    Gate g;
    g.inner.pinChangeResult = bothSecretsTyped();

    const auto bare = g.gated.requestPinChange(PromptOptions{});
    EXPECT_EQ(bare.status, PromptStatus::Error);
    EXPECT_FALSE(bare.current.has_value());
    EXPECT_FALSE(bare.newPin.has_value());
    EXPECT_TRUE(loggedAnError(sink)) << "the refusal is logged";

    for (const auto wrong : {PromptPurpose::Use, PromptPurpose::ActivateKey}) {
        EXPECT_EQ(g.gated.requestPinChange(withPurpose(wrong)).status, PromptStatus::Error)
            << "a purpose of the single field does not fit the change form";
    }
    EXPECT_TRUE(g.inner.calls.empty()) << "no dialog was raised for a request without a fitting purpose";

    for (const auto fitting : {PromptPurpose::Change, PromptPurpose::ActivatePin, PromptPurpose::Unblock}) {
        EXPECT_EQ(g.gated.requestPinChange(withPurpose(fitting)).status, PromptStatus::Ok);
    }
    EXPECT_EQ(g.inner.calls.size(), 3U);
    EXPECT_EQ(g.inner.lastChangePromptOptions.purpose, PromptPurpose::Unblock);
}

// A notice answers with a status and nothing else: there is no field a secret
// could travel back in. It needs no purpose -- it asks for nothing -- and it
// gets its own entry time.
TEST(PromptPurposeGate, NoticeNeverReturnsASecret)
{
    static_assert(std::is_same_v<decltype(std::declval<PrompterClientBase&>().showNotice(
                                     NoticeKind::PinBlocked, std::declval<const PromptOptions&>())),
                                 PromptStatus>,
                  "a notice answers with a status, never with a secret");

    Gate g;
    g.inner.noticeStatus = PromptStatus::Ok;
    EXPECT_EQ(g.gated.showNotice(NoticeKind::KeyNotActive, PromptOptions{}), PromptStatus::Ok);
    ASSERT_EQ(g.inner.calls, (std::vector<FakePrompter::Kind>{FakePrompter::Kind::Notice}));
    EXPECT_EQ(g.inner.lastNoticeKind, NoticeKind::KeyNotActive);
    EXPECT_EQ(g.inner.lastNoticeOptions.deadlineMs,
              static_cast<std::uint32_t>(deadlineFor(PromptKind::Notice).count()));
    EXPECT_FALSE(g.inner.lastNoticeOptions.promptId.empty()) << "a notice can be dismissed by name";

    // A prompter that has not learnt notices answers Error, never Ok.
    struct OldPrompter final : PrompterClientBase
    {
        PromptResult requestPin(const PromptOptions&) override
        {
            return {};
        }
        PromptResult requestCan(const PromptOptions&) override
        {
            return {};
        }
        PromptResult requestMrz(const PromptOptions&) override
        {
            return {};
        }
    } old;
    EXPECT_EQ(old.showNotice(NoticeKind::PinBlocked, PromptOptions{}), PromptStatus::Error);
}

// "Keep the current PIN" is an answer only to a request that offered it. To
// any other request it is an error, never a change with no new PIN.
TEST(PromptPurposeGate, ANewPinLeftUnenteredCountsOnlyWhenTheRequestAllowedIt)
{
    Gate g;
    PinChangePromptResult kept;
    kept.status = PromptStatus::Ok;
    kept.current = LibreSCRS::Secure::String{"12345678"};
    kept.newPinEntered = false;
    g.inner.pinChangeResult = kept;

    const auto unoffered = g.gated.requestPinChange(withPurpose(PromptPurpose::Unblock));
    EXPECT_EQ(unoffered.status, PromptStatus::Error);
    EXPECT_FALSE(unoffered.current.has_value()) << "nothing of the reply survives the refusal";

    auto offered = withPurpose(PromptPurpose::Unblock);
    offered.newPinOptional = true;
    const auto taken = g.gated.requestPinChange(offered);
    EXPECT_EQ(taken.status, PromptStatus::Ok);
    EXPECT_FALSE(taken.newPinEntered);
    EXPECT_FALSE(taken.newPin.has_value());
    ASSERT_TRUE(taken.current.has_value());

    // A reply that says no new PIN was entered and still carries one says two
    // things at once.
    kept.newPin = LibreSCRS::Secure::String{"5555"};
    g.inner.pinChangeResult = kept;
    EXPECT_EQ(g.gated.requestPinChange(offered).status, PromptStatus::Error);

    // And a reply that says a new PIN was entered but carries none is not a
    // change either.
    PinChangePromptResult missing;
    missing.status = PromptStatus::Ok;
    missing.current = LibreSCRS::Secure::String{"12345678"};
    g.inner.pinChangeResult = missing;
    EXPECT_EQ(g.gated.requestPinChange(offered).status, PromptStatus::Error);
}

// --- every place that raises a PIN dialog --------------------------------------

namespace {

namespace Scenarios = CardScenarios;

// What one dialog was: its form, what it was for, and what it named.
struct Asked
{
    FakePrompter::Kind kind;
    std::optional<PromptPurpose> purpose;
    PromptOptions options;
};

// Records every dialog with its options, and answers each with the secret
// its purpose asks for on the scripted card. A change dialog it answered set
// the new PIN: the PIN is that one from then on.
class AnsweringPrompter final : public PrompterClientBase
{
public:
    std::vector<Asked> log;
    std::string_view pin = Scenarios::kPinValue;

    PromptResult requestPin(const PromptOptions& options) override
    {
        log.push_back({FakePrompter::Kind::Pin, options.purpose, options});
        const bool unblock = options.purpose == PromptPurpose::Unblock;
        return {PromptStatus::Ok, LibreSCRS::Secure::String{unblock ? Scenarios::kPukValue : pin}, ""};
    }
    PinChangePromptResult requestPinChange(const PromptOptions& options) override
    {
        log.push_back({FakePrompter::Kind::PinChange, options.purpose, options});
        std::string_view first = pin;
        pin = Scenarios::kNewPinValue;
        if (options.purpose == PromptPurpose::ActivatePin) {
            first = Scenarios::kTransportValue;
        } else if (options.purpose == PromptPurpose::Unblock) {
            first = Scenarios::kPukValue;
        }
        return {PromptStatus::Ok, LibreSCRS::Secure::String{first}, LibreSCRS::Secure::String{Scenarios::kNewPinValue},
                ""};
    }
    PromptStatus showNotice(NoticeKind, const PromptOptions& options) override
    {
        log.push_back({FakePrompter::Kind::Notice, std::nullopt, options});
        return PromptStatus::Ok;
    }
    PromptResult requestCan(const PromptOptions& options) override
    {
        log.push_back({FakePrompter::Kind::Can, std::nullopt, options});
        return {PromptStatus::Ok, LibreSCRS::Secure::String{"123456"}, ""};
    }
    PromptResult requestMrz(const PromptOptions& options) override
    {
        log.push_back({FakePrompter::Kind::Mrz, std::nullopt, options});
        return {PromptStatus::Error, std::nullopt, "no MRZ here"};
    }
};

class NullPhaseSink final : public OperationPhaseSink
{
public:
    void setPhase(std::uint32_t) noexcept override {}
};

// Signs whatever it is handed once the provider gives a PIN: what is judged
// here is the dialogs before it, not the signature.
class AcceptingSigner final : public Signer
{
public:
    SignOutcome sign(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&, const SignParams& params,
                     const ResolvedKey&, LibreSCRS::Auth::CredentialProvider credentials,
                     LibreSCRS::CancelToken) override
    {
        SignOutcome out;
        const auto result = credentials(LibreSCRS::Auth::AuthRequirement::forSigning());
        if (result.status != LibreSCRS::Auth::CredentialResult::Status::Ok) {
            out.status = SignOutcome::Status::Cancelled;
            return out;
        }
        out.status = SignOutcome::Status::Ok;
        out.signedDocumentBytes = params.inputDocument;
        out.resolvedFormat = params.format;
        out.resolvedLevel = params.level;
        out.chainComplete = true;
        return out;
    }
};

std::unique_ptr<CardSessionHolder> holderOver(const Scenarios::CardScenario& card)
{
    auto factory = [session = card.session](const std::string&)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return session;
    };
    auto resolver = [candidates = card.candidates()](std::span<const std::uint8_t>,
                                                     LibreSCRS::SmartCard::CardSession&) { return candidates; };
    return std::make_unique<CardSessionHolder>("Scripted reader", std::move(factory), std::move(resolver));
}

// The snapshot the list flow makes of @p card, read the way it reads it.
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

// One card and everything each of the five places runs through.
struct Site
{
    explicit Site(Scenarios::CardScenario scenario) : card(std::move(scenario)) {}

    Scenarios::CardScenario card;
    std::unique_ptr<CardSessionHolder> holder;
    FakeCardViewSource cardViews;
    LmCredentialManager credentials;
    AnsweringPrompter prompter;
    PromptSerializer serializer;
    CredentialCache cache;
    CredentialSnapshotCache snapshotCache;
    CardReadCache cardReadCache;
    NullPhaseSink phaseSink;
    LibreSCRS::CancelSource source;
    AcceptingSigner signer;
    BatchPinHolder pinHolder;

    SignParams params() const
    {
        SignParams p;
        p.certId = sha256Hex(card.certificate);
        p.inputDocument = {0x01};
        p.format = "pades";
        p.level = "b-b";
        p.packaging = "enveloped";
        return p;
    }

    bool sign()
    {
        holder = holderOver(card);
        SignFlow flow{SignFlowDeps{
            .holder = *holder,
            .cardViews = cardViews,
            .signer = signer,
            .credentialManager = credentials,
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .phaseSink = phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .params = params(),
            .token = source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
            .mayManageCredentials = [] { return true; },
            .cardChanged = [] {},
            .listing = [] { return std::optional<CredentialSnapshot>{}; },
        }};
        return flow.run().outcome == SignFlow::Outcome::Ok;
    }

    bool signBatch()
    {
        holder = holderOver(card);
        BatchSignFlow flow{BatchSignFlowDeps{
            .holder = *holder,
            .cardViews = cardViews,
            .signer = signer,
            .credentialManager = credentials,
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .phaseSink = phaseSink,
            .pinHolder = pinHolder,
            .cardKey = "card-A",
            .requester = "test-client",
            .params = params(),
            .documents = {BatchDocumentInput{"one.pdf", {0x01}}, BatchDocumentInput{"two.pdf", {0x02}}},
            .token = source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
            .mayManageCredentials = [] { return true; },
            .cardChanged = [] {},
            .listing = [] { return std::optional<CredentialSnapshot>{}; },
        }};
        return flow.run().outcome == BatchSignFlow::Outcome::Ok;
    }

    bool raw(Mechanism mechanism)
    {
        holder = holderOver(card);
        const RawCryptoOp op = [](const ResolvedKey&, Mechanism, std::span<const std::uint8_t>,
                                  const LibreSCRS::Secure::String*, LibreSCRS::SmartCard::CardSession&,
                                  LibreSCRS::CancelToken) { return RawCryptoResult{RawCryptoStatus::Ok, {0x01}}; };
        RawCryptoFlow flow{RawCryptoFlowDeps{
            .holder = *holder,
            .cardViews = cardViews,
            .credentialManager = credentials,
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .phaseSink = phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .key = card.key,
            .preflight = [](const ResolvedKey&, Mechanism, std::span<const std::uint8_t>,
                            LibreSCRS::SmartCard::CardSession&) { return RawCryptoStatus::Ok; },
            .signOp = op,
            .decryptOp = op,
            .deriveOp = op,
            .token = source.token(),
            .anyPinVerified = {},
            .isPinVerified = {},
            .markPinVerified = {},
            .clearPinVerified = {},
            .allowPrompt = [] { return true; },
            .promptBudgetLeft = [] { return true; },
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
            .mayManageCredentials = [] { return true; },
            .cardChanged = [] {},
            .listing = [] { return std::optional<CredentialSnapshot>{}; },
        }};
        const std::vector<std::uint8_t> input(32, 0x5A);
        switch (mechanism) {
        case Mechanism::RsaPkcs1Decrypt:
            return flow.runDecrypt(mechanism, input).outcome == RawCryptoFlow::Outcome::Ok;
        case Mechanism::EcdhDerive:
            return flow.runDerive(input).outcome == RawCryptoFlow::Outcome::Ok;
        default:
            return flow.runSign(mechanism, input).outcome == RawCryptoFlow::Outcome::Ok;
        }
    }

    bool activateKey()
    {
        holder = holderOver(card);
        return runKeyActivation(KeyActivationFlowDeps{
                                    .holder = *holder,
                                    .cardViews = cardViews,
                                    .credentials = credentials,
                                    .prompter = prompter,
                                    .serializer = serializer,
                                    .cache = cache,
                                    .snapshotCache = snapshotCache,
                                    .cardReadCache = cardReadCache,
                                    .phaseSink = phaseSink,
                                    .snapshot = listingOf(card),
                                    .key = card.key,
                                    .cardKey = "card-A",
                                    .requester = "test-client",
                                    .reader = "Scripted reader",
                                    .artifact = "signing-key",
                                    .token = source.token(),
                                    .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
                                    .mayManageCredentials = [] { return true; },
                                })
                   .outcome == CredentialOutcome::Ok;
    }

    bool managePin(std::string verb, bool withKey = false)
    {
        holder = holderOver(card);
        CredentialSnapshot snapshot = listingOf(card);
        card.card->log.clear();
        PinManageFlowDeps deps{
            .holder = *holder,
            .cardViews = cardViews,
            .credentialManager = credentials,
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .snapshotCache = snapshotCache,
            .cardReadCache = cardReadCache,
            .phaseSink = phaseSink,
            .snapshot = &snapshot,
            .cardKey = "card-A",
            .requester = "test-client",
            .reader = "Scripted reader",
            .artifact = "",
            .token = source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
        };
        PinManageRequest request;
        request.cardKey = "card-A";
        request.pinId = pinIdText(card.pin).value();
        request.verb = std::move(verb);
        if (withKey) {
            request.activateKey = std::vector<std::uint8_t>(card.key.bytes.begin(), card.key.bytes.end());
        }
        return runPinManage(deps, request).outcome == CredentialOutcome::Ok;
    }
};

// A dialog the holder answers for a key: every dialog of an operation with a
// key and of the activation of one -- its steps before the PIN as well --
// and, of a PIN step the client asks for, one that says what becomes of a key.
[[nodiscard]] bool isForAKey(const Asked& asked, bool explicitStep)
{
    return !explicitStep || asked.options.keyActivation.has_value();
}

using Form = FakePrompter::Kind;
using Dialog = std::pair<Form, std::optional<PromptPurpose>>;

constexpr Dialog kUse{Form::Pin, PromptPurpose::Use};
constexpr Dialog kActivateKey{Form::Pin, PromptPurpose::ActivateKey};
constexpr Dialog kUnblockWithTheCode{Form::Pin, PromptPurpose::Unblock};
constexpr Dialog kUnblockAndSet{Form::PinChange, PromptPurpose::Unblock};
constexpr Dialog kChange{Form::PinChange, PromptPurpose::Change};
constexpr Dialog kActivatePin{Form::PinChange, PromptPurpose::ActivatePin};
constexpr Dialog kNotice{Form::Notice, std::nullopt};

struct Row
{
    std::string name;
    Scenarios::CardScenario (*card)();
    // Changes the card before the place runs; none: as the scenario is.
    void (*adjust)(Scenarios::CardScenario&);
    // The place, run on the site; whether it ended Ok.
    std::function<bool(Site&)> run;
    std::vector<Dialog> dialogs;
    bool ok;
    // A PIN step the client asks for, of no key unless it names one.
    bool explicitStep = false;
};

// The card asks for a channel before it is read: the rules of secure
// messaging hold, and the read lists no PIN.
void underSecureMessaging(Scenarios::CardScenario& s)
{
    s.plugin().script.preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
}

void keyWaits(Scenarios::CardScenario& s)
{
    Scenarios::Detail::keyWaitsForActivation(s, true);
}

void asIs(Scenarios::CardScenario&) {}

std::vector<Row> everyPlace()
{
    std::vector<Row> rows;
    // The three operations with a key, through each state of the card the
    // table before the PIN dialog has a dialog for.
    const std::vector<std::pair<std::string, std::function<bool(Site&)>>> operations{
        {"sign", [](Site& s) { return s.sign(); }},
        {"batch", [](Site& s) { return s.signBatch(); }},
        {"raw sign", [](Site& s) { return s.raw(Mechanism::EcdsaSign); }},
        {"raw decrypt", [](Site& s) { return s.raw(Mechanism::RsaPkcs1Decrypt); }},
        {"raw derive", [](Site& s) { return s.raw(Mechanism::EcdhDerive); }},
    };
    struct State
    {
        std::string name;
        Scenarios::CardScenario (*card)();
        void (*adjust)(Scenarios::CardScenario&);
        std::vector<Dialog> dialogs;
        bool ok;
    };
    const std::vector<State> states{
        {"use", &Scenarios::operationalPinActiveKey, &asIs, {kUse}, true},
        {"activate key", &Scenarios::operationalPinKeyPendingActivatable, &asIs, {kActivateKey, kUse}, true},
        {"unblock, reset only",
         &Scenarios::blockedPinHolderRecoveryResetOnly,
         &asIs,
         {kUnblockWithTheCode, kUse},
         true},
        {"unblock, sets a new PIN",
         &Scenarios::blockedPinHolderRecoverySetsNewPin,
         &asIs,
         {kUnblockAndSet, kUse},
         true},
        {"unblock, new PIN optional",
         &Scenarios::blockedPinHolderRecoveryNewPinOptional,
         &asIs,
         {kUnblockAndSet, kUse},
         true},
        {"change", &Scenarios::pinNeedsChangeChangeable, &asIs, {kChange, kUse}, true},
        {"activate PIN", &Scenarios::transportPinActivatableKeyActive, &asIs, {kActivatePin, kUse}, true},
        {"activate PIN and key", &Scenarios::transportPinKeyPendingActivatable, &asIs, {kActivatePin, kUse}, true},
        {"blocked", &Scenarios::blockedPinNoRecovery, &asIs, {kNotice}, false},
        {"key not active", &Scenarios::operationalPinKeyPendingNotActivatable, &asIs, {kNotice}, false},
        {"under secure messaging", &Scenarios::operationalPinActiveKey, &underSecureMessaging, {kUse}, true},
    };
    for (const auto& [operation, run] : operations) {
        for (const auto& state : states) {
            rows.push_back({operation + ": " + state.name, state.card, state.adjust, run, state.dialogs, state.ok});
        }
    }

    // The activation of a key the client asks for.
    const auto activate = [](Site& s) { return s.activateKey(); };
    rows.push_back(
        {"activate key", &Scenarios::operationalPinKeyPendingActivatable, &asIs, activate, {kActivateKey}, true});
    rows.push_back({"activate key, PIN to change first",
                    &Scenarios::pinNeedsChangeChangeable,
                    &keyWaits,
                    activate,
                    {kChange, kActivateKey},
                    true});
    rows.push_back({"activate key, with the transport PIN",
                    &Scenarios::transportPinKeyPendingActivatable,
                    &asIs,
                    activate,
                    {kActivatePin},
                    true});
    rows.push_back({"activate key under secure messaging",
                    &Scenarios::secureMessagingAlreadyEstablished,
                    &keyWaits,
                    activate,
                    {kActivateKey},
                    true});

    // The PIN steps the client asks for.
    const auto manage = [](std::string verb, bool withKey = false) {
        return std::function<bool(Site&)>{
            [verb = std::move(verb), withKey](Site& s) { return s.managePin(verb, withKey); }};
    };
    rows.push_back({"change", &Scenarios::operationalPinActiveKey, &asIs, manage("change"), {kChange}, true, true});
    rows.push_back({"activate PIN",
                    &Scenarios::transportPinActivatableKeyActive,
                    &asIs,
                    manage("activate_pin"),
                    {kActivatePin},
                    true,
                    true});
    rows.push_back({"activate PIN and key",
                    &Scenarios::transportPinKeyPendingActivatable,
                    &asIs,
                    manage("activate_pin", true),
                    {kActivatePin},
                    true,
                    true});
    rows.push_back({"unblock, reset only",
                    &Scenarios::blockedPinHolderRecoveryResetOnly,
                    &asIs,
                    manage("unblock"),
                    {kUnblockWithTheCode},
                    true,
                    true});
    rows.push_back({"unblock, sets a new PIN",
                    &Scenarios::blockedPinHolderRecoverySetsNewPin,
                    &asIs,
                    manage("unblock"),
                    {kUnblockAndSet},
                    true,
                    true});
    rows.push_back({"unblock, new PIN optional",
                    &Scenarios::blockedPinHolderRecoveryNewPinOptional,
                    &asIs,
                    manage("unblock"),
                    {kUnblockAndSet},
                    true,
                    true});
    rows.push_back({"change under secure messaging",
                    &Scenarios::secureMessagingAlreadyEstablished,
                    &asIs,
                    manage("change"),
                    {kChange},
                    true,
                    true});
    return rows;
}

std::ostream& operator<<(std::ostream& out, const Dialog& dialog)
{
    out << (dialog.first == Form::Pin         ? "pin"
            : dialog.first == Form::PinChange ? "change_pin"
            : dialog.first == Form::Notice    ? "notice"
                                              : "channel")
        << "/" << (dialog.second ? LibreSCRS::PrompterWire::purposeToken(*dialog.second) : std::string_view{"none"});
    return out;
}

} // namespace

// Each of the five places, through every row of the purposes the dialogs
// carry: every PIN dialog names what it is for and the PIN typed into it --
// under secure messaging with no listing a PIN of unknown kind, still named --
// and every dialog of an operation with a key, or of a step that names one,
// names the key. A dialog without a fitting
// purpose would not even reach the prompter; the expected dialogs say that it
// did.
TEST(PromptPurposeGate, EveryPromptSiteSendsPurposeKindAndKey)
{
    for (const auto& row : everyPlace()) {
        SCOPED_TRACE(row.name);
        auto card = row.card();
        row.adjust(card);
        Site site{std::move(card)};

        EXPECT_EQ(row.run(site), row.ok);

        std::vector<Dialog> dialogs;
        for (const auto& asked : site.prompter.log) {
            if (asked.kind == Form::Can || asked.kind == Form::Mrz) {
                continue; // a channel secret, not a PIN
            }
            dialogs.emplace_back(asked.kind, asked.purpose);
            EXPECT_FALSE(asked.options.pinKind.empty()) << "a dialog that does not say which PIN";
            if (asked.kind != Form::Notice) {
                // Redundant by construction: the gate forwards no PIN dialog
                // without a purpose, and the sequence below would miss it.
                EXPECT_TRUE(asked.purpose.has_value());
                EXPECT_FALSE(asked.options.pinId.empty()) << "a dialog that does not name its PIN";
            }
            if (isForAKey(asked, row.explicitStep)) {
                EXPECT_FALSE(asked.options.keyLabel.empty()) << "a dialog for a key that does not name it";
            }
        }
        EXPECT_EQ(dialogs, row.dialogs);
    }
}
