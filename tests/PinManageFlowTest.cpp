// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The permanent PIN steps -- a change, the activation of a transport PIN
// (alone or together with the key it protects), the unblock with the
// unblocking code, and the activation of a key -- over the scripted card.
// Every case reads the card through the production card view, runs the real
// credential seam and the production flow, and asserts what the card was
// asked (its call log), what the holder was asked (the prompter's log), the
// outcome, and the counters the card keeps before and after.
//
// Every value is made up; none was ever a PIN of a real card.
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/operations/PinChangeFlow.h>
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/Agent/value/PinIdText.h>
#include "operations/CardView.h"
#include "operations/CredentialListFlow.h" // recordDecisions
#include "operations/KeyActivationFlow.h"
#include "operations/KeyUsePreparation.h"

#include "fakes/CardScenarios.h"
#include "fakes/FakeCardViewSource.h"
#include "fakes/FakePrompter.h"
#include "fakes/ScriptedCardPlugin.h"

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <gtest/gtest.h>
#include <algorithm>
#include <cstddef>
#include <cstdint>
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

namespace Scenarios = CardScenarios;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::PrompterWire::KeyActivation;
using LibreSCRS::PrompterWire::PromptPurpose;

LibreSCRS::Secure::String secret(std::string_view value)
{
    return LibreSCRS::Secure::String{value};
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

std::unique_ptr<CardSessionHolder> holderOver(const Scenarios::CardScenario& card, int& opens)
{
    auto factory = [session = card.session, &opens](const std::string&)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        ++opens;
        return session;
    };
    auto resolver = [candidates = card.candidates()](std::span<const std::uint8_t>,
                                                     LibreSCRS::SmartCard::CardSession&) { return candidates; };
    return std::make_unique<CardSessionHolder>("Scripted reader", std::move(factory), std::move(resolver));
}

// The snapshot the list flow makes of @p card: the production flow, over the
// production card view and the production seam.
CredentialSnapshot listingOf(const Scenarios::CardScenario& card)
{
    int opens = 0;
    const auto holder = holderOver(card, opens);
    FakeCardViewSource cardViews;
    LmCredentialManager credentials;
    FakePrompter prompter;
    PromptSerializer serializer;
    CredentialCache cache;
    CredentialSnapshotCache snapshotCache;
    RecordingPhaseSink phaseSink;
    const auto result = CredentialListFlow{
        CredentialListFlowDeps{
            .holder = *holder,
            .cardViews = cardViews,
            .credentials = credentials,
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .snapshotCache = snapshotCache,
            .phaseSink = phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .artifact = "credentials",
            .token = LibreSCRS::CancelToken{},
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
        }}.run();
    EXPECT_EQ(result.outcome, CredentialListFlow::Outcome::Ok);
    return result.snapshot;
}

[[nodiscard]] bool isMutation(CardEntry entry)
{
    return entry == CardEntry::ChangePin || entry == CardEntry::UnblockPin ||
           entry == CardEntry::ActivateTransportPin || entry == CardEntry::ActivateSigningKey;
}

[[nodiscard]] bool isRead(CardEntry entry)
{
    return entry == CardEntry::ReadCertificates || entry == CardEntry::ReadKeys || entry == CardEntry::GetPinList;
}

// The calls of the log that change the card, in order.
std::vector<CardCall> mutationsOf(const Scenarios::CardScenario& card)
{
    std::vector<CardCall> out;
    for (auto& call : card.card->log.calls()) {
        if (isMutation(call.entry)) {
            out.push_back(std::move(call));
        }
    }
    return out;
}

CardCall callOf(std::string pluginId, CardEntry entry, std::vector<std::size_t> lengths)
{
    CardCall call;
    call.pluginId = std::move(pluginId);
    call.entry = entry;
    call.valueLengths = std::move(lengths);
    return call;
}

CardCall pinCall(std::string pluginId, CardEntry entry, const LibreSCRS::Plugin::PinId& pin,
                 std::vector<std::size_t> lengths)
{
    CardCall call = callOf(std::move(pluginId), entry, std::move(lengths));
    call.pin = pin;
    return call;
}

CardCall unblockCall(std::string pluginId, const Scenarios::CardScenario& card, std::vector<std::size_t> lengths)
{
    CardCall call = pinCall(std::move(pluginId), CardEntry::UnblockPin, card.pin, std::move(lengths));
    call.unblockingPin = card.puk;
    return call;
}

CardCall keyCall(std::string pluginId, const LibreSCRS::Plugin::KeyId& key, std::vector<std::size_t> lengths)
{
    CardCall call = callOf(std::move(pluginId), CardEntry::ActivateSigningKey, std::move(lengths));
    call.key = key;
    return call;
}

constexpr std::size_t kPinLength = Scenarios::kPinValue.size();
constexpr std::size_t kTransportLength = Scenarios::kTransportValue.size();
constexpr std::size_t kNewLength = Scenarios::kNewPinValue.size();
constexpr std::size_t kPukLength = Scenarios::kPukValue.size();

PinChangePromptResult twoSecrets(std::string_view first, std::string_view second)
{
    return PinChangePromptResult{PromptStatus::Ok, secret(first), secret(second), ""};
}

// The production seam, with a card that may raise its channel inside the
// mutation itself, unannounced: the session carries secure messaging from the
// call on.
class ChannelRaisingSeam final : public CredentialManager
{
public:
    bool raiseInTheMutation = false;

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
        auto answer = m_seam.activateSigningKey(session, plugin, key, signPin);
        raise(session);
        return answer;
    }

private:
    void raise(LibreSCRS::SmartCard::CardSession& session) const
    {
        if (raiseInTheMutation) {
            LibreSCRS::SmartCard::Testing::installStandInChannel(
                session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);
        }
    }
    LmCredentialManager m_seam;
};

// One card in the reader and everything a mutation of it runs through.
struct Rig
{
    explicit Rig(Scenarios::CardScenario scenario) : card(std::move(scenario))
    {
        snapshot = listingOf(card);
        card.card->log.clear();
    }

    Scenarios::CardScenario card;
    std::unique_ptr<CardSessionHolder> holder;
    FakeCardViewSource cardViews;
    ChannelRaisingSeam credentials;
    FakePrompter prompter;
    PromptSerializer serializer;
    CredentialCache cache;
    CredentialSnapshotCache snapshotCache;
    CardReadCache cardReadCache;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;
    CredentialSnapshot snapshot;
    // How many times a flow opened the card.
    int opens = 0;

    [[nodiscard]] PinManageRequest request(std::string verb, std::optional<LibreSCRS::Plugin::KeyId> key = {},
                                           std::optional<LibreSCRS::Plugin::PinId> pin = {}) const
    {
        PinManageRequest r;
        r.cardKey = "card-A";
        r.pinId = pinIdText(pin.value_or(card.pin)).value();
        r.verb = std::move(verb);
        if (key) {
            r.activateKey = std::vector<std::uint8_t>(key->bytes.begin(), key->bytes.end());
        }
        return r;
    }

    CredentialOpResult manage(const PinManageRequest& r)
    {
        holder = holderOver(card, opens);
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
        return runPinManage(deps, r);
    }

    CredentialOpResult manage(std::string verb, std::optional<LibreSCRS::Plugin::KeyId> key = {})
    {
        return manage(request(std::move(verb), key));
    }

    CredentialOpResult activateKey(const LibreSCRS::Plugin::KeyId& key)
    {
        holder = holderOver(card, opens);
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
            .snapshot = snapshot,
            .key = key,
            .cardKey = "card-A",
            .requester = "test-client",
            .reader = "Scripted reader",
            .artifact = "signing-key",
            .token = source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
        });
    }
};

// The holder's name on the scripted card's certificate.
constexpr std::string_view kHolderName = "Signature key";
constexpr std::string_view kKeyLabel = "Signature key";

} // namespace

// --- activation of a transport PIN -------------------------------------------

TEST(PinManageFlow, ActivatesThePinOnly)
{
    Rig rig{Scenarios::transportPinActivatableKeyActive()};
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);

    const auto result = rig.manage("activate_pin");

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_EQ(result.pinStateAfter, std::optional<std::string>{"operational"});
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{pinCall("scripted-first", CardEntry::ActivateTransportPin,
                                                          rig.card.pin, {kTransportLength, kNewLength})}))
        << describe(rig.card.card->log.calls());
    ASSERT_EQ(rig.prompter.calls, std::vector{FakePrompter::Kind::PinChange});
    const auto& opts = rig.prompter.lastChangePromptOptions;
    EXPECT_EQ(opts.purpose, std::optional{PromptPurpose::ActivatePin});
    EXPECT_EQ(opts.pinKind, "sign");
    EXPECT_EQ(opts.keyActivation, std::nullopt) << "the key is active: the dialog says nothing of it";
    EXPECT_TRUE(rig.card.card->pin(rig.card.pin).value == secret(Scenarios::kNewPinValue));
    EXPECT_EQ(rig.card.card->pin(rig.card.pin).state(), PinState::Operational);
}

TEST(PinManageFlow, ActivatesThePinThenTheKeyWithTheNewPin)
{
    Rig rig{Scenarios::transportPinKeyPendingActivatable()};
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);
    const auto before = rig.card.card->counters();
    ASSERT_EQ(before.keysPendingActivation, std::vector{true});

    const auto result = rig.manage("activate_pin", rig.card.key);

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_EQ(result.retriesLeft, std::nullopt);
    EXPECT_EQ(result.pinStateAfter, std::optional<std::string>{"operational"});
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{pinCall("scripted-first", CardEntry::ActivateTransportPin,
                                                          rig.card.pin, {kTransportLength, kNewLength}),
                                                  keyCall("scripted-first", rig.card.key, {kNewLength})}))
        << "the PIN first, then the key with the PIN just set\n"
        << describe(rig.card.card->log.calls());
    ASSERT_EQ(rig.prompter.calls, std::vector{FakePrompter::Kind::PinChange}) << "one dialog for both steps";
    const auto& opts = rig.prompter.lastChangePromptOptions;
    EXPECT_EQ(opts.purpose, std::optional{PromptPurpose::ActivatePin});
    EXPECT_EQ(opts.keyActivation, std::optional{KeyActivation::Included});
    EXPECT_EQ(opts.keyLabel, kKeyLabel);
    EXPECT_EQ(opts.cardLabel, kHolderName);
    const auto after = rig.card.card->counters();
    EXPECT_EQ(after.keysPendingActivation, std::vector{false}) << "the key of the card is active";
    EXPECT_EQ(rig.card.card->pin(rig.card.pin).state(), PinState::Operational);
}

TEST(PinManageFlow, FirstCallFailureSkipsTheSecond)
{
    Rig rig{Scenarios::transportPinKeyPendingActivatable()};
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kWrongValue, Scenarios::kNewPinValue);

    const auto result = rig.manage("activate_pin", rig.card.key);

    EXPECT_EQ(result.outcome, CredentialOutcome::InvalidPin);
    EXPECT_EQ(result.retriesLeft, std::optional{2}) << "the tries of the transport PIN";
    EXPECT_FALSE(result.blocked);
    EXPECT_EQ(result.pinStateAfter, std::optional<std::string>{"transport"}) << "nothing was changed";
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{pinCall("scripted-first", CardEntry::ActivateTransportPin,
                                                          rig.card.pin, {Scenarios::kWrongValue.size(), kNewLength})}))
        << "the key is not asked after the PIN step failed\n"
        << describe(rig.card.card->log.calls());
    EXPECT_EQ(rig.card.card->counters().keysPendingActivation, std::vector{true});
    EXPECT_EQ(rig.card.card->pin(rig.card.pin).retriesLeft, 2);
}

TEST(PinManageFlow, SecondCallFailureReportsItsOutcomeAndOperationalState)
{
    Rig rig{Scenarios::transportPinKeyActivationFailsOnce()};
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);

    const auto result = rig.manage("activate_pin", rig.card.key);

    EXPECT_EQ(result.outcome, CredentialOutcome::KeyActivationFailed) << "the outcome of the step that failed";
    EXPECT_EQ(result.retriesLeft, std::nullopt) << "no verdict on the new PIN";
    EXPECT_EQ(result.pinStateAfter, std::optional<std::string>{"operational"}) << "what the first step did stays";
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{pinCall("scripted-first", CardEntry::ActivateTransportPin,
                                                          rig.card.pin, {kTransportLength, kNewLength}),
                                                  keyCall("scripted-first", rig.card.key, {kNewLength})}))
        << describe(rig.card.card->log.calls());
    EXPECT_TRUE(rig.card.card->pin(rig.card.pin).value == secret(Scenarios::kNewPinValue));
    EXPECT_EQ(rig.card.card->counters().keysPendingActivation, std::vector{true});
}

TEST(PinManageFlow, KeyThatCannotBeActivatedIsSaidInTheDialog)
{
    Rig rig{Scenarios::transportPinKeyPendingNotActivatable()};
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);

    const auto result = rig.manage("activate_pin");

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    ASSERT_EQ(rig.prompter.calls, std::vector{FakePrompter::Kind::PinChange});
    const auto& opts = rig.prompter.lastChangePromptOptions;
    EXPECT_EQ(opts.keyActivation, std::optional{KeyActivation::NotAvailable}) << "the key stays inactive";
    EXPECT_EQ(opts.keyLabel, kKeyLabel) << "and the dialog names it";
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{pinCall("scripted-first", CardEntry::ActivateTransportPin,
                                                          rig.card.pin, {kTransportLength, kNewLength})}));
    EXPECT_EQ(rig.card.card->counters().keysPendingActivation, std::vector{true});
}

// A key that is not on offer, or cannot be activated, ends the request
// before anything: no dialog and no call to the card.
TEST(PinManageFlow, ActivateKeyChecksPrecedeTheFirstCall)
{
    struct Case
    {
        std::string_view name;
        Scenarios::CardScenario (*make)();
    };
    const Case cases[] = {
        {"keyCannotBeActivated", &Scenarios::transportPinKeyPendingNotActivatable},
        {"keyIsActive", &Scenarios::transportPinActivatableKeyActive},
        {"keyIsNotOffered",
         [] {
             auto s = Scenarios::certificateWithMismatchedKey();
             Scenarios::Detail::putInTransport(s, true);
             Scenarios::Detail::keyWaitsForActivation(s, true);
             return s;
         }},
    };
    for (const auto& c : cases) {
        Rig rig{c.make()};
        rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);
        const auto before = rig.card.card->counters();

        const auto result = rig.manage("activate_pin", rig.card.key);

        EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported) << c.name;
        EXPECT_TRUE(rig.prompter.calls.empty()) << c.name;
        EXPECT_TRUE(rig.card.card->log.calls().empty()) << c.name << "\n" << describe(rig.card.card->log.calls());
        EXPECT_EQ(rig.card.card->counters(), before) << c.name;
    }

    // The card in the reader decides too: a key that can no longer be
    // activated there is not, though the listing offered it.
    Rig rig{Scenarios::transportPinKeyPendingActivatable()};
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);
    rig.card.card->key(rig.card.key).record.activatable = false;
    const auto before = rig.card.card->counters();

    const auto result = rig.manage("activate_pin", rig.card.key);

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(rig.prompter.calls.empty());
    EXPECT_TRUE(mutationsOf(rig.card).empty()) << describe(rig.card.card->log.calls());
    EXPECT_EQ(rig.card.card->counters(), before);
}

// A key is activated with the PIN that protects it and with no other.
TEST(PinManageFlow, MismatchedPairNeverActivates)
{
    auto make = [] {
        auto s = Scenarios::userPinAndSignPinKeys();
        auto& user = s.card->pin(s.otherPin);
        user.lifecycle = PinState::Transport;
        user.value = secret(Scenarios::kTransportValue);
        user.declared.activatable = true;
        user.declared.canChange = true;
        Scenarios::Detail::keyWaitsForActivation(s, true);
        return s;
    };

    // Refused at the entry: the listing says the PIN protects another key.
    {
        Rig rig{make()};
        const auto request = rig.request("activate_pin", rig.card.key, rig.card.otherPin);
        const auto valid = validatePinManageRequest(request, &rig.snapshot);
        ASSERT_FALSE(valid.has_value());
        EXPECT_EQ(valid.error(), EntryError::InvalidCombination);
    }
    // And on the card: a listing that claims the pair does not make it one.
    Rig rig{make()};
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);
    for (auto& record : rig.snapshot.records) {
        if (record.pin == rig.card.otherPin) {
            record.protects.push_back(rig.card.key.bytes);
        }
    }
    const auto before = rig.card.card->counters();

    const auto result = rig.manage(rig.request("activate_pin", rig.card.key, rig.card.otherPin));

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(rig.prompter.calls.empty());
    EXPECT_TRUE(mutationsOf(rig.card).empty()) << describe(rig.card.card->log.calls());
    EXPECT_EQ(rig.card.card->counters(), before);
}

// --- unblock ------------------------------------------------------------------

TEST(PinManageFlow, UnblockResetOnlyAsksOnlyForThePuk)
{
    Rig rig{Scenarios::blockedPinHolderRecoveryResetOnly()};
    rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};

    const auto result = rig.manage("unblock");

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    EXPECT_EQ(result.pinStateAfter, std::optional<std::string>{"operational"});
    ASSERT_EQ(rig.prompter.calls, std::vector{FakePrompter::Kind::Pin}) << "one field: the unblocking code";
    const auto& opts = rig.prompter.lastPinPromptOptions;
    EXPECT_EQ(opts.purpose, std::optional{PromptPurpose::Unblock});
    EXPECT_EQ(opts.pinKind, "puk");
    EXPECT_EQ(opts.pinId, pinIdText(rig.card.puk).value());
    EXPECT_EQ(opts.targetPinKind, "sign");
    EXPECT_EQ(opts.targetPinLabel, "Signature PIN");
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{unblockCall("scripted-first", rig.card, {kPukLength, 0})}))
        << "no new PIN: the PIN keeps its value\n"
        << describe(rig.card.card->log.calls());
    EXPECT_EQ(rig.card.card->pin(rig.card.pin).retriesLeft, 3);
    EXPECT_TRUE(rig.card.card->pin(rig.card.pin).value == secret(Scenarios::kPinValue));
    EXPECT_EQ(rig.card.card->pin(rig.card.puk).usesLeft, std::optional{4}) << "the code spent one use";
}

TEST(PinManageFlow, UnblockSetsANewPin)
{
    Rig rig{Scenarios::blockedPinHolderRecoverySetsNewPin()};
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPukValue, Scenarios::kNewPinValue);

    const auto result = rig.manage("unblock");

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    ASSERT_EQ(rig.prompter.calls, std::vector{FakePrompter::Kind::PinChange});
    const auto& opts = rig.prompter.lastChangePromptOptions;
    EXPECT_EQ(opts.purpose, std::optional{PromptPurpose::Unblock});
    EXPECT_EQ(opts.pinKind, "puk");
    EXPECT_FALSE(opts.newPinOptional);
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{unblockCall("scripted-first", rig.card, {kPukLength, kNewLength})}));
    EXPECT_TRUE(rig.card.card->pin(rig.card.pin).value == secret(Scenarios::kNewPinValue));
    EXPECT_EQ(rig.card.card->pin(rig.card.pin).retriesLeft, 3);
}

TEST(PinManageFlow, UnblockWithOptionalNewPinBothWays)
{
    for (const bool entered : {true, false}) {
        Rig rig{Scenarios::blockedPinHolderRecoveryNewPinOptional()};
        if (entered) {
            rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPukValue, Scenarios::kNewPinValue);
        } else {
            PinChangePromptResult kept{PromptStatus::Ok, secret(Scenarios::kPukValue), std::nullopt, ""};
            kept.newPinEntered = false;
            rig.prompter.pinChangeResult = std::move(kept);
        }

        const auto result = rig.manage("unblock");

        EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << "entered=" << entered;
        EXPECT_TRUE(rig.prompter.lastChangePromptOptions.newPinOptional) << "entered=" << entered;
        EXPECT_EQ(mutationsOf(rig.card),
                  (std::vector{unblockCall("scripted-first", rig.card, {kPukLength, entered ? kNewLength : 0})}))
            << "entered=" << entered << "\n"
            << describe(rig.card.card->log.calls());
        EXPECT_TRUE(rig.card.card->pin(rig.card.pin).value ==
                    secret(entered ? Scenarios::kNewPinValue : Scenarios::kPinValue))
            << "entered=" << entered;
    }
}

// An "ok" that carries an empty new PIN is not "keep the PIN": an empty secret
// is never a signal. The card is not asked.
TEST(PinManageFlow, EmptySecondSecretWithOkIsAnError)
{
    Rig rig{Scenarios::blockedPinHolderRecoveryNewPinOptional()};
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPukValue, "");
    const auto before = rig.card.card->counters();

    const auto result = rig.manage("unblock");

    EXPECT_EQ(result.outcome, CredentialOutcome::MissingFields);
    EXPECT_TRUE(mutationsOf(rig.card).empty()) << describe(rig.card.card->log.calls());
    EXPECT_EQ(rig.card.card->counters(), before);
}

TEST(PinManageFlow, UnblockOfANonBlockedPinIsUnsupported)
{
    Rig rig{Scenarios::operationalPinActiveKey()};
    rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};
    ASSERT_TRUE(rig.snapshot.records.front().unblockable) << "the PIN can be unblocked once it is blocked";
    const auto before = rig.card.card->counters();

    const auto result = rig.manage("unblock");

    EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(rig.prompter.calls.empty());
    EXPECT_TRUE(mutationsOf(rig.card).empty()) << describe(rig.card.card->log.calls());
    EXPECT_EQ(rig.card.card->counters(), before);
}

// The first field takes the unblocking code and the second the new PIN: each
// is bounded by the record of the secret typed into it.
TEST(PinManageFlow, UnblockLengthBoundsComeFromThePukRecord)
{
    for (const bool newPin : {false, true}) {
        auto scenario =
            newPin ? Scenarios::blockedPinHolderRecoverySetsNewPin() : Scenarios::blockedPinHolderRecoveryResetOnly();
        scenario.card->pin(scenario.puk).declared.minLength = 8;
        scenario.card->pin(scenario.puk).declared.maxLength = 12;
        Rig rig{std::move(scenario)};
        rig.prompter.pinResult = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};
        rig.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Cancelled, std::nullopt, std::nullopt, ""};

        const auto result = rig.manage("unblock");

        EXPECT_EQ(result.outcome, CredentialOutcome::UserCancelled);
        const auto& opts = newPin ? rig.prompter.lastChangePromptOptions : rig.prompter.lastPinPromptOptions;
        EXPECT_EQ(opts.minLength, 8U) << "newPin=" << newPin;
        EXPECT_EQ(opts.maxLength, 12U) << "newPin=" << newPin;
        if (newPin) {
            EXPECT_EQ(opts.newMinLength, 6U) << "the new PIN keeps the rule of the PIN";
            EXPECT_EQ(opts.newMaxLength, 8U);
        }
        EXPECT_TRUE(mutationsOf(rig.card).empty());
    }
}

TEST(PinManageFlow, UnblockShowsUsesAndUnblocksLeft)
{
    auto scenario = Scenarios::blockedPinHolderRecoveryResetOnly();
    scenario.card->pin(scenario.pin).unblocksLeft = 2;
    Rig rig{std::move(scenario)};
    rig.prompter.pinResult = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};

    static_cast<void>(rig.manage("unblock"));

    ASSERT_EQ(rig.prompter.calls, std::vector{FakePrompter::Kind::Pin});
    const auto& opts = rig.prompter.lastPinPromptOptions;
    EXPECT_EQ(opts.usesLeft, std::optional{5U}) << "the uses of the unblocking code";
    EXPECT_EQ(opts.unblocksLeft, std::optional{2U}) << "the unblocks of the PIN";
    EXPECT_EQ(opts.retriesLeft, std::optional{3U}) << "the tries of the unblocking code";
    EXPECT_EQ(opts.retriesMax, std::optional{3U});
    EXPECT_EQ(opts.cardLabel, kHolderName);
}

// --- outcomes -------------------------------------------------------------------

TEST(PinManageFlow, PinStateAfterIsAbsentWhenTheRereadFails)
{
    for (const std::string_view verb : {"change", "activate_pin"}) {
        Rig rig{verb == "change" ? Scenarios::operationalPinActiveKey()
                                 : Scenarios::transportPinActivatableKeyActive()};
        rig.prompter.pinChangeResult =
            twoSecrets(verb == "change" ? Scenarios::kPinValue : Scenarios::kTransportValue, Scenarios::kNewPinValue);
        // The card stops answering once the step is asked for.
        rig.cardViews.onRead = [&rig](const CardView&) {
            rig.card.plugin().script.throwing.insert(CardEntry::GetPinList);
        };

        const auto result = rig.manage(std::string{verb});

        EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << verb;
        EXPECT_EQ(result.pinStateAfter, std::nullopt) << verb << ": a state that was not read is not reported";
        EXPECT_EQ(mutationsOf(rig.card).size(), 1U) << verb;
    }
}

// A plugin's error without a count of tries is no verdict on the secret.
TEST(PinManageFlow, PluginErrorWithoutRetriesIsNotAWrongPin)
{
    auto scenario = Scenarios::blockedPinHolderRecoveryResetOnly();
    scenario.card->resetFailsAfterAcceptedCode = true;
    Rig rig{std::move(scenario)};
    rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};

    const auto result = rig.manage("unblock");

    EXPECT_EQ(result.outcome, CredentialOutcome::PluginError);
    EXPECT_NE(result.outcome, CredentialOutcome::InvalidPin);
    EXPECT_EQ(result.retriesLeft, std::nullopt);
    EXPECT_FALSE(result.blocked);
    EXPECT_EQ(result.pinStateAfter, std::optional<std::string>{"blocked"});
    EXPECT_EQ(rig.card.card->pin(rig.card.puk).retriesLeft, 3) << "the code was taken";
    EXPECT_EQ(rig.card.card->pin(rig.card.puk).usesLeft, std::optional{4}) << "and spent a use";
}

namespace {

// Two plugins read one card; the first, the card's view, offers no step and
// has no source for how a PIN is recovered. The second offers every step;
// of them only an unblock of a blocked PIN is taken from it.
Scenarios::CardScenario secondPluginDecides(void (*state)(Scenarios::CardScenario&))
{
    auto s = Scenarios::Detail::twoPluginCard();
    state(s);
    Scenarios::Detail::knowsNoRecovery(s.plugin(0));
    s.plugin(0).script.pinView = [said = s.plugin(0).script.pinView](LibreSCRS::Plugin::PinStatusEntry& pin) {
        (void)said(pin);
        pin.canChange = false;
        pin.activatable = false;
        return true;
    };
    return s;
}

struct Step
{
    std::string_view name;
    void (*state)(Scenarios::CardScenario&);
    // Runs the step on the rig, with the dialog answered.
    CredentialOpResult (*run)(Rig&);
};

const Step kSteps[] = {
    {"change", [](Scenarios::CardScenario&) {},
     [](Rig& rig) {
         rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPinValue, Scenarios::kNewPinValue);
         return rig.manage("change");
     }},
    {"activatePin", [](Scenarios::CardScenario& s) { Scenarios::Detail::putInTransport(s, true); },
     [](Rig& rig) {
         rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);
         return rig.manage("activate_pin");
     }},
    {"activatePinWithKey",
     [](Scenarios::CardScenario& s) {
         Scenarios::Detail::putInTransport(s, true);
         Scenarios::Detail::keyWaitsForActivation(s, true);
     },
     [](Rig& rig) {
         rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);
         return rig.manage("activate_pin", rig.card.key);
     }},
    {"unblock", [](Scenarios::CardScenario& s) { Scenarios::Detail::block(s, s.pin); },
     [](Rig& rig) {
         rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};
         return rig.manage("unblock");
     }},
    {"activateKey", [](Scenarios::CardScenario& s) { Scenarios::Detail::keyWaitsForActivation(s, true); },
     [](Rig& rig) {
         rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPinValue), ""};
         return rig.activateKey(rig.card.key);
     }},
};

} // namespace

// The one step the plugin after the view carries out: the unblock the view has
// not judged.
TEST(PinManageFlow, TheUnblockTheViewHasNotJudgedGoesThroughThePluginAfterIt)
{
    for (const auto& step : kSteps) {
        if (step.name != "unblock") {
            continue; // AStepOtherThanTheUnblockGoesOnlyThroughTheCardsView
        }
        Rig rig{secondPluginDecides(step.state)};

        const auto result = step.run(rig);

        EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << step.name;
        const auto mutations = mutationsOf(rig.card);
        EXPECT_FALSE(mutations.empty()) << step.name;
        for (const auto& call : mutations) {
            EXPECT_EQ(call.pluginId, "scripted-second") << step.name << "\n" << describe(rig.card.card->log.calls());
        }
    }
}

// A change, an activation of the transport PIN and an activation of the key
// are the card's view's alone. The view offers none of them and the plugin
// after it offers each: the step is refused before any dialog and no plugin
// carries it out. Offered by the view, each goes through the view's plugin,
// though the plugin after it manages PINs as well.
TEST(PinManageFlow, AStepOtherThanTheUnblockGoesOnlyThroughTheCardsView)
{
    for (const auto& step : kSteps) {
        if (step.name == "unblock") {
            continue; // the one step the plugin after the view may add
        }
        {
            Rig rig{secondPluginDecides(step.state)};

            const auto result = step.run(rig);

            EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported) << step.name;
            EXPECT_TRUE(rig.prompter.calls.empty()) << step.name;
            EXPECT_TRUE(mutationsOf(rig.card).empty()) << step.name << "\n" << describe(rig.card.card->log.calls());
        }
        {
            auto scenario = Scenarios::Detail::twoPluginCard();
            step.state(scenario);
            Rig rig{std::move(scenario)};

            const auto result = step.run(rig);

            EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << step.name;
            const auto mutations = mutationsOf(rig.card);
            EXPECT_FALSE(mutations.empty()) << step.name;
            for (const auto& call : mutations) {
                EXPECT_EQ(call.pluginId, "scripted-first") << step.name << "\n" << describe(rig.card.card->log.calls());
            }
        }
    }
}

// The plugin that decides says it cannot: that is the answer. No other plugin
// is asked, and the card is not read again for a state nothing changed.
TEST(PinManageFlow, UnsupportedFromTheDecidingPluginIsTheOutcomeAndNoOtherPluginIsCalled)
{
    for (const auto& step : kSteps) {
        if (step.name == "activateKey") {
            continue; // the PIN of that card is in transport: the key is not offered for activation
        }
        auto scenario = Scenarios::decidingPluginAnswersUnsupported();
        if (step.name == "unblock") {
            Scenarios::Detail::block(scenario, scenario.pin);
        }
        Rig rig{std::move(scenario)};
        const auto before = rig.card.card->counters();

        const auto result = step.run(rig);

        EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported) << step.name;
        EXPECT_EQ(result.pinStateAfter, std::nullopt) << step.name;
        const auto calls = rig.card.card->log.calls();
        const auto first = std::ranges::find_if(calls, [](const CardCall& c) { return isMutation(c.entry); });
        ASSERT_NE(first, calls.end()) << step.name << "\n" << describe(calls);
        EXPECT_EQ(first->pluginId, "scripted-first") << step.name;
        EXPECT_EQ(std::next(first), calls.end()) << step.name << ": nothing after the answer\n" << describe(calls);
        for (const auto& call : rig.card.card->log.calls("scripted-second")) {
            EXPECT_TRUE(isRead(call.entry)) << step.name << "\n" << describe(calls);
        }
        EXPECT_EQ(rig.card.card->counters(), before) << step.name;
    }
}

// Once the card holds another value for the PIN, what a plugin keeps
// deposited for it is stale: every plugin of the card forgets it, and
// nothing else.
TEST(PinManageFlow, DepositForThePinIsErasedAfterMutation)
{
    for (const auto& step : kSteps) {
        if (step.name == "activateKey") {
            continue; // the PIN keeps its value
        }
        auto scenario = Scenarios::Detail::twoPluginCard();
        step.state(scenario);
        Rig rig{std::move(scenario)};
        for (const auto& plugin : rig.card.plugins) {
            ASSERT_TRUE(plugin->depositPin(*rig.card.session, rig.card.pin, secret(Scenarios::kPinValue)));
            ASSERT_TRUE(plugin->depositPin(*rig.card.session, rig.card.puk, secret(Scenarios::kPukValue)));
        }
        rig.card.card->log.clear();

        ASSERT_EQ(step.run(rig).outcome, CredentialOutcome::Ok) << step.name;

        for (const auto& plugin : rig.card.plugins) {
            EXPECT_FALSE(plugin->holdsDeposit(*rig.card.session, rig.card.pin))
                << step.name << " " << plugin->pluginId();
            EXPECT_TRUE(plugin->holdsDeposit(*rig.card.session, rig.card.puk))
                << step.name << " " << plugin->pluginId();
        }
        std::size_t erasures = 0;
        for (const CardCall& call : rig.card.card->log.calls()) {
            if (call.entry == CardEntry::DepositPin) {
                ++erasures;
                EXPECT_EQ(call.pin, std::optional{rig.card.pin}) << step.name;
                EXPECT_EQ(call.valueLengths, std::vector<std::size_t>{0}) << step.name;
            }
        }
        EXPECT_EQ(erasures, rig.card.plugins.size()) << step.name;
    }
}

TEST(PinManageFlow, LastAttemptIsFlaggedForThePukAndTheTransportPin)
{
    {
        Rig rig{Scenarios::blockedPinUnblockingCodeOnLastTry()};
        rig.prompter.pinResult = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};
        EXPECT_EQ(rig.manage("unblock").outcome, CredentialOutcome::UserCancelled);
        ASSERT_EQ(rig.prompter.calls, std::vector{FakePrompter::Kind::Pin});
        EXPECT_EQ(rig.prompter.lastPinPromptOptions.retriesLeft, std::optional{1U}) << "the unblocking code";
        EXPECT_EQ(rig.prompter.lastPinPromptOptions.pinKind, "puk");
        EXPECT_TRUE(mutationsOf(rig.card).empty());
    }
    {
        Rig rig{Scenarios::transportPinOnLastTry()};
        rig.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Cancelled, std::nullopt, std::nullopt, ""};
        EXPECT_EQ(rig.manage("activate_pin").outcome, CredentialOutcome::UserCancelled);
        ASSERT_EQ(rig.prompter.calls, std::vector{FakePrompter::Kind::PinChange});
        EXPECT_EQ(rig.prompter.lastChangePromptOptions.retriesLeft, std::optional{1U}) << "the transport PIN";
        EXPECT_TRUE(mutationsOf(rig.card).empty());
    }
}

// Every dialog of a permanent step names the PIN typed into it, the holder of
// the card and, where the step activates a key, the key.
TEST(PinManageFlow, EveryDialogNamesThePinTheHolderAndTheKey)
{
    for (const auto& step : kSteps) {
        auto scenario = Scenarios::Detail::signingCard();
        step.state(scenario);
        Rig rig{std::move(scenario)};

        ASSERT_EQ(step.run(rig).outcome, CredentialOutcome::Ok) << step.name;

        ASSERT_EQ(rig.prompter.calls.size(), 1U) << step.name;
        const bool single = rig.prompter.calls.front() == FakePrompter::Kind::Pin;
        const auto& opts = single ? rig.prompter.lastPinPromptOptions : rig.prompter.lastChangePromptOptions;
        const bool unblock = step.name == "unblock";
        EXPECT_EQ(opts.pinKind, unblock ? "puk" : "sign") << step.name;
        EXPECT_EQ(opts.pinId, pinIdText(unblock ? rig.card.puk : rig.card.pin).value()) << step.name;
        EXPECT_EQ(opts.cardLabel, kHolderName) << step.name << ": the holder, not the reader";
        EXPECT_NE(opts.cardLabel, "Scripted reader") << step.name;
        const bool namesKey = step.name == "activatePinWithKey" || step.name == "activateKey";
        EXPECT_EQ(opts.keyLabel, namesKey ? kKeyLabel : std::string_view{}) << step.name;
        EXPECT_TRUE(opts.purpose.has_value()) << step.name;
    }
}

// Every step whose dialog takes a new PIN bounds that field by the rule of the
// PIN it sets: none leaves it to the prompter's default.
TEST(PinManageFlow, EveryDialogThatTakesANewPinBoundsIt)
{
    struct ChangeForm
    {
        std::string_view name;
        void (*state)(Scenarios::CardScenario&);
        bool withKey;
        std::string_view verb;
    };
    const ChangeForm forms[] = {
        {"change", [](Scenarios::CardScenario&) {}, false, "change"},
        {"activatePin", [](Scenarios::CardScenario& s) { Scenarios::Detail::putInTransport(s, true); }, false,
         "activate_pin"},
        {"activatePinWithKey",
         [](Scenarios::CardScenario& s) {
             Scenarios::Detail::putInTransport(s, true);
             Scenarios::Detail::keyWaitsForActivation(s, true);
         },
         true, "activate_pin"},
        {"unblockSetsNewPin",
         [](Scenarios::CardScenario& s) {
             Scenarios::Detail::block(s, s.pin);
             s.card->pin(s.pin).declared.unblockStyle = LibreSCRS::Plugin::UnblockStyle::SetsNewPin;
         },
         false, "unblock"},
        {"unblockNewPinOptional",
         [](Scenarios::CardScenario& s) {
             Scenarios::Detail::block(s, s.pin);
             s.card->pin(s.pin).declared.unblockStyle = LibreSCRS::Plugin::UnblockStyle::UnblockAndChange;
         },
         false, "unblock"},
    };
    for (const auto& form : forms) {
        auto scenario = Scenarios::Detail::signingCard();
        form.state(scenario);
        Rig rig{std::move(scenario)};
        rig.prompter.pinChangeResult = PinChangePromptResult{PromptStatus::Cancelled, std::nullopt, std::nullopt, ""};

        const auto result =
            form.withKey ? rig.manage(std::string{form.verb}, rig.card.key) : rig.manage(std::string{form.verb});

        EXPECT_EQ(result.outcome, CredentialOutcome::UserCancelled) << form.name;
        ASSERT_EQ(rig.prompter.calls, std::vector{FakePrompter::Kind::PinChange}) << form.name;
        const auto& opts = rig.prompter.lastChangePromptOptions;
        EXPECT_NE(opts.newMinLength, 0U) << form.name;
        EXPECT_NE(opts.newMaxLength, 0U) << form.name;
        EXPECT_EQ(opts.newMinLength, 6U) << form.name << ": the rule of the PIN set, not of the code";
        EXPECT_EQ(opts.newMaxLength, 8U) << form.name;
        EXPECT_TRUE(mutationsOf(rig.card).empty()) << form.name;
    }
}

// --- under the rules of secure messaging ---------------------------------------

namespace {

const std::vector<Scenarios::NamedScenario> kSecureMessagingModes{
    {"secureMessagingAlreadyEstablished", &Scenarios::secureMessagingAlreadyEstablished},
    {"firstReadRaisesLiveChannelAnnounced", &Scenarios::firstReadRaisesLiveChannelAnnounced},
    {"firstReadRaisesLiveChannelUnannounced", &Scenarios::firstReadRaisesLiveChannelUnannounced},
    {"firstReadRaisesFailedChannelAnnounced", &Scenarios::firstReadRaisesFailedChannelAnnounced},
    {"firstReadRaisesFailedChannelUnannounced", &Scenarios::firstReadRaisesFailedChannelUnannounced},
};

} // namespace

// The agent reads no state under secure messaging: after the step the card
// gets no list and no state read, and the state after the step is not said.
TEST(PinManageFlow, UnderSecureMessagingTheCardIsNotReadAfterTheStep)
{
    for (const auto& mode : kSecureMessagingModes) {
        for (const bool change : {true, false}) {
            auto scenario = mode.make();
            if (!change) {
                Scenarios::Detail::keyWaitsForActivation(scenario, true);
            }
            Rig rig{std::move(scenario)};
            rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPinValue, Scenarios::kNewPinValue);
            rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPinValue), ""};

            const auto result = change ? rig.manage("change") : rig.activateKey(rig.card.key);

            EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << mode.name << " change=" << change;
            EXPECT_EQ(result.pinStateAfter, std::nullopt) << mode.name << " change=" << change;
            EXPECT_TRUE(rig.cardViews.reads.empty()) << mode.name << " change=" << change;
            const auto calls = rig.card.card->log.calls();
            const auto step = std::ranges::find_if(calls, [](const CardCall& c) { return isMutation(c.entry); });
            ASSERT_NE(step, calls.end()) << mode.name;
            // Up to the step, the whole of what the card is asked is the
            // step: a PIN verified first, a state read or a second
            // mutation fails here.
            const std::vector<CardCall> upToTheStep{calls.begin(), std::next(step)};
            ASSERT_EQ(upToTheStep.size(), 1U) << mode.name << " change=" << change << "\n" << describe(calls);
            EXPECT_EQ(upToTheStep.front().entry, change ? CardEntry::ChangePin : CardEntry::ActivateSigningKey);
            EXPECT_EQ(upToTheStep.front().pluginId, "scripted-first");
            EXPECT_EQ(std::ranges::count_if(calls, [](const CardCall& c) { return isMutation(c.entry); }), 1)
                << "one step";
            for (auto it = std::next(step); it != calls.end(); ++it) {
                EXPECT_EQ(it->entry, CardEntry::DepositPin) << mode.name << " change=" << change << "\n"
                                                            << describe(calls);
                EXPECT_EQ(it->valueLengths, std::vector<std::size_t>{0}) << "a forgotten deposit reaches no card";
            }
            for (const auto& call : calls) {
                EXPECT_FALSE(isRead(call.entry)) << mode.name << " change=" << change << "\n" << describe(calls);
            }
        }
    }
}

// A step that is taken only on a state read in the same session is not
// taken under secure messaging, where no state is read: no dialog, and the
// card gets nothing.
TEST(PinManageFlow, UnderSecureMessagingNoStepThatNeedsAStateIsTaken)
{
    for (const auto& mode : kSecureMessagingModes) {
        for (const std::string_view verb : {"activate_pin", "unblock"}) {
            auto scenario = mode.make();
            if (verb == "unblock") {
                Scenarios::Detail::block(scenario, scenario.pin);
            } else {
                Scenarios::Detail::putInTransport(scenario, true);
            }
            Rig rig{std::move(scenario)};
            // Whatever the listing said of the PIN, the step needs a state
            // read now.
            for (auto& record : rig.snapshot.records) {
                record.activatable = true;
                record.unblockable = true;
            }
            rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);
            rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};
            const auto before = rig.card.card->counters();

            const auto result = rig.manage(std::string{verb});

            EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported) << mode.name << " " << verb;
            EXPECT_TRUE(rig.prompter.calls.empty()) << mode.name << " " << verb;
            EXPECT_TRUE(rig.card.card->log.calls().empty()) << mode.name << " " << verb << "\n"
                                                            << describe(rig.card.card->log.calls());
            EXPECT_EQ(rig.card.card->counters(), before) << mode.name << " " << verb;
        }
    }
}

// A listing read without secure messaging, and a channel the card raises
// afterwards without announcing it -- in the read before the step, or in the
// step's own call. From then on the card runs under the rules of secure
// messaging: nothing is read after the step, and no state after it is said.
TEST(PinManageFlow, AChannelThatRisesAfterThePlainListingStopsEveryReadAfterTheStep)
{
    for (const bool inTheMutation : {false, true}) {
        for (const std::string_view step : {"change", "activateKey"}) {
            auto scenario = Scenarios::Detail::twoPluginCard();
            if (step == "activateKey") {
                Scenarios::Detail::keyWaitsForActivation(scenario, true);
            }
            Rig rig{std::move(scenario)};
            ASSERT_FALSE(rig.snapshot.records.front().listedUnderSecureMessaging) << "the listing ran in plain";
            if (inTheMutation) {
                rig.credentials.raiseInTheMutation = true;
            } else {
                // The read before the step raises the channel.
                rig.card.plugin(0).script.channel = ChannelOnCertificateRead::Live;
            }
            rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPinValue, Scenarios::kNewPinValue);
            rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPinValue), ""};
            const std::size_t readsBefore = 1; // the one read before the step, at most

            const auto result = step == "change" ? rig.manage("change") : rig.activateKey(rig.card.key);

            const auto label = std::string{step} + (inTheMutation ? " raised in the mutation" : " raised in the read");
            EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << label << "\n" << describe(rig.card.card->log.calls());
            EXPECT_EQ(result.pinStateAfter, std::nullopt) << label;
            EXPECT_EQ(rig.cardViews.reads.size(), readsBefore) << label << ": the card is not read after the step";
            const auto calls = rig.card.card->log.calls();
            const auto mutation = std::ranges::find_if(calls, [](const CardCall& c) { return isMutation(c.entry); });
            ASSERT_NE(mutation, calls.end()) << label << "\n" << describe(calls);
            for (auto it = std::next(mutation); it != calls.end(); ++it) {
                EXPECT_EQ(it->entry, CardEntry::DepositPin) << label << "\n" << describe(calls);
                EXPECT_EQ(it->valueLengths, std::vector<std::size_t>{0}) << label;
            }
        }
    }
}

// The same, for the steps a state must be read for: a channel that rose in
// the step's own call keeps the state after it unread.
TEST(PinManageFlow, AChannelThatRisesInTheStepKeepsTheStateAfterItUnread)
{
    for (const std::string_view verb : {"activate_pin", "unblock"}) {
        auto scenario = Scenarios::Detail::twoPluginCard();
        if (verb == "unblock") {
            Scenarios::Detail::block(scenario, scenario.pin);
        } else {
            Scenarios::Detail::putInTransport(scenario, true);
        }
        Rig rig{std::move(scenario)};
        rig.credentials.raiseInTheMutation = true;
        rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);
        rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};

        const auto result = rig.manage(std::string{verb});

        EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << verb << "\n" << describe(rig.card.card->log.calls());
        EXPECT_EQ(result.pinStateAfter, std::nullopt) << verb;
        EXPECT_EQ(rig.cardViews.reads.size(), 1U) << verb << ": only the read before the step";
    }
}

// The PIN is listed as decided by another plugin than the one whose read
// raises the channel: the step goes through the plugin the listing names.
TEST(PinManageFlow, UnderAChannelRaisedByOnePluginTheStepGoesThroughThePluginTheListingNames)
{
    Rig rig{Scenarios::Detail::twoPluginCard()};
    for (auto& record : rig.snapshot.records) {
        record.pinPluginId = "scripted-second";
    }
    rig.card.plugin(0).script.channel = ChannelOnCertificateRead::Live;
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPinValue, Scenarios::kNewPinValue);

    const auto result = rig.manage("change");

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << describe(rig.card.card->log.calls());
    const auto mutations = mutationsOf(rig.card);
    ASSERT_EQ(mutations.size(), 1U) << describe(rig.card.card->log.calls());
    EXPECT_EQ(mutations.front().pluginId, "scripted-second");
    EXPECT_EQ(mutations.front().entry, CardEntry::ChangePin);
    EXPECT_EQ(result.pinStateAfter, std::nullopt);
}

// The transport PIN is activated with its key, and the card raises its
// channel in the first of the two calls: the key is still activated, and
// nothing is read after either call.
TEST(PinManageFlow, AChannelThatRisesInTheFirstCallOfTheCombinedActivationReadsNothingAfter)
{
    auto scenario = Scenarios::Detail::twoPluginCard();
    Scenarios::Detail::putInTransport(scenario, true);
    Scenarios::Detail::keyWaitsForActivation(scenario, true);
    Rig rig{std::move(scenario)};
    rig.credentials.raiseInTheMutation = true;
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);

    const auto result = rig.manage("activate_pin", rig.card.key);

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok) << describe(rig.card.card->log.calls());
    EXPECT_EQ(result.pinStateAfter, std::nullopt);
    EXPECT_EQ(rig.cardViews.reads.size(), 1U) << "only the read before the step";
    const auto mutations = mutationsOf(rig.card);
    ASSERT_EQ(mutations.size(), 2U) << describe(rig.card.card->log.calls());
    EXPECT_EQ(mutations[0].entry, CardEntry::ActivateTransportPin);
    EXPECT_EQ(mutations[1].entry, CardEntry::ActivateSigningKey);
    EXPECT_EQ(rig.card.card->counters().keysPendingActivation, std::vector{false});
}

// A channel that rose in the read before the step puts the step under the
// rules of secure messaging: a step that needs a state read is not taken.
TEST(PinManageFlow, AChannelThatRisesInTheReadBeforeTheStepTakesNoStepThatNeedsAState)
{
    for (const std::string_view verb : {"activate_pin", "unblock"}) {
        auto scenario = Scenarios::Detail::twoPluginCard();
        if (verb == "unblock") {
            Scenarios::Detail::block(scenario, scenario.pin);
        } else {
            Scenarios::Detail::putInTransport(scenario, true);
        }
        Rig rig{std::move(scenario)};
        rig.card.plugin(0).script.channel = ChannelOnCertificateRead::Live;
        rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);
        rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};
        const auto before = rig.card.card->counters();

        const auto result = rig.manage(std::string{verb});

        EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported) << verb;
        EXPECT_TRUE(rig.prompter.calls.empty()) << verb;
        EXPECT_TRUE(mutationsOf(rig.card).empty()) << verb << "\n" << describe(rig.card.card->log.calls());
        EXPECT_EQ(rig.card.card->counters(), before) << verb;
    }
}

// --- what the agent checks itself ----------------------------------------------

// A secret the card would refuse by its own rule of length never reaches it:
// a plugin is not trusted to bound what it is handed, and a wrong length
// could cost a try.
TEST(PinManageFlow, ASecretOutsideTheRuleOfItsRecordReachesNoCard)
{
    // The new PIN is longer than the PIN's rule (6..8).
    {
        Rig rig{Scenarios::operationalPinActiveKey()};
        rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPinValue, "1357924680");
        const auto before = rig.card.card->counters();
        EXPECT_EQ(rig.manage("change").outcome, CredentialOutcome::MissingFields);
        EXPECT_TRUE(mutationsOf(rig.card).empty()) << describe(rig.card.card->log.calls());
        EXPECT_EQ(rig.card.card->counters(), before);
    }
    // The unblocking code is shorter than its own rule (8..8).
    {
        Rig rig{Scenarios::blockedPinHolderRecoveryResetOnly()};
        rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret("1357"), ""};
        const auto before = rig.card.card->counters();
        EXPECT_EQ(rig.manage("unblock").outcome, CredentialOutcome::MissingFields);
        EXPECT_TRUE(mutationsOf(rig.card).empty()) << describe(rig.card.card->log.calls());
        EXPECT_EQ(rig.card.card->counters(), before);
    }
    // The new PIN of an unblock is shorter than the rule of the PIN it sets.
    {
        Rig rig{Scenarios::blockedPinHolderRecoverySetsNewPin()};
        rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPukValue, "1357");
        const auto before = rig.card.card->counters();
        EXPECT_EQ(rig.manage("unblock").outcome, CredentialOutcome::MissingFields);
        EXPECT_TRUE(mutationsOf(rig.card).empty()) << describe(rig.card.card->log.calls());
        EXPECT_EQ(rig.card.card->counters(), before);
    }
}

// An unblocking code with no use left unblocks nothing: no dialog asks for it.
TEST(PinManageFlow, AnUnblockingCodeWithNoUseLeftIsNotAskedFor)
{
    auto scenario = Scenarios::blockedPinHolderRecoveryResetOnly();
    scenario.card->pin(scenario.puk).usesLeft = 0;
    Rig rig{std::move(scenario)};
    rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};
    const auto before = rig.card.card->counters();

    EXPECT_EQ(rig.manage("unblock").outcome, CredentialOutcome::Unsupported);
    EXPECT_TRUE(rig.prompter.calls.empty());
    EXPECT_TRUE(mutationsOf(rig.card).empty()) << describe(rig.card.card->log.calls());
    EXPECT_EQ(rig.card.card->counters(), before);
}

// The holder asked for the PIN alone: a key that waits for activation stays
// inactive in this step, though it could be activated, and the dialog says so.
TEST(PinManageFlow, AnActivatableKeyLeftOutOfTheStepIsSaidInTheDialog)
{
    Rig rig{Scenarios::transportPinKeyPendingActivatable()};
    rig.prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);

    const auto result = rig.manage("activate_pin");

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    ASSERT_EQ(rig.prompter.calls, std::vector{FakePrompter::Kind::PinChange});
    const auto& opts = rig.prompter.lastChangePromptOptions;
    EXPECT_EQ(opts.keyActivation, std::optional{KeyActivation::NotAvailable}) << "the key stays inactive";
    EXPECT_EQ(opts.keyLabel, kKeyLabel);
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{pinCall("scripted-first", CardEntry::ActivateTransportPin,
                                                          rig.card.pin, {kTransportLength, kNewLength})}));
    EXPECT_EQ(rig.card.card->counters().keysPendingActivation, std::vector{true});
}

// A record listed under secure messaging names a PIN whose state the agent
// never read: a step that needs it is refused before the card is opened.
TEST(PinManageFlow, AStepThatNeedsAStateOfAPinListedUnderSecureMessagingDoesNotOpenTheCard)
{
    for (const std::string_view verb : {"activate_pin", "unblock"}) {
        Rig rig{Scenarios::secureMessagingAlreadyEstablished()};
        for (auto& record : rig.snapshot.records) {
            ASSERT_TRUE(record.listedUnderSecureMessaging);
            record.activatable = true;
            record.unblockable = true;
        }

        EXPECT_EQ(rig.manage(std::string{verb}).outcome, CredentialOutcome::Unsupported) << verb;
        EXPECT_EQ(rig.opens, 0) << verb;
        EXPECT_TRUE(rig.prompter.calls.empty()) << verb;
        EXPECT_TRUE(rig.card.card->log.calls().empty()) << verb;
    }
}

// --- what the plugin after the card's view adds ------------------------------

namespace {

const CredentialRecord* recordOf(const CredentialSnapshot& snapshot, const LibreSCRS::Plugin::PinId& pin)
{
    const auto found = std::ranges::find(snapshot.records, pin, &CredentialRecord::pin);
    return found != snapshot.records.end() ? &*found : nullptr;
}

// Every PIN of the card offers every step it can have: no step is short.
void everyStepOffered(Scenarios::CardScenario& s)
{
    s.card->pin(s.puk).declared.canChange = true;
}

} // namespace

// A listing reads the plugin after the card's view only for a step the view
// offers short: a card whose view offers everything is read through it alone.
TEST(PinManageFlow, TheListingReadsOnlyTheCardsViewWhenItOffersEveryStep)
{
    auto card = Scenarios::twoPluginsAgree();
    everyStepOffered(card);

    const auto snapshot = listingOf(card);

    EXPECT_EQ(card.card->log.entries("scripted-first"),
              (std::vector{CardEntry::GetPinList, CardEntry::ReadCertificates, CardEntry::ReadKeys}))
        << describe(card.card->log.calls());
    EXPECT_TRUE(card.card->log.entries("scripted-second").empty()) << describe(card.card->log.calls());
    const CredentialRecord* pin = recordOf(snapshot, card.pin);
    ASSERT_NE(pin, nullptr);
    EXPECT_EQ(pin->pinPluginId, "scripted-first");
}

// One plugin: nothing to add, and nothing is asked beyond its three lists.
TEST(PinManageFlow, TheListingOfACardWithOnePluginReadsNothingMore)
{
    const auto card = Scenarios::blockedPinRecoveryUnknown();
    ASSERT_EQ(card.candidates().size(), 1U);

    (void)listingOf(card);

    EXPECT_EQ(card.card->log.entries(),
              (std::vector{CardEntry::GetPinList, CardEntry::ReadCertificates, CardEntry::ReadKeys}))
        << describe(card.card->log.calls());
}

// The card's view offers no unblock for its blocked PIN; the plugin after it
// does. The listing asks that plugin for its PINs, and nothing else, and offers
// the unblock through it; the unblock goes through it.
TEST(PinManageFlow, TheListingOffersTheUnblockOnlyThePluginAfterTheViewOffers)
{
    Rig rig{Scenarios::onlyTheSecondPluginOffersTheUnblock()};
    const auto listed = listingOf(rig.card);
    const auto secondAsked = rig.card.card->log.entries("scripted-second");

    const CredentialRecord* pin = recordOf(listed, rig.card.pin);
    ASSERT_NE(pin, nullptr);
    EXPECT_TRUE(pin->unblockable);
    EXPECT_EQ(pin->pinPluginId, "scripted-first") << "the record is the card's view's";
    EXPECT_EQ(secondAsked, std::vector{CardEntry::GetPinList}) << describe(rig.card.card->log.calls());

    rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};
    const auto result = rig.manage("unblock");

    EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
    const auto mutations = mutationsOf(rig.card);
    ASSERT_EQ(mutations.size(), 1U) << describe(rig.card.card->log.calls());
    EXPECT_EQ(mutations.front().pluginId, "scripted-second");
    EXPECT_EQ(rig.card.card->pin(rig.card.pin).retriesLeft, 3) << "the PIN was reset";
}

// The view has not judged the unblock of the blocked PIN, and the plugin
// after it reads the PIN apart: under another identity, or in another state.
// That plugin is asked and adds nothing. A view that knows only the issuer
// recovers the PIN has judged the unblock, and the plugin after it, which
// says the holder can, is not asked at all. Either way nothing is offered that
// the view does not offer, the PIN is listed as the view reads it, and an
// unblock asked anyway is refused before any dialog.
TEST(PinManageFlow, APluginAfterTheViewThatReadsThePinApartAddsNothing)
{
    using Make = Scenarios::CardScenario (*)();
    struct Case
    {
        std::string_view name;
        Make make;
        std::size_t asked; // how often the plugin after the view lists its PINs
    };
    for (const auto& [name, make, asked] :
         {Case{"another identity", &Scenarios::theSecondPluginNamesThePinOtherwise, 1U},
          Case{"another state", &Scenarios::theSecondPluginReadsAnotherState, 1U},
          Case{"the view knows the recovery", &Scenarios::theSecondPluginReadsAnotherRecovery, 0U}}) {
        SCOPED_TRACE(name);
        Rig rig{make()};
        // The listing, read again on the card it was made of.
        (void)listingOf(rig.card);
        EXPECT_EQ(rig.card.card->log.count("scripted-second", CardEntry::GetPinList), asked)
            << describe(rig.card.card->log.calls());
        rig.card.card->log.clear();
        const CredentialRecord* pin = recordOf(rig.snapshot, rig.card.pin);
        ASSERT_NE(pin, nullptr);
        EXPECT_FALSE(pin->unblockable);
        EXPECT_EQ(pin->state, "blocked");
        if (rig.card.otherPin != LibreSCRS::Plugin::PinId{}) {
            EXPECT_EQ(recordOf(rig.snapshot, rig.card.otherPin), nullptr)
                << "nothing the plugin after the view lists under another identity is listed";
        }

        const auto result = rig.manage("unblock");

        EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
        EXPECT_TRUE(rig.prompter.calls.empty());
        EXPECT_TRUE(mutationsOf(rig.card).empty());
        EXPECT_TRUE(rig.card.card->log.calls().empty()) << "refused before the card is read";
    }
}

// One verdict: for every card of the table of agreement and every step, what
// the listing offers is what the step carries out, through the plugin the
// listing named; what it does not offer is refused before any dialog.
TEST(PinManageFlow, TheListingAndTheStepGiveOneVerdict)
{
    using Make = Scenarios::CardScenario (*)();
    const std::pair<std::string_view, Make> cards[] = {
        {"twoPluginsAgree", &Scenarios::twoPluginsAgree},
        {"twoPluginsOneReadsState", &Scenarios::twoPluginsOneReadsState},
        {"twoPluginsDisagreeOnPinState", &Scenarios::twoPluginsDisagreeOnPinState},
        {"twoPluginsDisagreeOnPinScope", &Scenarios::twoPluginsDisagreeOnPinScope},
        {"twoPluginsOneWithoutRecoveryKnowledge", &Scenarios::twoPluginsOneWithoutRecoveryKnowledge},
        {"firstPluginReadsNoStateSecondKnowsNoRecovery", &Scenarios::firstPluginReadsNoStateSecondKnowsNoRecovery},
        {"onlyTheSecondPluginOffersTheUnblock", &Scenarios::onlyTheSecondPluginOffersTheUnblock},
        {"theSecondPluginNamesThePinOtherwise", &Scenarios::theSecondPluginNamesThePinOtherwise},
        {"theSecondPluginReadsAnotherState", &Scenarios::theSecondPluginReadsAnotherState},
        {"theSecondPluginReadsAnotherRecovery", &Scenarios::theSecondPluginReadsAnotherRecovery},
    };
    std::size_t carried = 0;
    std::size_t refused = 0;
    for (const auto& [name, make] : cards) {
        for (const std::string_view verb : {"change", "unblock"}) {
            SCOPED_TRACE(std::string{name} + " " + std::string{verb});
            Rig rig{make()};
            const CredentialRecord* pin = recordOf(rig.snapshot, rig.card.pin);
            ASSERT_NE(pin, nullptr);
            // An unblock is for a blocked PIN, a change for one that is not.
            if ((verb == "unblock") != (rig.card.card->pin(rig.card.pin).retriesLeft == 0)) {
                continue;
            }
            // An unblock is offered for a PIN the listing shows blocked.
            const bool offered = verb == "change" ? pin->canChange : pin->unblockable && pin->state == "blocked";
            if (verb == "change") {
                rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPinValue, Scenarios::kNewPinValue);
            } else {
                rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};
            }

            const auto result = rig.manage(std::string{verb});

            const auto mutations = mutationsOf(rig.card);
            if (offered) {
                ++carried;
                EXPECT_NE(result.outcome, CredentialOutcome::Unsupported);
                ASSERT_FALSE(mutations.empty()) << describe(rig.card.card->log.calls());
                // Through the plugin the listing decided for the PIN, but for
                // the one step the card says only the second plugin offers.
                const bool secondOffersIt = name == "onlyTheSecondPluginOffersTheUnblock" && verb == "unblock";
                EXPECT_EQ(mutations.front().pluginId,
                          secondOffersIt ? std::string{"scripted-second"} : pin->pinPluginId);
            } else {
                ++refused;
                EXPECT_EQ(result.outcome, CredentialOutcome::Unsupported);
                EXPECT_TRUE(rig.prompter.calls.empty());
                EXPECT_TRUE(mutations.empty()) << describe(rig.card.card->log.calls());
            }
        }
    }
    EXPECT_GE(carried, 3U);
    EXPECT_GE(refused, 3U);
}

// --- one rule for the steps the plugin after the view adds --------------------

namespace {

using PinEdit = void (*)(LibreSCRS::Plugin::PinStatusEntry&);
using KeyEdit = void (*)(LibreSCRS::Plugin::KeyData&);

// Adds @p edit to what @p plugin says of every PIN.
void sayOfPins(ScriptedCardPlugin& plugin, PinEdit edit)
{
    plugin.script.pinView = [said = plugin.script.pinView, edit](LibreSCRS::Plugin::PinStatusEntry& pin) {
        if (said && !said(pin)) {
            return false;
        }
        edit(pin);
        return true;
    };
}

// Adds @p edit to what @p plugin says of every key.
void sayOfKeys(ScriptedCardPlugin& plugin, KeyEdit edit)
{
    plugin.script.keyView = [said = plugin.script.keyView, edit](LibreSCRS::Plugin::KeyData& key) {
        if (said && !said(key)) {
            return false;
        }
        edit(key);
        return true;
    };
}

// The four states a step mends, each with what a plugin says when it does not
// offer that step, and what a plugin says that contradicts the card.
struct StepState
{
    std::string_view name;
    void (*state)(Scenarios::CardScenario&);
    void (*offersNoStep)(ScriptedCardPlugin&);
    void (*contradicts)(ScriptedCardPlugin&);
};

void contradictTheState(ScriptedCardPlugin& plugin)
{
    sayOfPins(plugin, [](LibreSCRS::Plugin::PinStatusEntry& pin) {
        if (pin.kind != LibreSCRS::Plugin::PinKind::Puk) {
            pin.state = PinState::Operational;
        }
    });
}

const StepState kStepStates[] = {
    {"blocked", [](Scenarios::CardScenario& s) { Scenarios::Detail::block(s, s.pin); },
     [](ScriptedCardPlugin& p) {
         sayOfPins(p, [](LibreSCRS::Plugin::PinStatusEntry& pin) {
             pin.unblockable = false;
             pin.unblockedBy.reset();
             pin.unblockStyle = LibreSCRS::Plugin::UnblockStyle::Unknown;
             pin.recovery = LibreSCRS::Plugin::PinRecovery::Unknown;
         });
     },
     &contradictTheState},
    {"needsChange", [](Scenarios::CardScenario& s) { s.card->pin(s.pin).lifecycle = PinState::NeedsChange; },
     [](ScriptedCardPlugin& p) { sayOfPins(p, [](LibreSCRS::Plugin::PinStatusEntry& pin) { pin.canChange = false; }); },
     &contradictTheState},
    {"transport", [](Scenarios::CardScenario& s) { Scenarios::Detail::putInTransport(s, true); },
     [](ScriptedCardPlugin& p) {
         sayOfPins(p, [](LibreSCRS::Plugin::PinStatusEntry& pin) { pin.activatable = false; });
     },
     &contradictTheState},
    {"pending", [](Scenarios::CardScenario& s) { Scenarios::Detail::keyWaitsForActivation(s, true); },
     [](ScriptedCardPlugin& p) { sayOfKeys(p, [](LibreSCRS::Plugin::KeyData& key) { key.activatable = false; }); },
     [](ScriptedCardPlugin& p) {
         sayOfKeys(p, [](LibreSCRS::Plugin::KeyData& key) {
             key.protection = LibreSCRS::Plugin::KeyProtection::None;
             key.pin.reset();
         });
     }},
};

enum class Through { View, Supplement, Nobody };

struct StepVariant
{
    std::string_view name;
    bool viewOffers;
    // What the second plugin says: 0 offers the step, 1 does not, 2 contradicts
    // the card, 3 knows how the PIN is recovered and cannot unblock it.
    int second;
    // The view also has no way to recover the PIN: outside the blocked state a
    // step short besides the one in question; in it, the unblock is short.
    bool viewKnowsNoRecovery;
    Through expected;
    // The variant is about the unblock alone.
    bool blockedOnly = false;
};

const StepVariant kStepVariants[] = {
    {"view offers", true, 0, false, Through::View},
    {"view offers, second does not", true, 1, false, Through::View},
    {"view offers, knows no recovery, second does not", true, 1, true, Through::View},
    {"view offers, knows no recovery, second offers too", true, 0, true, Through::View},
    {"only the second offers", false, 0, false, Through::Supplement},
    {"neither offers", false, 1, false, Through::Nobody},
    {"second contradicts the card", false, 2, false, Through::Nobody},
    {"view knows no recovery, second knows it and cannot unblock", true, 3, true, Through::Nobody, true},
};

Scenarios::CardScenario stepCard(const StepState& state, const StepVariant& variant)
{
    auto s = Scenarios::Detail::twoPluginCard();
    s.card->pin(s.puk).declared.canChange = true; // no step short but the one in question
    state.state(s);
    if (!variant.viewOffers) {
        state.offersNoStep(s.plugin(0));
    }
    if (variant.viewKnowsNoRecovery) {
        sayOfPins(s.plugin(0), [](LibreSCRS::Plugin::PinStatusEntry& pin) {
            pin.recovery = LibreSCRS::Plugin::PinRecovery::Unknown;
        });
    }
    if (variant.second == 1) {
        state.offersNoStep(s.plugin(1));
    } else if (variant.second == 2) {
        state.contradicts(s.plugin(1));
    } else if (variant.second == 3) {
        sayOfPins(s.plugin(1), [](LibreSCRS::Plugin::PinStatusEntry& pin) {
            pin.unblockable = false;
            pin.unblockedBy.reset();
        });
    }
    return s;
}

// Answers every dialog a step of @p state raises.
void answerTheStep(FakePrompter& prompter, std::string_view state)
{
    if (state == "blocked") {
        prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPukValue), ""};
    } else if (state == "needsChange") {
        prompter.pinChangeResult = twoSecrets(Scenarios::kPinValue, Scenarios::kNewPinValue);
    } else if (state == "transport") {
        prompter.pinChangeResult = twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue);
    } else {
        prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPinValue), ""};
    }
    prompter.noticeStatus = PromptStatus::Ok;
}

// The plugins the card's PIN and key were changed through, in order.
std::vector<std::string> changedThrough(const Scenarios::CardScenario& card)
{
    std::vector<std::string> out;
    for (const auto& call : mutationsOf(card)) {
        out.push_back(call.pluginId);
    }
    return out;
}

// The preparation before a signature, over @p card as the signature reads it.
std::vector<std::string> preparedThrough(Rig& rig)
{
    auto& card = rig.card;
    card.card->log.clear();
    const auto read = [&card] {
        return resolveCardView(*card.session, card.candidates(), CardViewPurpose::KeyUse, LibreSCRS::CancelToken{});
    };
    KeyUsePreparation preparation{KeyUsePreparationDeps{
        .steps = PinStepEnv{.session = *card.session,
                            .credentials = rig.credentials,
                            .prompter = rig.prompter,
                            .serializer = rig.serializer,
                            .phaseSink = rig.phaseSink,
                            .cardKey = "card-A",
                            .requester = "test-client",
                            .artifact = "signature",
                            .token = rig.source.token(),
                            .underSecureMessaging = false,
                            .readAgain = read,
                            .forgetDeposit = [](const LibreSCRS::Plugin::PinId&) {},
                            .keyLabel = {}},
        .resolve = [key = card.key](const CardView& view) { return view.resolveByKey(key); },
        .mayManageCredentials = [] { return true; },
        .chargeRequest = {},
        .operationActivatesTheKey = false,
        .listing = {},
    }};
    (void)preparation.prepare(read());
    return changedThrough(card);
}

} // namespace

// What the plugin after the card's view adds is an unblock the view has not
// judged, carried out by that plugin; every other step is the view's, offered
// or not. For each state a step mends and each way two plugins can read it,
// the listing, the step a client asks for and the preparation before a
// signature give the one verdict, through the one plugin.
TEST(PinManageFlow, TheListingTheStepAndThePreparationGiveOneVerdictForEveryState)
{
    for (const auto& state : kStepStates) {
        for (const auto& variant : kStepVariants) {
            if ((state.name == "blocked") != variant.blockedOnly &&
                (variant.viewKnowsNoRecovery || variant.blockedOnly)) {
                continue; // in the blocked state no recovery is the step in question
            }
            SCOPED_TRACE(std::string{state.name} + ": " + std::string{variant.name});
            // Only an unblock is taken from the plugin after the view.
            const Through through =
                variant.expected == Through::Supplement && state.name != "blocked" ? Through::Nobody : variant.expected;
            const std::vector<std::string> expected =
                through == Through::View         ? std::vector<std::string>{"scripted-first"}
                : through == Through::Supplement ? std::vector<std::string>{"scripted-second"}
                                                 : std::vector<std::string>{};

            Rig asked{stepCard(state, variant)};
            const CredentialRecord* pin = recordOf(asked.snapshot, asked.card.pin);
            ASSERT_NE(pin, nullptr);
            const auto key = std::ranges::find(asked.snapshot.keys, asked.card.key, &CredentialKey::id);
            ASSERT_NE(key, asked.snapshot.keys.end());
            // An unblock is on offer when the listing names the code and says
            // the holder recovers the PIN with it.
            const bool listed = state.name == "blocked"       ? pin->unblockable && pin->recovery == "holderViaPuk"
                                : state.name == "needsChange" ? pin->canChange
                                : state.name == "transport"   ? pin->activatable
                                                              : key->activatable;
            EXPECT_EQ(listed, through != Through::Nobody) << "the listing";

            answerTheStep(asked.prompter, state.name);
            const auto result = state.name == "blocked"       ? asked.manage("unblock")
                                : state.name == "needsChange" ? asked.manage("change")
                                : state.name == "transport"   ? asked.manage("activate_pin")
                                                              : asked.activateKey(asked.card.key);
            EXPECT_EQ(result.outcome == CredentialOutcome::Ok, through != Through::Nobody) << "the step asked for";
            EXPECT_EQ(changedThrough(asked.card), expected) << describe(asked.card.card->log.calls());

            Rig signing{stepCard(state, variant)};
            answerTheStep(signing.prompter, state.name);
            EXPECT_EQ(preparedThrough(signing), expected) << "the preparation\n"
                                                          << describe(signing.card.card->log.calls());
        }
    }
}

// A step the card's view offers for the PIN or key a client names reads no
// other plugin, even when another PIN of the card -- here a blocked one whose
// unblock the view has not judged -- would send a listing to the next plugin.
TEST(PinManageFlow, AStepTheViewOffersReadsNoOtherPluginForAnotherPinsShortStep)
{
    const auto card = [] {
        auto s = Scenarios::userPinAndSignPinKeys();
        Scenarios::Detail::addPlugin(s, "scripted-second");
        Scenarios::Detail::keyWaitsForActivation(s, true);
        Scenarios::Detail::block(s, s.otherPin);
        s.plugin(0).script.pinView = [other = s.otherPin](LibreSCRS::Plugin::PinStatusEntry& pin) {
            if (pin.id == other) {
                pin.unblockable = false;
                pin.unblockedBy.reset();
                pin.unblockStyle = LibreSCRS::Plugin::UnblockStyle::Unknown;
                pin.recovery = LibreSCRS::Plugin::PinRecovery::Unknown;
            }
            return true;
        };
        return s;
    };
    {
        auto listed = card();
        (void)listingOf(listed);
        EXPECT_EQ(listed.card->log.count("scripted-second", CardEntry::GetPinList), 1U)
            << "the listing asks the next plugin, for the other PIN";
    }
    for (const std::string_view step : {"change", "activate key"}) {
        SCOPED_TRACE(step);
        Rig rig{card()};
        if (step == "change") {
            rig.prompter.pinChangeResult = twoSecrets(Scenarios::kPinValue, Scenarios::kNewPinValue);
        } else {
            rig.prompter.pinResult = PromptResult{PromptStatus::Ok, secret(Scenarios::kPinValue), ""};
        }

        const auto result = step == "change" ? rig.manage("change") : rig.activateKey(rig.card.key);

        EXPECT_EQ(result.outcome, CredentialOutcome::Ok);
        EXPECT_EQ(changedThrough(rig.card), std::vector<std::string>{"scripted-first"});
        // Nothing of the next plugin is read; every plugin still forgets a
        // value deposited for the changed PIN.
        for (const auto entry : {CardEntry::GetPinList, CardEntry::ReadKeys, CardEntry::ReadCertificates}) {
            EXPECT_EQ(rig.card.card->log.count("scripted-second", entry), 0U) << describe(rig.card.card->log.calls());
        }
    }
}
