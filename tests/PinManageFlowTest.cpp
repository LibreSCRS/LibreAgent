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

// Two plugins read one card; the first reads no state, so the second decides
// for the PIN and for the key.
Scenarios::CardScenario secondPluginDecides(void (*state)(Scenarios::CardScenario&))
{
    auto s = Scenarios::Detail::twoPluginCard();
    state(s);
    Scenarios::Detail::readsNoState(s.plugin(0));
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

TEST(PinManageFlow, MutationGoesThroughTheDecidingPlugin)
{
    for (const auto& step : kSteps) {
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
