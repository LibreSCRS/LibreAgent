// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Deterministic, card-free unit coverage for the credential seam and the
// multi-secret prompter seam:
//  - LmCredentialManager: list() gives the PINs a card view lists (those of the
//    first plugin with a non-empty getPINList) and the keys it lists; every
//    mutating method reaches the matching CardPlugin entry point on the passed
//    session and NEVER retries a mutation after an outcome other than a real
//    base-default Unsupported (retry-counter safety).
//  - PrompterClientBase::requestPinChange: the appended defaulted virtual
//    fails closed (status Error, no secrets) for implementers of the frozen
//    single-secret surface.
//  - FakePrompter / FakeCredentialManager scriptability locks.
//  - The change_pin prompt-kind mirror string.
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>

#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/ReadResult.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include "fakes/FakeCredentialManager.h"
#include "operations/CardView.h"
#include "fakes/FakePrompter.h"
#include "fakes/CardScenarios.h"
#include "fakes/ScriptedCardPlugin.h"

#include <gtest/gtest.h>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;

namespace {

static_assert(std::is_abstract_v<CredentialManager>);
static_assert(std::is_base_of_v<CredentialManager, LmCredentialManager>);
static_assert(std::is_base_of_v<CredentialManager, FakeCredentialManager>);

namespace Scenarios = CardScenarios;

LibreSCRS::Secure::String secret(std::string_view value)
{
    return LibreSCRS::Secure::String{value};
}

LibreSCRS::Plugin::PINResult pinResult(LibreSCRS::Plugin::PINResultOutcome outcome,
                                       std::optional<int> retriesLeft = std::nullopt)
{
    LibreSCRS::Plugin::PINResult r;
    r.outcome = outcome;
    r.retriesLeft = retriesLeft;
    return r;
}

LibreSCRS::Plugin::PinStatusEntry pinEntry(std::string label)
{
    LibreSCRS::Plugin::PinStatusEntry e;
    e.label = std::move(label);
    return e;
}

// The listing of a card the way the list flow takes it: through the card view
// read for the management of PINs.
CredentialListing listOf(LibreSCRS::SmartCard::CardSession& session, const CandidateList& candidates)
{
    const auto view = resolveCardView(session, candidates, CardViewPurpose::PinManagement, LibreSCRS::CancelToken{});
    return LmCredentialManager{}.list(*view);
}

// A detached CardSession, for the candidates that have no card of their own.
std::shared_ptr<LibreSCRS::SmartCard::CardSession> detachedSession()
{
    return LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
}

// Stub whose readCard NVI reaches doReadCard directly (the base default
// activationProfile is plain -- no secure-messaging activation), returning a
// caller-configured ReadResult. Lets the LmCardReader::read structural-key
// mapping be exercised without a real card or channel.
class StructuralReadStubPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    explicit StructuralReadStubPlugin(LibreSCRS::Plugin::ReadResult result) : m_result(std::move(result))
    {
        setIdentity("structural-read-stub", 0);
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return LibreSCRS::Plugin::CardCapabilities::IdentityData;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession&, GroupCallback) const override
    {
        return m_result;
    }

private:
    LibreSCRS::Plugin::ReadResult m_result;
};

} // namespace

// --- LmCredentialManager::list (first-non-empty routing) -------------------

TEST(CredentialSeamRouting, ListFirstCandidateWithANonEmptyPinListWins)
{
    Scenarios::CardScenario s = Scenarios::Detail::twoPluginCard();
    Scenarios::Detail::listsNothing(s.plugin(0));

    auto listing = listOf(*s.session, s.candidates());
    ASSERT_EQ(listing.entries.size(), 2u) << "the first non-empty candidate's PIN list is returned";
    EXPECT_EQ(listing.entries[0].id, s.pin);
    EXPECT_EQ(listing.entries[1].id, s.puk);
    EXPECT_EQ(s.card->log.count("scripted-first", CardEntry::GetPinList), 1u)
        << "the empty candidate was consulted first";
    EXPECT_EQ(s.card->log.count("scripted-second", CardEntry::GetPinList), 1u);
}

// The keys are those the card view lists, each as the plugin that decides for
// it describes it: the state of the key a PIN protects is the deciding
// plugin's, whichever plugin listed the PIN.
TEST(CredentialSeamRouting, ListCarriesTheKeysTheCardViewLists)
{
    Scenarios::CardScenario s = Scenarios::Detail::twoPluginCard();
    s.plugin(0).script.pinView = [](LibreSCRS::Plugin::PinStatusEntry&) { return false; };

    auto listing = listOf(*s.session, s.candidates());
    ASSERT_EQ(listing.entries.size(), 2u) << "the PINs of the plugin that lists any";
    ASSERT_EQ(listing.keys.size(), 1u);
    EXPECT_EQ(listing.keys[0].record.id, s.key);
    EXPECT_EQ(listing.keys[0].record.pin, std::optional{s.pin});
}

// A key the card view describes and does not offer is listed with no
// activation offered: the listing and the operation judge the same.
TEST(CredentialSeamRouting, ListOffersNoActivationOfAKeyTheViewDoesNotOffer)
{
    Scenarios::CardScenario s = Scenarios::operationalPinKeyPendingActivatable();
    s.card->certificates.clear(); // a key without a certificate is described, not offered

    auto listing = listOf(*s.session, s.candidates());
    ASSERT_EQ(listing.keys.size(), 1u);
    EXPECT_EQ(listing.keys[0].record.id, s.key);
    EXPECT_FALSE(listing.keys[0].offered);
    const auto keys = LibreSCRS::Agent::toCredentialKeys(listing.keys);
    ASSERT_EQ(keys.size(), 1u);
    EXPECT_FALSE(keys[0].activatable);
}

TEST(CredentialSeamRouting, ListReachesGetPinListThroughTheLmBaseDefault)
{
    // A plugin that never overrode getPINList answers through the LM base
    // default: an empty list, not an error.
    CandidateList candidates{std::make_shared<BareCardPlugin>("base-only")};
    auto session = detachedSession();

    auto listing = listOf(*session, candidates);
    EXPECT_TRUE(listing.entries.empty()) << "the LM base default reports no PINs";
    EXPECT_TRUE(listing.keys.empty());
}

// The listing's throw does not cross CardPlugin::getPINList: it arrives as an
// empty list, which the router passes over like any other.
TEST(CredentialSeamRouting, ListSkipsNullAndThrowingCandidates)
{
    Scenarios::CardScenario s = Scenarios::Detail::twoPluginCard();
    s.plugin(0).script.throwing.insert(CardEntry::GetPinList);
    CandidateList candidates{nullptr};
    for (const auto& plugin : s.candidates()) {
        candidates.push_back(plugin);
    }

    auto listing = listOf(*s.session, candidates);
    ASSERT_EQ(listing.entries.size(), 2u) << "a throwing candidate is skipped, not fatal (read-only op)";
    EXPECT_EQ(listing.entries[0].id, s.pin);
    EXPECT_EQ(s.card->log.count("scripted-first", CardEntry::GetPinList), 1u) << "the throwing candidate was asked";
}

// Under the rules of secure messaging a listing of PINs reads no
// certificate, so no key is offered; the key a PIN protects is activatable as
// the plugin that decides for it says -- the one the activation then goes to.
TEST(CredentialSeamRouting, UnderSecureMessagingTheKeyIsActivatableAsItsDecidingPluginSays)
{
    for (const bool activatable : {true, false}) {
        Scenarios::CardScenario s = Scenarios::firstReadRaisesLiveChannelAnnounced();
        Scenarios::Detail::keyWaitsForActivation(s, activatable);

        auto listing = listOf(*s.session, s.candidates());
        ASSERT_EQ(listing.keys.size(), 1u);
        EXPECT_EQ(listing.keys[0].record.id, s.key);
        EXPECT_TRUE(listing.keys[0].offered) << "the plugin that decides for the key offers it";
        EXPECT_FALSE(listing.keys[0].pluginId.empty());
        const auto keys = LibreSCRS::Agent::toCredentialKeys(listing.keys);
        ASSERT_EQ(keys.size(), 1u);
        EXPECT_EQ(keys[0].activatable, activatable);
        EXPECT_EQ(s.card->log.count(CardEntry::ReadCertificates), 0u) << "a listing of PINs reads no certificate";
        EXPECT_TRUE(s.card->log.calls("scripted-second").empty());
    }
}

TEST(CredentialSeamRouting, ListAllEmptyYieldsEmpty)
{
    Scenarios::CardScenario s = Scenarios::Detail::signingCard();
    Scenarios::Detail::listsNothing(s.plugin());

    auto listing = listOf(*s.session, s.candidates());
    EXPECT_TRUE(listing.entries.empty());
    EXPECT_TRUE(listing.keys.empty()) << "no PIN listed, no key carried";
}

// --- LmCredentialManager mutations ------------------------------------------
//
// A mutation is asked of the ONE plugin the flow hands in -- the one that
// decides for the PIN or the key. Its answer is the answer: Unsupported
// included, no other plugin is asked after it, so no failed attempt can spend
// a second try.

// The PIN is addressed by its PinId and both values reach the card: the card
// took the old one (no try spent) and answers to the new one from now on.
TEST(CredentialSeamRouting, ChangePinAddressesThePinAndChangesItOnTheCard)
{
    Scenarios::CardScenario s = Scenarios::Detail::signingCard();

    auto r = LmCredentialManager{}.changePIN(*s.session, s.plugin(), s.pin, secret(Scenarios::kPinValue),
                                             secret(Scenarios::kNewPinValue));
    EXPECT_EQ(r.outcome, LibreSCRS::Plugin::PINResultOutcome::Ok);

    const auto calls = s.card->log.calls();
    ASSERT_EQ(calls.size(), 1u) << "one call, to changePIN and to no other entry point";
    EXPECT_EQ(calls[0].entry, CardEntry::ChangePin);
    EXPECT_EQ(calls[0].pin, std::optional{s.pin});
    EXPECT_EQ(calls[0].valueLengths,
              (std::vector<std::size_t>{Scenarios::kPinValue.size(), Scenarios::kNewPinValue.size()}))
        << "the old value first, the new one second";
    EXPECT_EQ(s.card->pin(s.pin).retriesLeft, 3) << "the card accepted the old value";
    EXPECT_TRUE(s.card->pin(s.pin).value == secret(Scenarios::kNewPinValue)) << "the card holds the new value";
    EXPECT_TRUE(s.card->pin(s.puk).value == secret(Scenarios::kPukValue)) << "no other PIN was touched";
}

TEST(CredentialSeamRouting, ChangePinReturnsThePluginsAnswerUnmodified)
{
    Scenarios::CardScenario s = Scenarios::Detail::signingCard();
    s.plugin().script.pinResults[CardEntry::ChangePin].push_back(pinResult(LibreSCRS::Plugin::PINResultOutcome::Ok, 3));

    auto r = LmCredentialManager{}.changePIN(*s.session, s.plugin(), s.pin, secret(Scenarios::kPinValue),
                                             secret(Scenarios::kNewPinValue));
    EXPECT_EQ(r.outcome, LibreSCRS::Plugin::PINResultOutcome::Ok);
    EXPECT_EQ(r.retriesLeft, 3) << "the plugin's PINResult is returned unmodified";
    EXPECT_EQ(s.card->log.count(CardEntry::ChangePin), 1u);
}

// InvalidPin is the card's answer (a try was spent): it is returned, and no
// other plugin of the card is asked.
TEST(CredentialSeamRouting, ChangePinRealFailureReachesNoOtherPlugin)
{
    Scenarios::CardScenario s = Scenarios::Detail::twoPluginCard();

    auto r = LmCredentialManager{}.changePIN(*s.session, s.plugin(0), s.pin, secret(Scenarios::kWrongValue),
                                             secret(Scenarios::kNewPinValue));
    EXPECT_EQ(r.outcome, LibreSCRS::Plugin::PINResultOutcome::InvalidPin);
    EXPECT_EQ(r.retriesLeft, 2);
    EXPECT_EQ(s.card->log.count("scripted-second", CardEntry::ChangePin), 0u)
        << "a mutation is never retried on another plugin";
    EXPECT_EQ(s.card->pin(s.pin).retriesLeft, 2) << "one try spent, not two";
    EXPECT_TRUE(s.card->pin(s.pin).value == secret(Scenarios::kPinValue)) << "the PIN is what it was";
}

// A plugin that does not implement the entry answers Unsupported through the
// LM base default: a VALID result, and nothing reaches the card.
TEST(CredentialSeamRouting, EveryMutationOfAPluginWithoutTheEntryIsUnsupported)
{
    const BareCardPlugin bare{"base-only"};
    auto session = detachedSession();
    LmCredentialManager seam;
    LibreSCRS::Plugin::KeyId key;
    key.bytes.fill(0x5A);

    EXPECT_EQ(seam.changePIN(*session, bare, Scenarios::Detail::kKeyPin, secret(Scenarios::kPinValue),
                             secret(Scenarios::kNewPinValue))
                  .outcome,
              LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    EXPECT_EQ(seam.unblockPIN(*session, bare, Scenarios::Detail::kKeyPin, Scenarios::Detail::kUnblockingCode,
                              secret(Scenarios::kPukValue), secret(Scenarios::kNewPinValue))
                  .outcome,
              LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    EXPECT_EQ(seam.activateTransportPin(*session, bare, Scenarios::Detail::kKeyPin, secret(Scenarios::kTransportValue),
                                        secret(Scenarios::kNewPinValue))
                  .outcome,
              LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    EXPECT_EQ(seam.activateSigningKey(*session, bare, key, secret(Scenarios::kPinValue)).outcome,
              LibreSCRS::Plugin::PINResultOutcome::Unsupported);
}

// The plugin that decides answers Unsupported: that is the answer, and the
// other plugin of the card -- which would implement the entry -- is not asked.
TEST(CredentialSeamRouting, UnsupportedFromThePluginIsNotPassedToAnother)
{
    Scenarios::CardScenario s = Scenarios::decidingPluginAnswersUnsupported();
    const auto before = s.card->counters();

    auto r = LmCredentialManager{}.changePIN(*s.session, s.plugin(0), s.pin, secret(Scenarios::kPinValue),
                                             secret(Scenarios::kNewPinValue));
    EXPECT_EQ(r.outcome, LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    EXPECT_EQ(s.card->log.count("scripted-first", CardEntry::ChangePin), 1u);
    EXPECT_TRUE(s.card->log.calls("scripted-second").empty()) << describe(s.card->log.calls());
    EXPECT_EQ(s.card->counters(), before) << "the card is what it was";
}

TEST(CredentialSeamRouting, ChangePinThrowingPluginYieldsPluginError)
{
    // A throw mid-mutation leaves the card state unknown. CardPlugin reports
    // it as PluginError, and no other plugin is asked.
    Scenarios::CardScenario s = Scenarios::Detail::twoPluginCard();
    s.plugin(0).script.throwing.insert(CardEntry::ChangePin);

    auto r = LmCredentialManager{}.changePIN(*s.session, s.plugin(0), s.pin, secret(Scenarios::kPinValue),
                                             secret(Scenarios::kNewPinValue));
    EXPECT_EQ(r.outcome, LibreSCRS::Plugin::PINResultOutcome::PluginError);
    EXPECT_EQ(s.card->log.count("scripted-first", CardEntry::ChangePin), 1u);
    EXPECT_EQ(s.card->log.count("scripted-second", CardEntry::ChangePin), 0u);
    EXPECT_TRUE(s.card->pin(s.pin).value == secret(Scenarios::kPinValue)) << "the PIN is what it was";
}

// --- LmCredentialManager::unblockPIN ---------------------------------------

TEST(CredentialSeamRouting, UnblockPinReachesItsEntryPoint)
{
    for (const bool newPin : {false, true}) {
        Scenarios::CardScenario s =
            newPin ? Scenarios::blockedPinHolderRecoverySetsNewPin() : Scenarios::blockedPinHolderRecoveryResetOnly();

        auto r = LmCredentialManager{}.unblockPIN(*s.session, s.plugin(), s.pin, s.puk, secret(Scenarios::kPukValue),
                                                  newPin ? secret(Scenarios::kNewPinValue) : secret(""));
        EXPECT_EQ(r.outcome, LibreSCRS::Plugin::PINResultOutcome::Ok) << "newPin=" << newPin;

        const auto calls = s.card->log.calls();
        ASSERT_EQ(calls.size(), 1u) << "reaches unblockPIN, not another entry point";
        EXPECT_EQ(calls[0].entry, CardEntry::UnblockPin);
        EXPECT_EQ(calls[0].pin, std::optional{s.pin});
        EXPECT_EQ(calls[0].unblockingPin, std::optional{s.puk});
        EXPECT_EQ(calls[0].valueLengths,
                  (std::vector<std::size_t>{Scenarios::kPukValue.size(), newPin ? Scenarios::kNewPinValue.size() : 0}))
            << "the code first, then the new PIN or none";
        EXPECT_EQ(s.card->pin(s.pin).retriesLeft, 3) << "the PIN is unblocked";
        EXPECT_TRUE(s.card->pin(s.pin).value == secret(newPin ? Scenarios::kNewPinValue : Scenarios::kPinValue));
    }
}

// --- LmCredentialManager::activateTransportPin -----------------------------

TEST(CredentialSeamRouting, ActivateTransportPinReachesItsEntryPoint)
{
    Scenarios::CardScenario s = Scenarios::transportPinActivatableKeyActive();

    auto r = LmCredentialManager{}.activateTransportPin(
        *s.session, s.plugin(), s.pin, secret(Scenarios::kTransportValue), secret(Scenarios::kNewPinValue));
    EXPECT_EQ(r.outcome, LibreSCRS::Plugin::PINResultOutcome::Ok);

    const auto calls = s.card->log.calls();
    ASSERT_EQ(calls.size(), 1u) << "reaches activateTransportPin, not another entry point";
    EXPECT_EQ(calls[0].entry, CardEntry::ActivateTransportPin);
    EXPECT_EQ(calls[0].pin, std::optional{s.pin});
    EXPECT_EQ(calls[0].valueLengths,
              (std::vector<std::size_t>{Scenarios::kTransportValue.size(), Scenarios::kNewPinValue.size()}))
        << "the transport value first, the new PIN second";
    EXPECT_EQ(s.card->pin(s.pin).state(), LibreSCRS::Plugin::PinState::Operational)
        << "the card took the transport value: the PIN left the transport state";
    EXPECT_TRUE(s.card->pin(s.pin).value == secret(Scenarios::kNewPinValue)) << "the card holds the new PIN";
}

// --- LmCredentialManager::activateSigningKey -------------------------------

TEST(CredentialSeamRouting, ActivateSigningKeyReachesItsEntryPoint)
{
    Scenarios::CardScenario s = Scenarios::operationalPinKeyPendingActivatable();

    auto r = LmCredentialManager{}.activateSigningKey(*s.session, s.plugin(), s.key, secret(Scenarios::kPinValue));
    EXPECT_EQ(r.outcome, LibreSCRS::Plugin::PINResultOutcome::Ok);

    const auto calls = s.card->log.calls();
    ASSERT_EQ(calls.size(), 1u) << "reaches activateSigningKey, not another entry point";
    EXPECT_EQ(calls[0].entry, CardEntry::ActivateSigningKey);
    EXPECT_EQ(calls[0].key, std::optional{s.key}) << "the key is named, not picked by the plugin";
    EXPECT_EQ(calls[0].valueLengths, std::vector<std::size_t>{Scenarios::kPinValue.size()});
    EXPECT_FALSE(s.card->key(s.key).record.activationPending) << "the card took the PIN: the key is active";
    EXPECT_EQ(s.card->pin(s.pin).retriesLeft, 3);
}

TEST(CredentialSeamRouting, ActivateSigningKeyReturnsThePluginsAnswerUnmodified)
{
    Scenarios::CardScenario s = Scenarios::operationalPinKeyPendingActivatable();
    s.plugin().script.pinResults[CardEntry::ActivateSigningKey].push_back(
        pinResult(LibreSCRS::Plugin::PINResultOutcome::KeyActivationFailed, 3));

    auto r = LmCredentialManager{}.activateSigningKey(*s.session, s.plugin(), s.key, secret(Scenarios::kPinValue));
    EXPECT_EQ(r.outcome, LibreSCRS::Plugin::PINResultOutcome::KeyActivationFailed)
        << "the plugin's outcome is returned unmodified";
    EXPECT_EQ(r.retriesLeft, 3);
    EXPECT_EQ(s.card->log.count(CardEntry::ActivateSigningKey), 1u);
    EXPECT_EQ(s.card->log.count(CardEntry::ChangePin), 0u);
}

// --- PrompterClientBase::requestPinChange (appended defaulted virtual) -----

namespace {

// Overrides ONLY the frozen single-secret pure virtuals — proves an existing
// implementer keeps compiling untouched and inherits the fail-closed default.
struct LegacyPrompter final : PrompterClientBase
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
};

} // namespace

TEST(PrompterPinChange, DefaultImplementationFailsClosed)
{
    LegacyPrompter p;
    const auto r = p.requestPinChange(PromptOptions{});
    EXPECT_EQ(r.status, PromptStatus::Error) << "an unwired backend fails closed";
    EXPECT_FALSE(r.current.has_value());
    EXPECT_FALSE(r.newPin.has_value());
    EXPECT_FALSE(r.userMessage.empty()) << "the default carries a diagnostic";
}

TEST(PrompterPinChange, FakeUnseededIsErrorWithNoSecrets)
{
    FakePrompter p;
    const auto r = p.requestPinChange(PromptOptions{});
    EXPECT_EQ(r.status, PromptStatus::Error);
    EXPECT_FALSE(r.current.has_value());
    EXPECT_FALSE(r.newPin.has_value());
    ASSERT_EQ(p.calls.size(), 1u);
    EXPECT_EQ(p.calls[0], FakePrompter::Kind::PinChange) << "the call is recorded with its own kind";
}

TEST(PrompterPinChange, FakeSeededOkReturnsBothSecrets)
{
    FakePrompter p;
    p.pinChangeResult = PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1234"},
                                              LibreSCRS::Secure::String{"5678"}, ""};
    const auto r = p.requestPinChange(PromptOptions{});
    EXPECT_EQ(r.status, PromptStatus::Ok);
    ASSERT_TRUE(r.current.has_value());
    ASSERT_TRUE(r.newPin.has_value());
    EXPECT_TRUE(*r.current == LibreSCRS::Secure::String{"1234"});
    EXPECT_TRUE(*r.newPin == LibreSCRS::Secure::String{"5678"});
}

TEST(PrompterPinChange, FakeSeededCancelReturnsNoSecrets)
{
    FakePrompter p;
    p.pinChangeResult = PinChangePromptResult{PromptStatus::Cancelled, std::nullopt, std::nullopt, ""};
    const auto r = p.requestPinChange(PromptOptions{});
    EXPECT_EQ(r.status, PromptStatus::Cancelled);
    EXPECT_FALSE(r.current.has_value());
    EXPECT_FALSE(r.newPin.has_value());
}

// --- FakeCredentialManager scriptability lock ------------------------------

TEST(FakeCredentialManagerLock, RecordsCallsAndReturnsSeededResults)
{
    FakeCredentialManager fake;
    fake.listResult = {pinEntry("UserPIN")};
    fake.changePinResult = pinResult(LibreSCRS::Plugin::PINResultOutcome::Ok, 3);
    auto session = detachedSession();
    const BareCardPlugin plugin{"named-plugin"};
    CredentialManager& seam = fake; // exercised through the seam interface
    const CardView view{{}, {}};

    auto listing = seam.list(view);
    ASSERT_EQ(listing.entries.size(), 1u);
    EXPECT_EQ(listing.entries[0].label, "UserPIN");

    const LibreSCRS::Plugin::PinId userPin{0x01, LibreSCRS::Plugin::PinScope::Global, {}};
    auto r =
        seam.changePIN(*session, plugin, userPin, LibreSCRS::Secure::String{"1111"}, LibreSCRS::Secure::String{"2222"});
    EXPECT_EQ(r.outcome, LibreSCRS::Plugin::PINResultOutcome::Ok);
    EXPECT_EQ(r.retriesLeft, 3);

    ASSERT_EQ(fake.calls.size(), 2u);
    EXPECT_EQ(fake.calls[0], FakeCredentialManager::Call::List);
    EXPECT_EQ(fake.calls[1], FakeCredentialManager::Call::ChangePin);
    EXPECT_EQ(fake.lastPin, std::optional{userPin});
    EXPECT_TRUE(fake.lastOldPin == LibreSCRS::Secure::String{"1111"});
    EXPECT_TRUE(fake.lastNewPin == LibreSCRS::Secure::String{"2222"});
    EXPECT_EQ(fake.mutationPlugins, std::vector<std::string>{"named-plugin"}) << "the plugin it was handed";
}

TEST(FakeCredentialManagerLock, UnseededMutationsAnswerUnsupported)
{
    // The unseeded default mirrors a card that advertises no credential
    // management: a valid call answered with the Unsupported outcome.
    FakeCredentialManager fake;
    auto session = detachedSession();
    const BareCardPlugin none{"named-plugin"};

    const LibreSCRS::Plugin::PinId userPin{0x01, LibreSCRS::Plugin::PinScope::Global, {}};
    LibreSCRS::Plugin::KeyId key;
    key.bytes.fill(0x5A);
    EXPECT_EQ(fake.activateTransportPin(*session, none, userPin, LibreSCRS::Secure::String{"77777"},
                                        LibreSCRS::Secure::String{"2222"})
                  .outcome,
              LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    EXPECT_EQ(fake.activateSigningKey(*session, none, key, LibreSCRS::Secure::String{"123456"}).outcome,
              LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    const LibreSCRS::Plugin::PinId code{0x02, LibreSCRS::Plugin::PinScope::Global, {}};
    EXPECT_EQ(fake.unblockPIN(*session, none, userPin, code, LibreSCRS::Secure::String{"33333333"},
                              LibreSCRS::Secure::String{})
                  .outcome,
              LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    EXPECT_EQ(fake.lastPuk, std::optional{code});
    EXPECT_TRUE(fake.lastPukValue == LibreSCRS::Secure::String{"33333333"});
    EXPECT_TRUE(fake.lastTransportValue == LibreSCRS::Secure::String{"77777"});
    EXPECT_TRUE(fake.lastSignPin == LibreSCRS::Secure::String{"123456"});
    EXPECT_EQ(fake.lastPin, std::optional{userPin});
    EXPECT_EQ(fake.lastKey, std::optional{key});
}

// --- change_pin prompt-kind mirror -----------------------------------------

TEST(PrompterWireKinds, ChangePinKindStringIsStable)
{
    EXPECT_STREQ(LibreSCRS::PrompterWire::kKindChangePin, "change_pin");
}

// --- LmCardReader::read structural-key mapping (M4 agent half) --------------
//
// A structural pre-read failure carries a distinct ErrorKey. LmCardReader::read
// must discriminate on the KEY -- not the status LM tags it with -- so a
// structural failure never lands on AuthFailed and gets the credential wrongly
// punished by the read flow's AuthFailed-only noteRejectedSecret branch. Both
// keys map onto EXISTING ReadOutcome statuses; zero ErrorCode growth.

TEST(LmCardReaderStructuralMapping, PaceUnsupportedKeyMapsToUnsupportedCard)
{
    // LM tags "document does not support PACE" as authenticationFailed carrying
    // the paceUnsupported key. The agent must remap it to UnsupportedCard so the
    // flow treats it as a structural, not a wrong-credential, condition.
    auto stub = std::make_shared<StructuralReadStubPlugin>(LibreSCRS::Plugin::ReadResult::authenticationFailed(
        LibreSCRS::Auth::ErrorKeys::paceUnsupported(), std::string{"document does not support PACE"}));
    CandidateList candidates{stub};
    auto session = detachedSession();
    LibreSCRS::CancelSource source;

    const auto outcome = LmCardReader{}.read(*session, candidates, source.token());
    EXPECT_EQ(outcome.status, ReadOutcome::Status::UnsupportedCard)
        << "the paceUnsupported structural key must not surface as AuthFailed";
}

TEST(LmCardReaderStructuralMapping, PaceDowngradeDetectedKeyMapsToCommunicationError)
{
    // A detected secure-channel downgrade is an attack signal LM carries on the
    // (non-auth) communicationError shape. The agent keeps it CommunicationError
    // -- never AuthFailed -- so nothing evicts or punishes the credential for a
    // structural/security abort.
    auto stub = std::make_shared<StructuralReadStubPlugin>(LibreSCRS::Plugin::ReadResult::communicationError(
        LibreSCRS::Auth::ErrorKeys::paceDowngradeDetected(), std::string{"secure-channel downgrade detected"}));
    CandidateList candidates{stub};
    auto session = detachedSession();
    LibreSCRS::CancelSource source;

    const auto outcome = LmCardReader{}.read(*session, candidates, source.token());
    EXPECT_EQ(outcome.status, ReadOutcome::Status::CommunicationError) << "a downgrade abort is never AuthFailed";
}
