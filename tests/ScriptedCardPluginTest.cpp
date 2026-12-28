// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The scripted card is what every flow test stands on, so a card it gets
// wrong turns every test built on it green for the wrong reason. These tests
// hold it to the outcomes LibreMiddleware documents for a card plugin.
#include "fakes/CardScenarios.h"
#include "fakes/ScriptedCardPlugin.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/SignatureCheck.h>
#include <LibreSCRS/Secure/String.h>

#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <ostream>
#include <set>
#include <string>
#include <vector>

namespace {

namespace Scenarios = LibreSCRS::Agent::Operations::CardScenarios;
using LibreSCRS::Agent::Operations::CardCall;
using LibreSCRS::Agent::Operations::CardEntry;
using LibreSCRS::Agent::Operations::describe;
using LibreSCRS::Agent::Operations::SignFault;
using LibreSCRS::Auth::PreReadAuthMethod;
using LibreSCRS::Plugin::CardCapabilities;
using LibreSCRS::Plugin::DecipherMechanism;
using LibreSCRS::Plugin::DecipherResultOutcome;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::PINResultOutcome;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::SignMechanism;
using LibreSCRS::Plugin::SignResultOutcome;
using Secret = LibreSCRS::Secure::String;

const std::vector<std::uint8_t> kDigest(32, 0x5A);

// --- the PIN state machine ---------------------------------------------------

TEST(ScriptedCardPlugin, RightTransportValueMakesTheTransportPinOperational)
{
    auto s = Scenarios::transportPinActivatableKeyActive();
    ASSERT_EQ(s.card->pin(s.pin).state(), PinState::Transport);

    const auto r = s.plugin().activateTransportPin(*s.session, s.pin, Secret{Scenarios::kTransportValue},
                                                   Secret{Scenarios::kNewPinValue});

    EXPECT_EQ(r.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(s.card->pin(s.pin).state(), PinState::Operational);
    const auto published = s.publishedPin(s.pin);
    ASSERT_TRUE(published.has_value());
    EXPECT_EQ(published->state, PinState::Operational);
    EXPECT_FALSE(published->activatable) << "only a PIN read in transport mode is offered for activation";
}

TEST(ScriptedCardPlugin, WrongTransportValueSpendsATryAndSaysHowManyAreLeft)
{
    auto s = Scenarios::transportPinActivatableKeyActive();
    const int before = s.card->pin(s.pin).retriesLeft;
    ASSERT_GT(before, 1);

    const auto r = s.plugin().activateTransportPin(*s.session, s.pin, Secret{Scenarios::kWrongValue},
                                                   Secret{Scenarios::kNewPinValue});

    EXPECT_EQ(r.outcome, PINResultOutcome::InvalidPin);
    EXPECT_EQ(r.retriesLeft, before - 1);
    EXPECT_EQ(s.card->pin(s.pin).retriesLeft, before - 1);
    EXPECT_EQ(s.card->pin(s.pin).state(), PinState::Transport);
}

TEST(ScriptedCardPlugin, LastWrongTransportValueBlocksThePin)
{
    auto s = Scenarios::transportPinOnLastTry();
    ASSERT_EQ(s.card->pin(s.pin).retriesLeft, 1);

    const auto r = s.plugin().activateTransportPin(*s.session, s.pin, Secret{Scenarios::kWrongValue},
                                                   Secret{Scenarios::kNewPinValue});

    EXPECT_EQ(r.outcome, PINResultOutcome::Blocked);
    EXPECT_TRUE(r.blocked);
    EXPECT_EQ(s.card->pin(s.pin).state(), PinState::Blocked);
}

TEST(ScriptedCardPlugin, EmptyValueIsRefusedBeforeThePinIsLookedUpAndSpendsNothing)
{
    auto s = Scenarios::transportPinActivatableKeyActive();
    const auto before = s.card->counters();

    const auto r = s.plugin().activateTransportPin(*s.session, s.pin, Secret{}, Secret{Scenarios::kNewPinValue});

    EXPECT_EQ(r.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(r.retriesLeft.has_value()) << "an empty value is no verdict of the card";
    EXPECT_EQ(s.card->counters(), before);
}

TEST(ScriptedCardPlugin, PinThatIsNotOfferedForActivationIsUnsupportedAndNothingIsPresented)
{
    auto s = Scenarios::transportPinNotActivatable();
    const auto before = s.card->counters();

    const auto r = s.plugin().activateTransportPin(*s.session, s.pin, Secret{Scenarios::kWrongValue},
                                                   Secret{Scenarios::kNewPinValue});

    EXPECT_EQ(r.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(s.card->counters(), before);
}

TEST(ScriptedCardPlugin, AcceptedUnblockingCodeSpendsAUseEvenWithoutANewPin)
{
    auto s = Scenarios::blockedPinHolderRecoveryResetOnly();
    ASSERT_EQ(s.card->pin(s.pin).state(), PinState::Blocked);
    const auto usesBefore = s.card->pin(s.puk).usesLeft;
    ASSERT_TRUE(usesBefore.has_value());

    const auto r = s.plugin().unblockPIN(*s.session, s.pin, s.puk, Secret{Scenarios::kPukValue}, Secret{});

    EXPECT_EQ(r.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(s.card->pin(s.puk).usesLeft, *usesBefore - 1);
    EXPECT_EQ(s.card->pin(s.pin).state(), PinState::Operational);
}

TEST(ScriptedCardPlugin, UnblockWithAnOptionalNewPinWorksBothWays)
{
    for (const bool withNewPin : {false, true}) {
        auto s = Scenarios::blockedPinHolderRecoveryNewPinOptional();
        const auto usesBefore = s.card->pin(s.puk).usesLeft;
        ASSERT_TRUE(usesBefore.has_value());

        const auto r = s.plugin().unblockPIN(*s.session, s.pin, s.puk, Secret{Scenarios::kPukValue},
                                             withNewPin ? Secret{Scenarios::kNewPinValue} : Secret{});

        EXPECT_EQ(r.outcome, PINResultOutcome::Ok) << "with new PIN: " << withNewPin;
        EXPECT_EQ(s.card->pin(s.puk).usesLeft, *usesBefore - 1);
        EXPECT_EQ(s.card->pin(s.pin).state(), PinState::Operational);
    }
}

TEST(ScriptedCardPlugin, NewPinWhereTheCardTakesNoneIsRefusedBeforeTheCodeIsPresented)
{
    auto s = Scenarios::blockedPinHolderRecoveryResetOnly();
    const auto before = s.card->counters();

    const auto r =
        s.plugin().unblockPIN(*s.session, s.pin, s.puk, Secret{Scenarios::kPukValue}, Secret{Scenarios::kNewPinValue});

    EXPECT_EQ(r.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(r.retriesLeft.has_value());
    EXPECT_EQ(s.card->counters(), before);
}

TEST(ScriptedCardPlugin, WrongUnblockingCodeSpendsATryOfTheCodeNotAUse)
{
    auto s = Scenarios::blockedPinHolderRecoveryResetOnly();
    const int triesBefore = s.card->pin(s.puk).retriesLeft;
    const auto usesBefore = s.card->pin(s.puk).usesLeft;

    const auto r = s.plugin().unblockPIN(*s.session, s.pin, s.puk, Secret{Scenarios::kWrongValue}, Secret{});

    EXPECT_EQ(r.outcome, PINResultOutcome::InvalidPin);
    EXPECT_EQ(r.retriesLeft, triesBefore - 1) << "the count refers to the unblocking code";
    EXPECT_EQ(s.card->pin(s.puk).usesLeft, usesBefore);
    EXPECT_EQ(s.card->pin(s.pin).state(), PinState::Blocked);
}

TEST(ScriptedCardPlugin, PendingKeyIsActivatedByItsOperationalPin)
{
    auto s = Scenarios::operationalPinKeyPendingActivatable();
    ASSERT_TRUE(s.card->key(s.key).record.activationPending);

    const auto r = s.plugin().activateSigningKey(*s.session, s.key, Secret{Scenarios::kPinValue});

    EXPECT_EQ(r.outcome, PINResultOutcome::Ok);
    EXPECT_FALSE(s.card->key(s.key).record.activationPending);
}

TEST(ScriptedCardPlugin, KeyActivationIsUnsupportedWhileItsPinIsInTransportAndThePinIsNotPresented)
{
    auto s = Scenarios::transportPinKeyPendingActivatable();
    const auto before = s.card->counters();

    const auto r = s.plugin().activateSigningKey(*s.session, s.key, Secret{Scenarios::kWrongValue});

    EXPECT_EQ(r.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(s.card->counters(), before);
    EXPECT_TRUE(s.card->key(s.key).record.activationPending);
}

TEST(ScriptedCardPlugin, KeyActivationThatFailsOnceLeavesTheKeyPendingThenSucceeds)
{
    auto s = Scenarios::transportPinKeyActivationFailsOnce();
    ASSERT_EQ(s.plugin()
                  .activateTransportPin(*s.session, s.pin, Secret{Scenarios::kTransportValue},
                                        Secret{Scenarios::kNewPinValue})
                  .outcome,
              PINResultOutcome::Ok);

    const auto first = s.plugin().activateSigningKey(*s.session, s.key, Secret{Scenarios::kNewPinValue});
    EXPECT_EQ(first.outcome, PINResultOutcome::KeyActivationFailed);
    EXPECT_FALSE(first.retriesLeft.has_value()) << "that answer is no verdict on the PIN";
    EXPECT_TRUE(s.card->key(s.key).record.activationPending);

    const auto second = s.plugin().activateSigningKey(*s.session, s.key, Secret{Scenarios::kNewPinValue});
    EXPECT_EQ(second.outcome, PINResultOutcome::Ok);
    EXPECT_FALSE(s.card->key(s.key).record.activationPending);
}

TEST(ScriptedCardPlugin, ChangeMovesAPinThatNeedsChangeToOperational)
{
    auto s = Scenarios::pinNeedsChangeChangeable();

    const auto r =
        s.plugin().changePIN(*s.session, s.pin, Secret{Scenarios::kPinValue}, Secret{Scenarios::kNewPinValue});

    EXPECT_EQ(r.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(s.card->pin(s.pin).state(), PinState::Operational);
}

TEST(ScriptedCardPlugin, ChangeOfAPinTheHolderCannotChangeIsUnsupported)
{
    auto s = Scenarios::pinNeedsChangeNotChangeable();
    const auto before = s.card->counters();

    const auto r =
        s.plugin().changePIN(*s.session, s.pin, Secret{Scenarios::kWrongValue}, Secret{Scenarios::kNewPinValue});

    EXPECT_EQ(r.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(s.card->counters(), before);
}

// --- operations --------------------------------------------------------------

TEST(ScriptedCardPlugin, SignWithAKeyTheCardDoesNotHaveTouchesNoCounter)
{
    auto s = Scenarios::operationalPinActiveKey();
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kWrongValue}));
    const auto before = s.card->counters();
    KeyId unknown;
    unknown.bytes.fill(0xEE);

    const auto r = s.plugin().sign(*s.session, unknown, kDigest, SignMechanism::ECDSA_SHA256);

    EXPECT_EQ(r.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(r.signature.empty());
    EXPECT_EQ(s.card->counters(), before) << "an unknown key is refused before a PIN is presented";
}

TEST(ScriptedCardPlugin, SignatureOfTheNamedKeyVerifiesUnderItsPublishedPublicKey)
{
    auto s = Scenarios::operationalPinActiveKey();
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kPinValue}));

    const auto r = s.plugin().sign(*s.session, s.key, kDigest, SignMechanism::ECDSA_SHA256);

    ASSERT_EQ(r.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(LibreSCRS::Plugin::signatureVerifies(s.card->key(s.key).record.publicKey, SignMechanism::ECDSA_SHA256,
                                                     kDigest, r.signature));
}

TEST(ScriptedCardPlugin, RsaKeySignsACallerBuiltDigestInfoAndTheSignatureVerifies)
{
    auto s = Scenarios::operationalPinActiveRsaKey();
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kPinValue}));
    const auto digestInfo = Scenarios::sha256DigestInfo(kDigest);

    const auto r = s.plugin().sign(*s.session, s.key, digestInfo, SignMechanism::RSA_PKCS);

    ASSERT_EQ(r.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(LibreSCRS::Plugin::signatureVerifies(s.card->key(s.key).record.publicKey, SignMechanism::RSA_PKCS,
                                                     digestInfo, r.signature));
}

TEST(ScriptedCardPlugin, PluginSwitchedToSignWithAnotherKeyReturnsASignatureThatDoesNotVerify)
{
    auto s = Scenarios::pluginSignsWithAnotherKey();
    ASSERT_EQ(s.card->signFault, SignFault::SignsWithAnotherKey);
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kPinValue}));

    const auto r = s.plugin().sign(*s.session, s.key, kDigest, SignMechanism::ECDSA_SHA256);

    ASSERT_EQ(r.outcome, SignResultOutcome::Ok) << "the plugin claims success; the host has to check for itself";
    ASSERT_FALSE(r.signature.empty());
    EXPECT_FALSE(LibreSCRS::Plugin::signatureVerifies(s.card->key(s.key).record.publicKey, SignMechanism::ECDSA_SHA256,
                                                      kDigest, r.signature));
}

TEST(ScriptedCardPlugin, MechanismTheKeyDoesNotSignWithIsRefusedBeforeThePinIsPresented)
{
    auto s = Scenarios::operationalPinActiveKey(); // an EC key
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kWrongValue}));
    const auto before = s.card->counters();

    const auto wrongFamily = s.plugin().sign(*s.session, s.key, kDigest, SignMechanism::RSA_PKCS);
    const std::vector<std::uint8_t> shortInput(20, 0x5A);
    const auto wrongLength = s.plugin().sign(*s.session, s.key, shortInput, SignMechanism::ECDSA_SHA256);

    EXPECT_EQ(wrongFamily.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(wrongLength.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(s.card->counters(), before) << "the wrong PIN on deposit was never presented";
}

TEST(ScriptedCardPlugin, WrongDepositedPinSpendsATryAndNothingIsSigned)
{
    auto s = Scenarios::operationalPinActiveKey();
    const int before = s.card->pin(s.pin).retriesLeft;
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kWrongValue}));

    const auto r = s.plugin().sign(*s.session, s.key, kDigest, SignMechanism::ECDSA_SHA256);

    EXPECT_EQ(r.outcome, SignResultOutcome::PinIncorrect);
    EXPECT_TRUE(r.signature.empty());
    EXPECT_EQ(s.card->pin(s.pin).retriesLeft, before - 1);
}

TEST(ScriptedCardPlugin, SignWithNothingDepositedPresentsNoPin)
{
    auto s = Scenarios::operationalPinActiveKey();
    const auto before = s.card->counters();

    const auto r = s.plugin().sign(*s.session, s.key, kDigest, SignMechanism::ECDSA_SHA256);

    EXPECT_EQ(r.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(s.card->counters(), before);
}

TEST(ScriptedCardPlugin, KeyWithoutAPinSignsWithNothingDeposited)
{
    auto s = Scenarios::keyWithoutPin();
    ASSERT_EQ(s.card->key(s.key).record.protection, KeyProtection::None);

    const auto r = s.plugin().sign(*s.session, s.key, kDigest, SignMechanism::ECDSA_SHA256);

    EXPECT_EQ(r.outcome, SignResultOutcome::Ok);
}

// --- the call log ------------------------------------------------------------

TEST(ScriptedCardPlugin, CallLogNamesTheEntryTheIdentityAndTheLengthOfEachValueNeverTheValue)
{
    auto s = Scenarios::transportPinActivatableKeyActive();
    const std::string transport{Scenarios::kTransportValue};
    const std::string fresh{Scenarios::kNewPinValue};

    (void)s.plugin().getPINList(*s.session);
    (void)s.plugin().activateTransportPin(*s.session, s.pin, Secret{transport}, Secret{fresh});
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{fresh}));
    (void)s.plugin().sign(*s.session, s.key, kDigest, SignMechanism::ECDSA_SHA256);

    const auto calls = s.card->log.calls();
    ASSERT_EQ(calls.size(), 4U);
    EXPECT_EQ(calls[0].entry, CardEntry::GetPinList);
    EXPECT_EQ(calls[0].pluginId, s.plugin().pluginId());

    EXPECT_EQ(calls[1].entry, CardEntry::ActivateTransportPin);
    EXPECT_EQ(calls[1].pin, s.pin);
    EXPECT_EQ(calls[1].valueLengths, (std::vector<std::size_t>{transport.size(), fresh.size()}));

    EXPECT_EQ(calls[2].entry, CardEntry::DepositPin);
    EXPECT_EQ(calls[2].pin, s.pin);
    EXPECT_EQ(calls[2].valueLengths, (std::vector<std::size_t>{fresh.size()}));

    EXPECT_EQ(calls[3].entry, CardEntry::Sign);
    EXPECT_EQ(calls[3].key, s.key);
    EXPECT_EQ(calls[3].valueLengths, (std::vector<std::size_t>{kDigest.size()}));

    const std::string text = describe(calls);
    EXPECT_EQ(text.find(transport), std::string::npos);
    EXPECT_EQ(text.find(fresh), std::string::npos);
}

TEST(ScriptedCardPlugin, UnblockIsLoggedWithBothPinIdentitiesAndAZeroLengthForNoNewPin)
{
    auto s = Scenarios::blockedPinHolderRecoveryResetOnly();
    const std::string code{Scenarios::kPukValue};

    (void)s.plugin().unblockPIN(*s.session, s.pin, s.puk, Secret{code}, Secret{});

    const auto calls = s.card->log.calls();
    ASSERT_EQ(calls.size(), 1U);
    EXPECT_EQ(calls[0].entry, CardEntry::UnblockPin);
    EXPECT_EQ(calls[0].pin, s.pin);
    EXPECT_EQ(calls[0].unblockingPin, s.puk);
    EXPECT_EQ(calls[0].valueLengths, (std::vector<std::size_t>{code.size(), 0U}));
}

TEST(ScriptedCardPlugin, CallThatThrowsIsLoggedAndContained)
{
    auto s = Scenarios::operationalPinActiveKey();
    s.plugin().script.throwing.insert(CardEntry::GetPinList);

    EXPECT_TRUE(s.plugin().getPINList(*s.session).empty());
    EXPECT_EQ(s.card->log.count(CardEntry::GetPinList), 1U);
}

// --- deposits ----------------------------------------------------------------

TEST(ScriptedCardPlugin, EmptyDepositErasesThatPinAndNoOther)
{
    auto s = Scenarios::userPinAndSignPinKeys();
    ASSERT_NE(s.pin, s.otherPin);
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kPinValue}));
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.otherPin, Secret{Scenarios::kOtherPinValue}));

    EXPECT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{}));

    EXPECT_FALSE(s.plugin().holdsDeposit(*s.session, s.pin));
    EXPECT_TRUE(s.plugin().holdsDeposit(*s.session, s.otherPin));
    const auto calls = s.card->log.calls();
    ASSERT_EQ(calls.size(), 3U);
    EXPECT_EQ(calls[2].entry, CardEntry::DepositPin);
    EXPECT_EQ(calls[2].pin, s.pin);
    EXPECT_EQ(calls[2].valueLengths, (std::vector<std::size_t>{0U}));
}

TEST(ScriptedCardPlugin, DepositUnderAnotherPinIsNotUsedForTheKey)
{
    auto s = Scenarios::userPinAndSignPinKeys();
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.otherPin, Secret{Scenarios::kPinValue}));
    const auto before = s.card->counters();

    const auto r = s.plugin().sign(*s.session, s.key, kDigest, SignMechanism::ECDSA_SHA256);

    EXPECT_EQ(r.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(s.card->counters(), before);
}

TEST(ScriptedCardPlugin, PluginThatKeepsNoPinsAnswersFalseToAValueAndTrueToAnErase)
{
    auto s = Scenarios::operationalPinActiveKey();
    s.plugin().script.keepsDeposits = false;

    EXPECT_FALSE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kPinValue}));
    EXPECT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{}));
}

// --- a plugin with nothing of its own ---------------------------------------

TEST(BareCardPlugin, EveryOptionalEntryAnswersWithTheDefaultOfTheBaseClass)
{
    LibreSCRS::Agent::Operations::BareCardPlugin plugin{"bare", CardCapabilities::PKI};
    const auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("bare reader");
    const LibreSCRS::Plugin::PinId pin{0x81, LibreSCRS::Plugin::PinScope::Application, {}};
    KeyId key;
    key.bytes.fill(0x11);

    EXPECT_EQ(plugin.capabilities(), CardCapabilities::PKI);
    EXPECT_TRUE(plugin.readCertificates(*session).empty());
    EXPECT_TRUE(plugin.readKeys(*session).empty());
    EXPECT_FALSE(plugin.readKeyUse(*session, key).has_value());
    EXPECT_TRUE(plugin.getPINList(*session).empty());
    EXPECT_EQ(plugin.changePIN(*session, pin, Secret{"1"}, Secret{"2"}).outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(plugin.unblockPIN(*session, pin, pin, Secret{"1"}, Secret{}).outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(plugin.activateTransportPin(*session, pin, Secret{"1"}, Secret{"2"}).outcome,
              PINResultOutcome::Unsupported);
    EXPECT_EQ(plugin.activateSigningKey(*session, key, Secret{"1"}).outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(plugin.sign(*session, key, kDigest, SignMechanism::ECDSA_SHA256).outcome,
              SignResultOutcome::NotImplemented);
    EXPECT_FALSE(plugin.depositPin(*session, pin, Secret{"1"}));
    EXPECT_TRUE(plugin.depositPin(*session, pin, Secret{}));
    EXPECT_EQ(plugin.preReadAuth(*session), PreReadAuthMethod::None);
}

// --- two plugins over one card ----------------------------------------------

TEST(ScriptedCardPlugin, TwoPluginsOfOneCardSeeTheSameCountersAndShareOneOrderedLog)
{
    auto s = Scenarios::twoPluginsOneReadsState();
    ASSERT_EQ(s.plugins.size(), 2U);
    const int before = s.card->pin(s.pin).retriesLeft;

    ASSERT_TRUE(s.plugin(1).depositPin(*s.session, s.pin, Secret{Scenarios::kWrongValue}));
    (void)s.plugin(1).sign(*s.session, s.key, kDigest, SignMechanism::ECDSA_SHA256);
    const auto seenByFirst = s.publishedPin(s.pin, 0);

    ASSERT_TRUE(seenByFirst.has_value());
    EXPECT_EQ(seenByFirst->retriesLeft, before - 1);
    const auto calls = s.card->log.calls();
    ASSERT_EQ(calls.size(), 3U);
    EXPECT_EQ(calls[0].pluginId, s.plugin(1).pluginId());
    EXPECT_EQ(calls[2].pluginId, s.plugin(0).pluginId());
    EXPECT_EQ(s.card->log.count(s.plugin(0).pluginId(), CardEntry::Sign), 0U);
}

TEST(ScriptedCardPlugin, PluginThatDoesNotReadStatePublishesUnknownNotAnotherState)
{
    auto s = Scenarios::twoPluginsOneReadsState();

    const auto reading = s.publishedPin(s.pin, 0);
    const auto blind = s.publishedPin(s.pin, 1);

    ASSERT_TRUE(reading.has_value());
    ASSERT_TRUE(blind.has_value());
    EXPECT_EQ(reading->state, PinState::Operational);
    EXPECT_EQ(blind->state, PinState::Unknown);
}

// --- how a session comes to carry secure messaging ---------------------------

TEST(ScriptedCardPlugin, ChannelFoundBeforeTheFirstCallIsThereBeforeAnyPluginIsAsked)
{
    auto s = Scenarios::secureMessagingAlreadyEstablished();

    EXPECT_TRUE(s.session->carriesSecureMessaging());
    EXPECT_TRUE(s.card->log.calls().empty());
}

struct RaisedChannelCase
{
    const char* name;
    Scenarios::CardScenario (*make)();
    bool announced;
    bool live;
};

void PrintTo(const RaisedChannelCase& c, std::ostream* os)
{
    *os << c.name;
}

class ScriptedCardPluginRaisedChannel : public ::testing::TestWithParam<RaisedChannelCase>
{};

TEST_P(ScriptedCardPluginRaisedChannel, FirstCertificateReadRaisesTheChannelAndNothingBeforeItDoes)
{
    auto s = GetParam().make();
    ASSERT_FALSE(s.session->carriesSecureMessaging());

    EXPECT_EQ(s.plugin().preReadAuth(*s.session) != PreReadAuthMethod::None, GetParam().announced);
    EXPECT_FALSE(s.session->carriesSecureMessaging()) << "asking for the requirement opens nothing";

    const auto certificates = s.plugin().readCertificates(*s.session);

    EXPECT_FALSE(certificates.empty());
    EXPECT_TRUE(s.session->carriesSecureMessaging());
    EXPECT_EQ(s.session->hasLiveSecureChannel(), GetParam().live);
}

INSTANTIATE_TEST_SUITE_P(
    Variants, ScriptedCardPluginRaisedChannel,
    ::testing::Values(
        RaisedChannelCase{"LiveAnnounced", &Scenarios::firstReadRaisesLiveChannelAnnounced, true, true},
        RaisedChannelCase{"LiveUnannounced", &Scenarios::firstReadRaisesLiveChannelUnannounced, false, true},
        RaisedChannelCase{"FailedAnnounced", &Scenarios::firstReadRaisesFailedChannelAnnounced, true, false},
        RaisedChannelCase{"FailedUnannounced", &Scenarios::firstReadRaisesFailedChannelUnannounced, false, false}),
    [](const ::testing::TestParamInfo<RaisedChannelCase>& info) { return std::string{info.param.name}; });

// The base class drops a failed channel at the start of every call of a plugin
// whose activation profile is plain. A host that asks the session only later
// no longer sees that the card expected secure messaging.
TEST(ScriptedCardPlugin, FailedChannelIsSeenRightAfterTheReadThatLeftItAndGoneAfterTheNextCall)
{
    auto s = Scenarios::firstReadRaisesFailedChannelUnannounced();

    (void)s.plugin().readCertificates(*s.session);
    EXPECT_TRUE(s.session->carriesSecureMessaging());

    (void)s.plugin().readKeys(*s.session);
    EXPECT_FALSE(s.session->carriesSecureMessaging());
}

TEST(ScriptedCardPlugin, LiveChannelStaysThroughTheCallsThatFollow)
{
    auto s = Scenarios::firstReadRaisesLiveChannelUnannounced();

    (void)s.plugin().readCertificates(*s.session);
    (void)s.plugin().readKeys(*s.session);
    (void)s.plugin(1).readCertificates(*s.session);

    EXPECT_TRUE(s.session->hasLiveSecureChannel());
}

TEST(ScriptedCardPlugin, CardThatAsksForAChannelButWhoseFirstCandidateCannotReadCertificatesRaisesNone)
{
    auto s = Scenarios::channelRequiredFirstCandidateWithoutCertificates();

    EXPECT_FALSE(LibreSCRS::Plugin::hasCapability(s.plugin(0).capabilities(), CardCapabilities::PKI));
    EXPECT_TRUE(LibreSCRS::Plugin::hasCapability(s.plugin(0).capabilities(), CardCapabilities::PinManagement));
    EXPECT_NE(s.plugin(0).preReadAuth(*s.session), PreReadAuthMethod::None);
    (void)s.plugin(0).getPINList(*s.session);
    (void)s.plugin(1).readCertificates(*s.session);
    EXPECT_FALSE(s.session->carriesSecureMessaging());
}

TEST(ScriptedCardPlugin, CardThatAsksForAChannelButWhoseFirstReadFailsRaisesNoneAndReadsNothing)
{
    auto s = Scenarios::channelRequiredFirstReadFailsBeforeChannel();

    EXPECT_TRUE(LibreSCRS::Plugin::hasCapability(s.plugin(0).capabilities(), CardCapabilities::PKI));
    EXPECT_NE(s.plugin(0).preReadAuth(*s.session), PreReadAuthMethod::None);
    EXPECT_TRUE(s.plugin(0).readCertificates(*s.session).empty());
    EXPECT_FALSE(s.session->carriesSecureMessaging());
}

TEST(ScriptedCardPlugin, FirstCandidateRaisesTheChannelAndSeesNothingTheSecondHasTheData)
{
    auto s = Scenarios::emptyFirstViewUnderSecureMessaging();

    EXPECT_TRUE(s.plugin(0).readCertificates(*s.session).empty());
    EXPECT_TRUE(s.session->carriesSecureMessaging());
    EXPECT_FALSE(s.plugin(1).readCertificates(*s.session).empty());
}

TEST(ScriptedCardPlugin, OnlyTheCandidateThatHandlesNeitherKeysNorPinsAsksForAnAccessNumber)
{
    auto s = Scenarios::hybridCardOnContactReader();
    ASSERT_EQ(s.plugins.size(), 3U);

    std::size_t asking = 0;
    for (std::size_t i = 0; i < s.plugins.size(); ++i) {
        const auto caps = s.plugin(i).capabilities();
        const bool inKeyOrPinSet = LibreSCRS::Plugin::hasCapability(caps, CardCapabilities::PKI) ||
                                   LibreSCRS::Plugin::hasCapability(caps, CardCapabilities::PinManagement);
        const bool asks = s.plugin(i).preReadAuth(*s.session) != PreReadAuthMethod::None;
        EXPECT_NE(asks, inKeyOrPinSet) << s.plugin(i).pluginId();
        asking += asks ? 1U : 0U;
        (void)s.plugin(i).readCertificates(*s.session);
    }
    EXPECT_EQ(asking, 1U);
    EXPECT_EQ(s.plugin(0).preReadAuth(*s.session), PreReadAuthMethod::Can);
    EXPECT_FALSE(s.session->carriesSecureMessaging());
    EXPECT_EQ(s.plugin(0).preReadAuthQueries(), 2U) << "queries are counted apart from card calls";
    EXPECT_EQ(s.card->log.calls(s.plugin(0).pluginId()).size(), 1U);
}

TEST(ScriptedCardPlugin, StateIsReadOverALiveChannelAsWithoutOne)
{
    auto s = Scenarios::transportPinKeyPendingActivatable();
    const auto pinBefore = s.publishedPin(s.pin);
    const auto keyBefore = s.publishedKey(s.key);
    LibreSCRS::SmartCard::Testing::installStandInChannel(
        *s.session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);

    ASSERT_TRUE(pinBefore.has_value());
    ASSERT_TRUE(keyBefore.has_value());
    EXPECT_EQ(pinBefore->state, PinState::Transport);
    EXPECT_TRUE(keyBefore->activationPending);
    EXPECT_EQ(s.publishedPin(s.pin), pinBefore);
    EXPECT_EQ(s.publishedKey(s.key), keyBefore);
}

TEST(ScriptedCardPlugin, PluginReadsStateOnceAFailedUnannouncedChannelIsDropped)
{
    auto s = Scenarios::firstReadRaisesFailedChannelUnannounced();

    (void)s.plugin().readCertificates(*s.session);
    ASSERT_TRUE(s.session->carriesSecureMessaging());
    const auto after = s.publishedPin(s.pin); // the call itself drops the failed channel first

    ASSERT_TRUE(after.has_value());
    EXPECT_FALSE(s.session->carriesSecureMessaging());
    EXPECT_EQ(after->state, PinState::Operational);
}

// --- answers a state cannot produce -----------------------------------------

TEST(ScriptedCardPlugin, ScriptedAnswerIsGivenInsteadOfAskingTheCardAndTheOtherPluginStillCarriesTheStepOut)
{
    auto s = Scenarios::decidingPluginAnswersUnsupported();
    const auto before = s.card->counters();

    const auto refused = s.plugin(0).activateTransportPin(*s.session, s.pin, Secret{Scenarios::kTransportValue},
                                                          Secret{Scenarios::kNewPinValue});

    EXPECT_EQ(refused.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(s.card->counters(), before);
    const auto offered = s.publishedPin(s.pin, 0);
    ASSERT_TRUE(offered.has_value());
    EXPECT_TRUE(offered->activatable) << "the record still offers the step the plugin refused";

    const auto done = s.plugin(1).activateTransportPin(*s.session, s.pin, Secret{Scenarios::kTransportValue},
                                                       Secret{Scenarios::kNewPinValue});
    EXPECT_EQ(done.outcome, PINResultOutcome::Ok);
}

TEST(ScriptedCardPlugin, ResetTheCardRefusesAfterAcceptingTheCodeIsNoVerdictAndStillSpendsAUse)
{
    auto s = Scenarios::blockedPinHolderRecoveryResetOnly();
    s.card->resetFailsAfterAcceptedCode = true;
    const auto usesBefore = s.card->pin(s.puk).usesLeft;
    ASSERT_TRUE(usesBefore.has_value());

    const auto r = s.plugin().unblockPIN(*s.session, s.pin, s.puk, Secret{Scenarios::kPukValue}, Secret{});

    EXPECT_EQ(r.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(r.retriesLeft.has_value());
    EXPECT_EQ(s.card->pin(s.puk).usesLeft, *usesBefore - 1);
    EXPECT_EQ(s.card->pin(s.pin).state(), PinState::Blocked);
}

TEST(ScriptedCardPlugin, PluginThatReportsTheMismatchItselfReturnsNoSignature)
{
    auto s = Scenarios::pluginReportsKeyMismatch();
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kPinValue}));

    const auto r = s.plugin().sign(*s.session, s.key, kDigest, SignMechanism::ECDSA_SHA256);

    EXPECT_EQ(r.outcome, SignResultOutcome::KeyMismatch);
    EXPECT_TRUE(r.signature.empty());
}

// --- operations that return a secret ----------------------------------------

TEST(ScriptedCardPlugin, RsaKeyDeciphersWhatWasEncryptedToItsPublishedPublicKey)
{
    auto s = Scenarios::operationalPinActiveRsaKey();
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kPinValue}));
    const std::vector<std::uint8_t> message{'s', 'e', 's', 's', 'i', 'o', 'n'};
    const auto& spki = s.card->key(s.key).record.publicKey;
    const unsigned char* cursor = spki.data();
    EVP_PKEY* pub = d2i_PUBKEY(nullptr, &cursor, static_cast<long>(spki.size()));
    ASSERT_NE(pub, nullptr);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pub, nullptr);
    ASSERT_NE(ctx, nullptr);
    std::vector<std::uint8_t> block(256);
    std::size_t length = block.size();
    ASSERT_GT(EVP_PKEY_encrypt_init(ctx), 0);
    ASSERT_GT(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING), 0);
    ASSERT_GT(EVP_PKEY_encrypt(ctx, block.data(), &length, message.data(), message.size()), 0);
    block.resize(length);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pub);

    const auto r = s.plugin().decipher(*s.session, s.key, block, DecipherMechanism::RSA_PKCS1_V15);

    ASSERT_EQ(r.outcome, DecipherResultOutcome::Ok);
    EXPECT_EQ(r.plaintext, message);
}

TEST(ScriptedCardPlugin, EcKeyAgreesOnTheSecretTheOtherPartyDerives)
{
    auto s = Scenarios::operationalPinActiveKey();
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kPinValue}));
    EVP_PKEY* peer = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    ASSERT_NE(peer, nullptr);
    unsigned char* point = nullptr;
    const std::size_t pointLength = EVP_PKEY_get1_encoded_public_key(peer, &point);
    ASSERT_EQ(pointLength, 65U);
    const std::vector<std::uint8_t> peerPoint(point, point + pointLength);
    OPENSSL_free(point);
    // What the other party derives with the card key's published public key.
    const auto& spki = s.card->key(s.key).record.publicKey;
    const unsigned char* cursor = spki.data();
    EVP_PKEY* cardPublic = d2i_PUBKEY(nullptr, &cursor, static_cast<long>(spki.size()));
    ASSERT_NE(cardPublic, nullptr);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(peer, nullptr);
    ASSERT_NE(ctx, nullptr);
    std::vector<std::uint8_t> expected(32);
    std::size_t length = expected.size();
    ASSERT_GT(EVP_PKEY_derive_init(ctx), 0);
    ASSERT_GT(EVP_PKEY_derive_set_peer(ctx, cardPublic), 0);
    ASSERT_GT(EVP_PKEY_derive(ctx, expected.data(), &length), 0);
    expected.resize(length);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(cardPublic);
    EVP_PKEY_free(peer);

    const auto r = s.plugin().decipher(*s.session, s.key, peerPoint, DecipherMechanism::ECDH_RAW);

    ASSERT_EQ(r.outcome, DecipherResultOutcome::Ok);
    EXPECT_EQ(r.plaintext, expected);
}

TEST(ScriptedCardPlugin, DecipherWithAKeyThatDoesNotDecipherIsRefusedBeforeThePinIsPresented)
{
    auto s = Scenarios::operationalPinActiveKey(); // an EC key: it agrees on keys, it does not decipher
    ASSERT_TRUE(s.plugin().depositPin(*s.session, s.pin, Secret{Scenarios::kWrongValue}));
    const auto before = s.card->counters();

    const auto r = s.plugin().decipher(*s.session, s.key, kDigest, DecipherMechanism::RSA_PKCS1_V15);

    EXPECT_EQ(r.outcome, DecipherResultOutcome::PluginError);
    EXPECT_EQ(s.card->counters(), before);
}

// --- one key and its PIN ----------------------------------------------------------

TEST(ScriptedCardPlugin, OneKeyIsReadOnlyOnceTheKeysOfTheSessionWereListed)
{
    auto s = Scenarios::operationalPinActiveKey();
    EXPECT_FALSE(s.plugin().readKeyUse(*s.session, s.key).has_value());

    (void)s.plugin().readCertificates(*s.session);
    const auto use = s.plugin().readKeyUse(*s.session, s.key);

    ASSERT_TRUE(use.has_value());
    EXPECT_EQ(use->key, s.publishedKey(s.key));
    ASSERT_TRUE(use->pin.has_value());
    const auto listed = s.publishedPin(s.pin);
    ASSERT_TRUE(listed.has_value());
    EXPECT_EQ(use->pin->id, listed->id);
    EXPECT_EQ(use->pin->state, listed->state);
    EXPECT_EQ(use->pin->retriesLeft, listed->retriesLeft);
    EXPECT_EQ(use->pin->protects, listed->protects);
    EXPECT_FALSE(use->pin->canChange) << "a field the read does not answer for stays at its default";
    EXPECT_FALSE(use->pin->unblockable);
}

TEST(ScriptedCardPlugin, OneKeyReadAnswersForABlockedAndATransportPinAndNotForWhatItDidNotRead)
{
    const std::pair<Scenarios::CardScenario (*)(), std::optional<PinState>> cases[] = {
        {&Scenarios::blockedPinNoRecovery, PinState::Blocked},
        {&Scenarios::transportPinNotActivatable, PinState::Transport},
        {&Scenarios::pinStateUnread, std::nullopt},
        {&Scenarios::operationalPinKeyPendingActivatable, std::nullopt},
        {&Scenarios::keyWithUnknownProtection, std::nullopt},
    };
    for (const auto& [make, state] : cases) {
        auto s = make();
        (void)s.plugin().readKeys(*s.session);
        const auto use = s.plugin().readKeyUse(*s.session, s.key);
        ASSERT_EQ(use.has_value(), state.has_value());
        if (use) {
            EXPECT_EQ(use->pin->state, *state);
        }
    }
}

// --- every scenario is a card a plugin could publish -------------------------

class ScriptedCardScenario : public ::testing::TestWithParam<Scenarios::NamedScenario>
{};

TEST_P(ScriptedCardScenario, PublishesRecordsThatKeepThePluginContract)
{
    auto s = GetParam().make();
    ASSERT_FALSE(s.plugins.empty());
    ASSERT_NE(s.session, nullptr);

    for (std::size_t i = 0; i < s.plugins.size(); ++i) {
        SCOPED_TRACE(s.plugin(i).pluginId());
        const auto certificates = s.plugin(i).readCertificates(*s.session);
        const auto keys = s.plugin(i).readKeys(*s.session);
        const auto pins = s.plugin(i).getPINList(*s.session);

        std::set<KeyId> keyIds;
        for (const auto& key : keys) {
            EXPECT_TRUE(keyIds.insert(key.id).second) << "no two keys carry one identity";
            const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(key.publicKey);
            ASSERT_TRUE(canonical.has_value());
            EXPECT_EQ(canonical->id, key.id) << "the identity is the digest of the canonical public key";
            EXPECT_EQ(key.pin.has_value(), key.protection == KeyProtection::Pin);
        }
        for (const auto& certificate : certificates) {
            EXPECT_EQ(certificate.key.has_value(), LibreSCRS::Plugin::offersKey(certificate.pairing));
            EXPECT_TRUE(LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(certificate.derBytes).has_value());
            if (certificate.key) {
                EXPECT_TRUE(keyIds.contains(*certificate.key)) << "an offered key is one the plugin describes";
            }
        }
        for (const auto& pin : pins) {
            EXPECT_EQ(pin.unblockedBy.has_value(), pin.unblockable);
            if (!pin.unblockable) {
                EXPECT_EQ(pin.unblockStyle, LibreSCRS::Plugin::UnblockStyle::Unknown);
            }
            if (pin.activatable) {
                EXPECT_EQ(pin.state, PinState::Transport);
            }
            std::vector<KeyId> expected;
            for (const auto& key : keys) {
                if (key.pin == pin.id) {
                    expected.push_back(key.id);
                }
            }
            EXPECT_EQ(pin.protects, expected);
        }
    }
}

TEST_P(ScriptedCardScenario, ReadingTheCardSpendsNothing)
{
    auto s = GetParam().make();
    const auto before = s.card->counters();

    for (std::size_t i = 0; i < s.plugins.size(); ++i) {
        (void)s.plugin(i).readCertificates(*s.session);
        (void)s.plugin(i).readKeys(*s.session);
        (void)s.plugin(i).readKeyUse(*s.session, s.key);
        (void)s.plugin(i).getPINList(*s.session);
    }

    EXPECT_EQ(s.card->counters(), before);
}

INSTANTIATE_TEST_SUITE_P(All, ScriptedCardScenario, ::testing::ValuesIn(Scenarios::all()),
                         [](const ::testing::TestParamInfo<Scenarios::NamedScenario>& info) {
                             return std::string{info.param.name};
                         });

TEST(ScriptedCardScenarios, EveryScenarioHasItsOwnName)
{
    std::set<std::string> names;
    for (const auto& scenario : Scenarios::all()) {
        EXPECT_TRUE(names.insert(std::string{scenario.name}).second) << scenario.name;
    }
    EXPECT_GE(names.size(), 40U);
}

} // namespace
