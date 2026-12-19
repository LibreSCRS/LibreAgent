// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The one resolution of a card: which plugin decides for a certificate, a key
// or a PIN, when two plugins agree, what is offered, and what is sent to a
// card that runs under secure messaging. Every case reads a card of the shared
// table of card states and asserts on the answer and on the card's call log.
#include "operations/CardView.h"

#include "fakes/CardScenarios.h"
#include "fakes/ScriptedCardPlugin.h"
#include "util/Sha256Hex.h"

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <ostream>
#include <string>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
namespace Scenarios = LibreSCRS::Agent::Operations::CardScenarios;
using LibreSCRS::Plugin::CertificateData;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::Pairing;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;
using Scenarios::CardScenario;

namespace {

constexpr const char* kFirst = "scripted-first";
constexpr const char* kSecond = "scripted-second";

std::shared_ptr<const CardView> readCard(const CardScenario& s, CardViewPurpose purpose = CardViewPurpose::KeyUse)
{
    return resolveCardView(*s.session, s.candidates(), purpose, LibreSCRS::CancelToken{});
}

std::string idOf(const std::vector<std::uint8_t>& der)
{
    return sha256Hex(der);
}

// The same card with its plugins in the opposite priority order.
CardScenario reversed(CardScenario s)
{
    std::ranges::reverse(s.plugins);
    return s;
}

std::vector<CardEntry> entriesOf(const CardScenario& s, std::string_view pluginId)
{
    std::vector<CardEntry> out;
    for (const auto& call : s.card->log.calls(pluginId)) {
        out.push_back(call.entry);
    }
    return out;
}

const ListedCertificate* listed(const CardView& view, const std::vector<std::uint8_t>& der)
{
    const auto it = std::ranges::find_if(view.certificates(),
                                         [&](const ListedCertificate& c) { return c.certificate.derBytes == der; });
    return it == view.certificates().end() ? nullptr : &*it;
}

const ListedKey* listed(const CardView& view, const LibreSCRS::Plugin::KeyId& key)
{
    const auto it = std::ranges::find_if(view.keys(), [&](const ListedKey& k) { return k.record.id == key; });
    return it == view.keys().end() ? nullptr : &*it;
}

const PinStatusEntry* listed(const CardView& view, const LibreSCRS::Plugin::PinId& pin)
{
    const auto it = std::ranges::find_if(view.pins(), [&](const PinStatusEntry& e) { return e.id == pin; });
    return it == view.pins().end() ? nullptr : &*it;
}

const std::vector<CardEntry> kKeyUseUnderSecureMessaging{CardEntry::ReadCertificates, CardEntry::ReadKeys};

} // namespace

// --- when two plugins agree ---------------------------------------------------

TEST(CardView, OneViewKnowsStateOtherUnknownIsNotAmbiguous)
{
    for (const bool swapped : {false, true}) {
        SCOPED_TRACE(swapped);
        const auto s = swapped ? reversed(Scenarios::twoPluginsOneReadsState()) : Scenarios::twoPluginsOneReadsState();
        const auto view = readCard(s);

        const auto key = view->resolveByCert(idOf(s.certificate));
        ASSERT_TRUE(key.has_value());
        EXPECT_EQ(key->record.id, s.key);
        const auto pin = view->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->record.state, PinState::Operational) << "what one plugin did not read does not undo the state";
    }
}

TEST(CardView, TwoKnownPinStatesDisagreeIsKeyAmbiguous)
{
    const auto s = Scenarios::twoPluginsDisagreeOnPinState();
    const auto view = readCard(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_FALSE(key.has_value());
    EXPECT_EQ(key.error(), KeyRefusal::Ambiguous);
    const auto pin = view->pin(s.pin);
    ASSERT_FALSE(pin.has_value());
    EXPECT_EQ(pin.error(), PinRefusal::Disagreed);
    const PinStatusEntry* entry = listed(*view, s.pin);
    ASSERT_NE(entry, nullptr) << "the PIN is still listed";
    EXPECT_FALSE(entry->canChange);
    EXPECT_FALSE(entry->unblockable);
    EXPECT_FALSE(entry->unblockedBy.has_value());
    EXPECT_FALSE(entry->activatable);
}

// A PIN that one plugin lists twice is offered for no change, unblock or
// activation, whichever plugin's list of PINs is published: a mutation of it
// is refused (the PIN resolves to ListedTwice), and the list says the same.
// Here the published list is the first plugin's, which names the PIN once.
TEST(CardView, PinListedTwiceByAnotherViewIsOfferedForNoMutation)
{
    CardScenario s = Scenarios::Detail::twoPluginCard();
    s.plugin(1).script.pinView = [puk = s.puk, to = s.pin](PinStatusEntry& pin) {
        if (pin.id == puk) {
            pin.id = to;
        }
        return true;
    };
    Scenarios::Detail::putInTransport(s, /*activatable=*/true);
    for (const auto purpose : {CardViewPurpose::PinManagement, CardViewPurpose::KeyUse}) {
        SCOPED_TRACE(static_cast<int>(purpose));
        const auto view = readCard(s, purpose);

        const auto pin = view->pin(s.pin);
        ASSERT_FALSE(pin.has_value());
        EXPECT_EQ(pin.error(), PinRefusal::ListedTwice);
        const PinStatusEntry* entry = listed(*view, s.pin);
        ASSERT_NE(entry, nullptr) << "the PIN is still listed";
        EXPECT_FALSE(entry->canChange);
        EXPECT_FALSE(entry->unblockable);
        EXPECT_FALSE(entry->unblockedBy.has_value());
        EXPECT_FALSE(entry->activatable);
    }
}

TEST(CardView, SamePinAsDfAndApplicationIsKeyAmbiguous)
{
    const auto s = Scenarios::twoPluginsDisagreeOnPinScope();
    const auto view = readCard(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_FALSE(key.has_value());
    EXPECT_EQ(key.error(), KeyRefusal::Ambiguous);
    const ListedCertificate* cert = listed(*view, s.certificate);
    ASSERT_NE(cert, nullptr);
    EXPECT_FALSE(cert->key.has_value());
}

TEST(CardView, ViewWithoutAuthoritativeReadNeitherOffersUnblockNorIsAmbiguous)
{
    for (const bool swapped : {false, true}) {
        SCOPED_TRACE(swapped);
        const auto s = swapped ? reversed(Scenarios::twoPluginsOneWithoutRecoveryKnowledge())
                               : Scenarios::twoPluginsOneWithoutRecoveryKnowledge();
        const auto view = readCard(s);

        EXPECT_TRUE(view->resolveByCert(idOf(s.certificate)).has_value());
        const auto pin = view->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->plugin->pluginId(), kFirst) << "the plugin that knows how the PIN is recovered decides";
        EXPECT_EQ(pin->record.recovery, PinRecovery::HolderViaPuk);
        EXPECT_TRUE(pin->record.unblockable);
        EXPECT_EQ(pin->record.unblockedBy, s.puk);
    }
}

namespace {

// A field of a record that says nothing about the state of the PIN or the
// key: the second plugin publishes another value for it.
struct NonStateField
{
    const char* name;
    std::function<void(PinStatusEntry&)> pin;
    std::function<void(KeyData&)> key;
    std::function<void(CertificateData&)> certificate;
};

void PrintTo(const NonStateField& field, std::ostream* os)
{
    *os << field.name;
}

std::vector<NonStateField> nonStateFields()
{
    using LibreSCRS::Plugin::PinId;
    using LibreSCRS::Plugin::PinKind;
    using LibreSCRS::Plugin::PinScope;
    using LibreSCRS::Plugin::UnblockStyle;
    const auto pin = [](const char* name, std::function<void(PinStatusEntry&)> edit) {
        return NonStateField{name, std::move(edit), {}, {}};
    };
    const auto key = [](const char* name, std::function<void(KeyData&)> edit) {
        return NonStateField{name, {}, std::move(edit), {}};
    };
    return {
        pin("pinKind", [](PinStatusEntry& e) { e.kind = PinKind::UserPin; }),
        pin("pinLabel", [](PinStatusEntry& e) { e.label = "another label"; }),
        pin("minLength", [](PinStatusEntry& e) { e.minLength = 4; }),
        pin("maxLength", [](PinStatusEntry& e) { e.maxLength = 10; }),
        pin("retriesLeft", [](PinStatusEntry& e) { e.retriesLeft = 1; }),
        pin("retriesMax", [](PinStatusEntry& e) { e.retriesMax = 9; }),
        pin("usesLeft", [](PinStatusEntry& e) { e.usesLeft = 2; }),
        pin("usesMax", [](PinStatusEntry& e) { e.usesMax = 7; }),
        pin("unblocksLeft", [](PinStatusEntry& e) { e.unblocksLeft = 1; }),
        pin("canChange", [](PinStatusEntry& e) { e.canChange = !e.canChange; }),
        pin("pinActivatable", [](PinStatusEntry& e) { e.activatable = !e.activatable; }),
        pin("unblockable",
            [](PinStatusEntry& e) {
                e.unblockable = false;
                e.unblockedBy.reset();
                e.unblockStyle = UnblockStyle::Unknown;
            }),
        pin("unblockedBy",
            [](PinStatusEntry& e) {
                if (e.unblockable) {
                    e.unblockedBy = PinId{0x7f, PinScope::Global, {}};
                }
            }),
        pin("unblockStyle",
            [](PinStatusEntry& e) {
                if (e.unblockable) {
                    e.unblockStyle = UnblockStyle::SetsNewPin;
                }
            }),
        pin("blockedGuidance",
            [](PinStatusEntry& e) { e.blockedGuidance = Scenarios::Detail::guidance("other.key", "Other guidance."); }),
        pin("probeSafe", [](PinStatusEntry& e) { e.probeSafe = !e.probeSafe; }),
        key("canSign", [](KeyData& k) { k.canSign = !k.canSign; }),
        key("canDecipher", [](KeyData& k) { k.canDecipher = !k.canDecipher; }),
        key("canDerive", [](KeyData& k) { k.canDerive = !k.canDerive; }),
        key("canSignPss", [](KeyData& k) { k.canSignPss = !k.canSignPss; }),
        key("alwaysAuthenticate", [](KeyData& k) { k.alwaysAuthenticate = !k.alwaysAuthenticate; }),
        key("cardId", [](KeyData& k) { k.cardId = {0x55, 0x66}; }),
        key("keyInfo", [](KeyData& k) { k.keyInfo.bitLength += 1; }),
        key("keyLabel", [](KeyData& k) { k.label = "another label"; }),
        key("keyActivatable", [](KeyData& k) { k.activatable = !k.activatable; }),
        key("activationGuidance",
            [](KeyData& k) { k.activationGuidance = Scenarios::Detail::guidance("other.key", "Other guidance."); }),
        NonStateField{
            "pairingProvenAgainstCardDeclared", {}, {}, [](CertificateData& c) { c.pairing = Pairing::CardDeclared; }},
    };
}

class CardViewNonStateField : public ::testing::TestWithParam<NonStateField>
{};

} // namespace

TEST_P(CardViewNonStateField, NonStateFieldsNeverCauseAmbiguity)
{
    const NonStateField& field = GetParam();
    auto s = Scenarios::twoPluginsAgree();
    if (field.pin) {
        s.plugin(1).script.pinView = [edit = field.pin](PinStatusEntry& e) {
            edit(e);
            return true;
        };
    }
    if (field.key) {
        s.plugin(1).script.keyView = [edit = field.key](KeyData& k) {
            edit(k);
            return true;
        };
    }
    if (field.certificate) {
        s.plugin(1).script.certificateView = [edit = field.certificate](CertificateData& c) {
            edit(c);
            return true;
        };
    }
    const auto view = readCard(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value()) << "a field that is no state is never a disagreement";
    EXPECT_EQ(key->plugin->pluginId(), kFirst);
    EXPECT_EQ(key->record, s.publishedKey(s.key, 0)) << "the record is the deciding plugin's, whole";
    EXPECT_EQ(key->certificate.pairing, Pairing::Proven);
    for (const auto& id : {s.pin, s.puk}) {
        const auto pin = view->pin(id);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->plugin->pluginId(), kFirst);
        EXPECT_EQ(pin->record, s.publishedPin(id, 0)) << "the record is the deciding plugin's, whole";
    }
}

INSTANTIATE_TEST_SUITE_P(EveryField, CardViewNonStateField, ::testing::ValuesIn(nonStateFields()),
                         [](const ::testing::TestParamInfo<NonStateField>& info) {
                             return std::string{info.param.name};
                         });

// --- one certificate, two verdicts ------------------------------------------------

namespace {

struct PairingDisagreement
{
    const char* name;
    CardScenario (*make)();
    // The certificate the two plugins pair differently, and a key no other
    // certificate names.
    std::vector<std::uint8_t> CardScenario::* certificate;
    LibreSCRS::Plugin::KeyId CardScenario::* keyOnlyItNames;
};

void PrintTo(const PairingDisagreement& d, std::ostream* os)
{
    *os << d.name;
}

const std::vector<PairingDisagreement> kPairingDisagreements{
    {"ProvenAgainstKeyMismatch", &Scenarios::twoPluginsPairCertificateAsProvenAndMismatched, &CardScenario::certificate,
     &CardScenario::key},
    {"ProvenAgainstNoKey", &Scenarios::twoPluginsPairCertificateAsProvenAndUnpaired, &CardScenario::certificate,
     &CardScenario::key},
    {"CardDeclaredOneKeyAgainstProvenAnother", &Scenarios::twoPluginsPairCertificateWithDifferentKeys,
     &CardScenario::otherCertificate, &CardScenario::otherKey},
};

class CardViewPairingDisagreement : public ::testing::TestWithParam<PairingDisagreement>
{
protected:
    static void expectNotOffered(const CardScenario& s)
    {
        const auto& der = s.*GetParam().certificate;
        const auto view = readCard(s);

        const auto key = view->resolveByCert(idOf(der));
        ASSERT_FALSE(key.has_value());
        EXPECT_EQ(key.error(), KeyRefusal::Ambiguous);
        const ListedCertificate* cert = listed(*view, der);
        ASSERT_NE(cert, nullptr) << "the certificate is still listed";
        EXPECT_FALSE(cert->key.has_value()) << "and carries no key";
        const auto byKey = view->resolveByKey(s.*GetParam().keyOnlyItNames);
        ASSERT_FALSE(byKey.has_value()) << "a key only that certificate named is not offered";
        EXPECT_EQ(byKey.error(), KeyRefusal::NotFound);
    }
};

} // namespace

TEST_P(CardViewPairingDisagreement, CertificatePairedDifferentlyByTwoViewsIsNotOffered)
{
    expectNotOffered(GetParam().make());
}

TEST_P(CardViewPairingDisagreement, MoreFavourableVerdictIsNeverChosen)
{
    // Whichever plugin comes first, the answer is the same: the order never
    // picks the verdict that offers the key.
    expectNotOffered(reversed(GetParam().make()));
}

INSTANTIATE_TEST_SUITE_P(EveryDisagreement, CardViewPairingDisagreement, ::testing::ValuesIn(kPairingDisagreements),
                         [](const ::testing::TestParamInfo<PairingDisagreement>& info) {
                             return std::string{info.param.name};
                         });

TEST(CardView, CertificatePairedDifferentlyLeavesTheOtherCertificateOffered)
{
    const auto s = Scenarios::twoPluginsPairCertificateWithDifferentKeys();
    const auto view = readCard(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->record.id, s.key);
}

TEST(CardView, ProvenAndCardDeclaredForTheSameKeyAgree)
{
    for (const bool swapped : {false, true}) {
        SCOPED_TRACE(swapped);
        const auto s = swapped ? reversed(Scenarios::twoPluginsPairCertificateAsProvenAndCardDeclared())
                               : Scenarios::twoPluginsPairCertificateAsProvenAndCardDeclared();
        const auto view = readCard(s);

        const auto key = view->resolveByCert(idOf(s.certificate));
        ASSERT_TRUE(key.has_value());
        EXPECT_EQ(key->record.id, s.key);
    }
}

TEST(CardView, CertificateNamingTwoKeysInOneViewIsKeyAmbiguous)
{
    const auto s = Scenarios::certificateListedUnderTwoKeys();
    const auto view = readCard(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_FALSE(key.has_value());
    EXPECT_EQ(key.error(), KeyRefusal::Ambiguous);
    for (const auto& cert : view->certificates()) {
        if (cert.certificate.derBytes == s.certificate) {
            EXPECT_FALSE(cert.key.has_value());
        }
    }
}

// --- what is offered --------------------------------------------------------------

TEST(CardView, MismatchedCertificateCarriesNoKeyIdentity)
{
    const auto s = Scenarios::certificateWithMismatchedKey();
    const auto view = readCard(s);

    const ListedCertificate* cert = listed(*view, s.certificate);
    ASSERT_NE(cert, nullptr);
    EXPECT_EQ(cert->certificate.pairing, Pairing::KeyMismatch);
    EXPECT_FALSE(cert->key.has_value());
    const auto byCert = view->resolveByCert(idOf(s.certificate));
    ASSERT_FALSE(byCert.has_value());
    EXPECT_EQ(byCert.error(), KeyRefusal::NotFound);
    const ListedKey* key = listed(*view, s.key);
    ASSERT_NE(key, nullptr) << "the key is described";
    EXPECT_FALSE(key->offered);
    EXPECT_FALSE(view->resolveByKey(s.key).has_value());
}

TEST(CardView, KeyWithoutCertificateIsDescribedNotOffered)
{
    const auto s = Scenarios::keyWithoutCertificate();
    const auto view = readCard(s);

    const ListedKey* bare = listed(*view, s.otherKey);
    ASSERT_NE(bare, nullptr);
    EXPECT_FALSE(bare->offered);
    const auto refused = view->resolveByKey(s.otherKey);
    ASSERT_FALSE(refused.has_value());
    EXPECT_EQ(refused.error(), KeyRefusal::NotFound);
    ASSERT_TRUE(view->describedKey(s.otherKey).has_value());

    const ListedKey* paired = listed(*view, s.key);
    ASSERT_NE(paired, nullptr);
    EXPECT_TRUE(paired->offered);
    EXPECT_TRUE(view->resolveByKey(s.key).has_value());
}

TEST(CardView, UnknownProtectionIsDescribedNotOffered)
{
    const auto s = Scenarios::keyWithUnknownProtection();
    const auto view = readCard(s);

    const ListedKey* key = listed(*view, s.key);
    ASSERT_NE(key, nullptr);
    EXPECT_EQ(key->record.protection, KeyProtection::Unknown);
    EXPECT_FALSE(key->offered);
    const ListedCertificate* cert = listed(*view, s.certificate);
    ASSERT_NE(cert, nullptr);
    EXPECT_FALSE(cert->key.has_value());
    const auto byCert = view->resolveByCert(idOf(s.certificate));
    ASSERT_FALSE(byCert.has_value());
    EXPECT_EQ(byCert.error(), KeyRefusal::NotFound);
    EXPECT_FALSE(view->resolveByKey(s.key).has_value());
}

TEST(CardView, TwoKeysWithTheSameCardIdAreTwoIdentities)
{
    const auto s = Scenarios::twoKeysSharingCardId();
    const auto view = readCard(s);

    const auto first = view->resolveByCert(idOf(s.certificate));
    const auto second = view->resolveByCert(idOf(s.otherCertificate));
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(first->record.id, s.key);
    EXPECT_EQ(second->record.id, s.otherKey);
    EXPECT_EQ(first->record.cardId, second->record.cardId) << "the card's own iD is the same";
    EXPECT_NE(first->record.id, second->record.id);
    EXPECT_EQ(view->resolveByKey(s.otherKey)->certificate.derBytes, s.otherCertificate);
}

TEST(CardView, SameReferenceInTwoDfsIsTwoPinIds)
{
    const auto s = Scenarios::twoPinsSameReferenceInTwoDirectories();
    const auto view = readCard(s);

    ASSERT_EQ(s.pin.reference, s.otherPin.reference);
    EXPECT_NE(listed(*view, s.pin), nullptr);
    EXPECT_NE(listed(*view, s.otherPin), nullptr);
    const auto first = view->resolveByCert(idOf(s.certificate));
    const auto second = view->resolveByCert(idOf(s.otherCertificate));
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(first->record.pin, s.pin);
    EXPECT_EQ(second->record.pin, s.otherPin);
    ASSERT_TRUE(view->pin(s.pin).has_value());
    ASSERT_TRUE(view->pin(s.otherPin).has_value());
    EXPECT_EQ(view->pin(s.pin)->record.protects, std::vector{s.key});
    EXPECT_EQ(view->pin(s.otherPin)->record.protects, std::vector{s.otherKey});
}

TEST(CardView, PinWithoutANameIsNotListedAndItsKeyIsNotOffered)
{
    const auto s = Scenarios::pinInDirectoryWithoutPath();
    const auto view = readCard(s);

    EXPECT_EQ(listed(*view, s.pin), nullptr) << "a PIN nothing can name is not listed";
    EXPECT_NE(listed(*view, s.puk), nullptr) << "the other PINs are";
    const auto pin = view->pin(s.pin);
    ASSERT_FALSE(pin.has_value());
    EXPECT_EQ(pin.error(), PinRefusal::NotFound);

    const ListedKey* key = listed(*view, s.key);
    ASSERT_NE(key, nullptr) << "its key is described";
    EXPECT_EQ(key->record.protection, KeyProtection::Unknown);
    EXPECT_FALSE(key->record.pin.has_value());
    EXPECT_FALSE(key->offered);
    const auto byCert = view->resolveByCert(idOf(s.certificate));
    ASSERT_FALSE(byCert.has_value());
    EXPECT_EQ(byCert.error(), KeyRefusal::NotFound);
}

// --- which plugin decides -----------------------------------------------------------

TEST(CardView, DecidingPluginForPinPrefersKnownStateThenKnownRecovery)
{
    {
        // The first plugin reads no state; the second does.
        const auto s = reversed(Scenarios::twoPluginsOneReadsState());
        ASSERT_EQ(s.plugin(0).pluginId(), kSecond);
        EXPECT_EQ(readCard(s)->pin(s.pin)->plugin->pluginId(), kFirst);
    }
    {
        // Both read the state; only the second knows how the PIN is recovered.
        const auto s = reversed(Scenarios::twoPluginsOneWithoutRecoveryKnowledge());
        EXPECT_EQ(readCard(s)->pin(s.pin)->plugin->pluginId(), kFirst);
    }
    {
        // The first knows the recovery and no state; the second the state and
        // no recovery. The state counts first.
        const auto s = Scenarios::firstPluginReadsNoStateSecondKnowsNoRecovery();
        const auto pin = readCard(s)->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->plugin->pluginId(), kSecond);
        EXPECT_EQ(pin->record.state, PinState::Blocked);
    }
    {
        // Nothing to tell them apart: the first in priority order.
        const auto s = Scenarios::twoPluginsAgree();
        EXPECT_EQ(readCard(s)->pin(s.pin)->plugin->pluginId(), kFirst);
    }
}

TEST(CardView, DecidingPluginForKeyFollowsItsPin)
{
    const auto s = reversed(Scenarios::twoPluginsOneReadsState());
    const auto view = readCard(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kFirst) << "the plugin that knows the state of the key's PIN";
    EXPECT_EQ(key->plugin, view->pin(s.pin)->plugin);
}

TEST(CardView, DecidingPluginForKeyPrefersTheViewThatReportsPendingActivation)
{
    const auto s = Scenarios::keyWithoutPinPendingSecondPluginReadsIt();
    const auto view = readCard(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kSecond);
    EXPECT_TRUE(key->record.activationPending);
}

TEST(CardView, PendingActivationReadByOnePluginIsKeptWhenAnotherDecides)
{
    // The key's PIN decides for the first plugin, which does not read that the
    // key waits for activation; the second does.
    auto s = Scenarios::twoPluginsAgree();
    Scenarios::Detail::keyWaitsForActivation(s, true);
    s.plugin(0).script.keyView = [](KeyData& key) {
        key.activationPending = false;
        return true;
    };
    const auto view = readCard(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kFirst);
    EXPECT_TRUE(key->record.activationPending) << "not read is not 'active'";
}

TEST(CardView, RecordAndActionComeFromTheSamePlugin)
{
    for (const auto& scenario : Scenarios::all()) {
        SCOPED_TRACE(scenario.name);
        const auto s = scenario.make();
        const auto view = readCard(s);

        for (const auto& listedPin : view->pins()) {
            const auto pin = view->pin(listedPin.id);
            if (!pin) {
                continue;
            }
            const auto published = pin->plugin->getPINList(*s.session);
            const auto same = std::ranges::find(published, pin->record.id, &PinStatusEntry::id);
            ASSERT_NE(same, published.end()) << "the plugin that decides lists the PIN";
            if (!view->underSecureMessagingRules()) {
                EXPECT_EQ(pin->record, *same) << "and the record is its own";
            }
            EXPECT_EQ(listedPin, pin->record) << "the list carries the record of the plugin a change goes through";
        }
        for (const auto& cert : view->certificates()) {
            const auto key = view->resolveByCert(idOf(cert.certificate.derBytes));
            if (!key) {
                continue;
            }
            const auto described = key->plugin->readKeys(*s.session);
            const auto same = std::ranges::find(described, key->record.id, &KeyData::id);
            ASSERT_NE(same, described.end()) << "the plugin that decides describes the key";
            KeyData own = *same;
            own.activationPending = key->record.activationPending; // true when any plugin read it so
            EXPECT_EQ(key->record, own) << "and the record is its own";
            ASSERT_TRUE(cert.key.has_value());
            EXPECT_EQ(*cert.key, key->record) << "the list carries the record of the plugin the operation goes through";
        }
    }
}

TEST(CardView, ListSetComesFromFirstNonEmptyCandidate)
{
    {
        const auto s = Scenarios::firstPluginListsNothing();
        const auto view = readCard(s);

        EXPECT_EQ(view->readViews(), (std::vector<ReadView>{{kSecond, 1, 1, 2}}));
        EXPECT_EQ(view->certificates().size(), 1U);
        EXPECT_EQ(view->pins().size(), 2U);
        EXPECT_TRUE(view->resolveByCert(idOf(s.certificate)).has_value());
    }
    {
        const auto s = Scenarios::secondPluginSeesOneMoreCertificate();
        const auto view = readCard(s);

        EXPECT_EQ(view->certificates().size(), 1U) << "the set is the first plugin's";
        EXPECT_EQ(listed(*view, s.otherCertificate), nullptr);
        EXPECT_EQ(listed(*view, s.otherKey), nullptr);
        const auto unlisted = view->resolveByCert(idOf(s.otherCertificate));
        ASSERT_FALSE(unlisted.has_value()) << "what the list does not offer, an operation does not find";
        EXPECT_EQ(unlisted.error(), KeyRefusal::NotFound);
        EXPECT_FALSE(view->resolveByKey(s.otherKey).has_value());
        EXPECT_TRUE(view->resolveByCert(idOf(s.certificate)).has_value());
    }
}

// --- one set of plugins for the list and the operation -----------------------------

TEST(CardView, OneCandidateSetServesListAndOperation)
{
    for (const auto& scenario : Scenarios::all()) {
        SCOPED_TRACE(scenario.name);
        const auto s = scenario.make();
        const auto view = readCard(s);

        for (const auto& cert : view->certificates()) {
            const auto key = view->resolveByCert(idOf(cert.certificate.derBytes));
            EXPECT_EQ(cert.key.has_value(), key.has_value()) << "a certificate is listed with a key exactly when an "
                                                                "operation finds that key";
            if (cert.key && key) {
                EXPECT_EQ(cert.key->id, key->record.id);
            }
        }
        for (const auto& key : view->keys()) {
            EXPECT_EQ(key.offered, view->resolveByKey(key.record.id).has_value());
        }
    }
}

TEST(CardView, PkiOnlyPluginNeverDecidesAPinProtectedKey)
{
    const auto s = Scenarios::firstPluginWithoutPinManagement();
    const auto view = readCard(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kSecond) << "the plugin that can also present the PIN";
}

TEST(CardView, PinListIsReadOnlyFromPinManagementPlugins)
{
    const auto s = Scenarios::firstPluginWithoutPinManagement();
    const auto view = readCard(s);

    EXPECT_EQ(s.card->log.count(kFirst, CardEntry::GetPinList), 0U);
    EXPECT_EQ(s.card->log.count(kSecond, CardEntry::GetPinList), 1U);
    EXPECT_EQ(view->pins().size(), 2U);
    EXPECT_EQ(view->pin(s.pin)->plugin->pluginId(), kSecond);
}

TEST(CardView, CertificatesAndKeysAreReadOnlyFromPluginsThatReadKeys)
{
    auto s = Scenarios::twoPluginsAgree();
    s.plugin(0).script.capabilities = LibreSCRS::Plugin::CardCapabilities::PinManagement;
    const auto view = readCard(s);

    EXPECT_EQ(entriesOf(s, kFirst), std::vector{CardEntry::GetPinList});
    EXPECT_EQ(view->resolveByCert(idOf(s.certificate))->plugin->pluginId(), kSecond);
}

TEST(CardView, KeyWithNoPluginAbleToOperateIsNotSigningCapable)
{
    const auto s = Scenarios::firstPluginWithoutPinManagementSecondWithoutKey();
    const auto view = readCard(s);

    const ListedCertificate* cert = listed(*view, s.certificate);
    ASSERT_NE(cert, nullptr);
    EXPECT_FALSE(cert->key.has_value());
    const ListedKey* key = listed(*view, s.key);
    ASSERT_NE(key, nullptr) << "the key stays described";
    EXPECT_FALSE(key->offered);
    const auto byCert = view->resolveByCert(idOf(s.certificate));
    ASSERT_FALSE(byCert.has_value());
    EXPECT_EQ(byCert.error(), KeyRefusal::NotFound);
}

// --- secure messaging, and what a read costs ---------------------------------------

namespace {

class CardViewUnderSecureMessaging : public ::testing::TestWithParam<Scenarios::NamedScenario>
{};

const std::vector<Scenarios::NamedScenario> kSecureMessagingFromTheFirstPlugin{
    {"secureMessagingAlreadyEstablished", &Scenarios::secureMessagingAlreadyEstablished},
    {"firstReadRaisesLiveChannelAnnounced", &Scenarios::firstReadRaisesLiveChannelAnnounced},
    {"firstReadRaisesLiveChannelUnannounced", &Scenarios::firstReadRaisesLiveChannelUnannounced},
    {"firstReadRaisesFailedChannelAnnounced", &Scenarios::firstReadRaisesFailedChannelAnnounced},
    {"firstReadRaisesFailedChannelUnannounced", &Scenarios::firstReadRaisesFailedChannelUnannounced},
};

} // namespace

TEST_P(CardViewUnderSecureMessaging, UnderSecureMessagingOnlyTheFirstViewWithDataIsRead)
{
    for (const auto purpose : {CardViewPurpose::KeyUse, CardViewPurpose::CertificateListing}) {
        SCOPED_TRACE(static_cast<int>(purpose));
        const auto s = GetParam().make();
        const auto view = readCard(s, purpose);

        EXPECT_TRUE(view->underSecureMessagingRules());
        EXPECT_EQ(entriesOf(s, kFirst), kKeyUseUnderSecureMessaging);
        EXPECT_TRUE(s.card->log.calls(kSecond).empty()) << describe(s.card->log.calls(kSecond));
        EXPECT_EQ(view->readViews(), (std::vector<ReadView>{{kFirst, 1, 1, 0}}));
        const auto key = view->resolveByCert(idOf(s.certificate));
        ASSERT_TRUE(key.has_value()) << "the one view decides";
        EXPECT_EQ(key->plugin->pluginId(), kFirst);
        EXPECT_TRUE(view->pins().empty());
    }
}

TEST_P(CardViewUnderSecureMessaging, ListingPinsUnderSecureMessagingReadsOnlyTheFirstPluginThatHasPins)
{
    const auto s = GetParam().make();
    const auto view = readCard(s, CardViewPurpose::PinManagement);

    EXPECT_TRUE(view->underSecureMessagingRules());
    EXPECT_TRUE(s.card->log.calls(kSecond).empty()) << describe(s.card->log.calls(kSecond));
    const auto first = entriesOf(s, kFirst);
    ASSERT_FALSE(first.empty());
    EXPECT_EQ(first.front(), CardEntry::GetPinList) << "a listing of PINs starts where it started before";
    EXPECT_EQ(first.back(), CardEntry::ReadKeys);
    EXPECT_EQ(s.card->log.count(CardEntry::GetPinList), 1U);
    EXPECT_EQ(s.card->log.count(CardEntry::ReadKeys), 1U);
    EXPECT_EQ(view->pins().size(), 2U);
    EXPECT_EQ(view->pin(s.pin)->plugin->pluginId(), kFirst);
}

INSTANTIATE_TEST_SUITE_P(EveryWay, CardViewUnderSecureMessaging,
                         ::testing::ValuesIn(kSecureMessagingFromTheFirstPlugin),
                         [](const ::testing::TestParamInfo<Scenarios::NamedScenario>& info) {
                             return std::string{info.param.name};
                         });

TEST(CardView, ListingPinsOnACardThatAnnouncesAChannelReadsNoCertificates)
{
    for (const auto make :
         {&Scenarios::secureMessagingAlreadyEstablished, &Scenarios::firstReadRaisesLiveChannelAnnounced,
          &Scenarios::firstReadRaisesFailedChannelAnnounced}) {
        const auto s = make();
        (void)readCard(s, CardViewPurpose::PinManagement);

        EXPECT_EQ(s.card->log.entries(), (std::vector{CardEntry::GetPinList, CardEntry::ReadKeys}));
    }
}

TEST(CardView, SecureMessagingRaisedByTheFirstReadStopsTheResolution)
{
    {
        const auto s = Scenarios::firstReadRaisesLiveChannelUnannounced();
        const auto view = readCard(s);

        EXPECT_EQ(s.card->log.entries(), kKeyUseUnderSecureMessaging) << describe(s.card->log.calls());
        EXPECT_TRUE(view->underSecureMessagingRules());
    }
    {
        // A channel that failed is gone by the next plugin call, and the card
        // still expects secure messaging: the decision was taken when the
        // channel was seen, and it stays.
        const auto s = Scenarios::firstReadRaisesFailedChannelUnannounced();
        const auto view = readCard(s);

        EXPECT_EQ(s.card->log.entries(), kKeyUseUnderSecureMessaging) << describe(s.card->log.calls());
        EXPECT_FALSE(s.session->carriesSecureMessaging()) << "the session no longer shows it";
        EXPECT_TRUE(view->underSecureMessagingRules()) << "the view does";
    }
}

TEST(CardView, PreReadAuthRequirementMeansSecureMessagingFromTheStart)
{
    {
        // The first plugin manages PINs and reads no keys: it gets no call.
        const auto s = Scenarios::channelRequiredFirstCandidateWithoutCertificates();
        const auto view = readCard(s);

        EXPECT_TRUE(s.card->log.calls(kFirst).empty()) << describe(s.card->log.calls(kFirst));
        EXPECT_EQ(entriesOf(s, kSecond), kKeyUseUnderSecureMessaging);
        EXPECT_EQ(s.card->log.count(CardEntry::GetPinList), 0U);
        EXPECT_FALSE(s.session->carriesSecureMessaging()) << "no channel was ever raised";
        EXPECT_TRUE(view->underSecureMessagingRules());
    }
    {
        // The first plugin's read fails before the channel is up.
        const auto s = Scenarios::channelRequiredFirstReadFailsBeforeChannel();
        const auto view = readCard(s);

        EXPECT_EQ(entriesOf(s, kFirst), std::vector{CardEntry::ReadCertificates});
        EXPECT_EQ(entriesOf(s, kSecond), kKeyUseUnderSecureMessaging);
        EXPECT_EQ(s.card->log.count(CardEntry::GetPinList), 0U);
        EXPECT_FALSE(s.session->carriesSecureMessaging()) << "no channel was ever raised";
        EXPECT_TRUE(view->underSecureMessagingRules());
    }
}

TEST(CardView, EmptyFirstViewUnderSecureMessagingIsPassedOverAsToday)
{
    const auto s = Scenarios::emptyFirstViewUnderSecureMessaging();
    const auto view = readCard(s);

    EXPECT_EQ(entriesOf(s, kFirst), std::vector{CardEntry::ReadCertificates});
    EXPECT_EQ(entriesOf(s, kSecond), kKeyUseUnderSecureMessaging);
    EXPECT_EQ(s.card->log.count(CardEntry::GetPinList), 0U);
    EXPECT_TRUE(view->underSecureMessagingRules());
    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kSecond);
}

TEST(CardView, CandidateOutsideTheSetRequiringPaceDoesNotSwitchToSecureMessagingRules)
{
    const auto s = Scenarios::hybridCardOnContactReader();
    ASSERT_EQ(s.plugin(0).pluginId(), "scripted-document");
    const auto view = readCard(s);

    EXPECT_FALSE(view->underSecureMessagingRules());
    EXPECT_EQ(s.plugin(0).preReadAuthQueries(), 0U) << "a plugin that handles no key and no PIN is not asked";
    EXPECT_TRUE(s.card->log.calls("scripted-document").empty());
    EXPECT_EQ(s.card->log.count(kFirst, CardEntry::GetPinList), 1U);
    EXPECT_EQ(s.card->log.count(kSecond, CardEntry::GetPinList), 1U);
    const auto pin = view->pin(s.pin);
    ASSERT_TRUE(pin.has_value());
    EXPECT_EQ(pin->record.state, PinState::Operational) << "the state is read, so a step can be offered";
}

TEST(CardView, CertificateSeenOnlyByTheSecondPluginUnderSecureMessagingIsKeyNotFound)
{
    const auto s = Scenarios::secureMessagingFirstViewLacksTheCertificate();
    const auto view = readCard(s);

    const auto unseen = view->resolveByCert(idOf(s.otherCertificate));
    ASSERT_FALSE(unseen.has_value());
    EXPECT_EQ(unseen.error(), KeyRefusal::NotFound);
    EXPECT_TRUE(s.card->log.calls(kSecond).empty()) << "the second plugin is left alone";
    EXPECT_TRUE(view->resolveByCert(idOf(s.certificate)).has_value());
}

TEST(CardView, CertificatesWithoutABodyArePassedOverUnderSecureMessaging)
{
    // The first plugin lists only a certificate it could not read the body
    // of. That is no certificate: the plugin is passed over with the one call,
    // as an empty one is, and the second plugin's read decides.
    auto s = Scenarios::firstReadRaisesLiveChannelAnnounced();
    s.plugin(0).script.certificateView = [](CertificateData& cert) {
        cert.derBytes.clear();
        return true;
    };
    const auto view = readCard(s);

    EXPECT_EQ(entriesOf(s, kFirst), std::vector{CardEntry::ReadCertificates});
    EXPECT_EQ(entriesOf(s, kSecond), kKeyUseUnderSecureMessaging);
    EXPECT_EQ(s.card->log.count(CardEntry::GetPinList), 0U);
    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kSecond);
}

TEST(CardView, WithoutSecureMessagingEachListIsReadExactlyOncePerCandidate)
{
    for (const auto purpose :
         {CardViewPurpose::KeyUse, CardViewPurpose::CertificateListing, CardViewPurpose::PinManagement}) {
        SCOPED_TRACE(static_cast<int>(purpose));
        const auto s = Scenarios::twoPluginsAgree();
        const auto view = readCard(s, purpose);

        EXPECT_FALSE(view->underSecureMessagingRules());
        for (const char* plugin : {kFirst, kSecond}) {
            SCOPED_TRACE(plugin);
            EXPECT_EQ(s.card->log.count(plugin, CardEntry::ReadCertificates), 1U);
            EXPECT_EQ(s.card->log.count(plugin, CardEntry::ReadKeys), 1U);
            EXPECT_EQ(s.card->log.count(plugin, CardEntry::GetPinList), 1U);
        }
        EXPECT_EQ(s.card->log.calls().size(), 6U) << describe(s.card->log.calls());
        EXPECT_EQ(view->readViews(), (std::vector<ReadView>{{kFirst, 1, 1, 2}, {kSecond, 1, 1, 2}}));
    }
}

// --- a listing of certificates from one plugin --------------------------------------

// The listing takes nothing from the PINs, and one plugin has no second
// reading to agree with or rank against: its PINs are not read.
TEST(CardView, ListingCertificatesOfOneCandidateReadsCertificatesAndKeysOnly)
{
    const auto s = Scenarios::operationalPinActiveKey();
    ASSERT_EQ(s.candidates().size(), 1U);
    const auto view = readCard(s, CardViewPurpose::CertificateListing);

    EXPECT_FALSE(view->underSecureMessagingRules());
    EXPECT_EQ(s.card->log.entries(), (std::vector{CardEntry::ReadCertificates, CardEntry::ReadKeys}))
        << describe(s.card->log.calls());
    EXPECT_EQ(view->readViews(), (std::vector<ReadView>{{kFirst, 1, 1, 0}}));
    const ListedCertificate* cert = listed(*view, s.certificate);
    ASSERT_NE(cert, nullptr);
    ASSERT_TRUE(cert->key.has_value()) << "the certificate is offered with its key";
    EXPECT_EQ(cert->key->id, s.key);
    const ListedKey* key = listed(*view, s.key);
    ASSERT_NE(key, nullptr);
    EXPECT_TRUE(key->offered);
}

// Every card of one plugin: the listing without its PINs is the listing with
// them, certificate by certificate and key by key, and the card is asked the
// same but for the PINs. A card mints its certificates anew each time it is
// made, so both listings are read from the same card; the calls of a full
// read are taken from a second one.
TEST(CardView, ListingCertificatesOfOneCandidateGivesWhatTheFullReadGives)
{
    std::size_t cards = 0;
    std::size_t compared = 0;
    for (const auto& scenario : Scenarios::all()) {
        const auto listing = scenario.make();
        if (listing.candidates().size() != 1) {
            continue;
        }
        SCOPED_TRACE(scenario.name);
        ++cards;
        const auto withoutPins = readCard(listing, CardViewPurpose::CertificateListing);
        const auto listingCalls = listing.card->log.entries();

        const auto full = scenario.make();
        const auto firstFullRead = readCard(full, CardViewPurpose::KeyUse);
        std::vector<CardEntry> expected;
        for (const auto entry : full.card->log.entries()) {
            if (entry != CardEntry::GetPinList) {
                expected.push_back(entry);
            }
        }
        EXPECT_EQ(listingCalls, expected) << describe(listing.card->log.calls());
        EXPECT_EQ(std::ranges::count(listingCalls, CardEntry::GetPinList), 0);
        EXPECT_EQ(withoutPins->underSecureMessagingRules(), firstFullRead->underSecureMessagingRules());
        if (withoutPins->underSecureMessagingRules()) {
            // Neither read lists a PIN under those rules; a second read of the
            // same card would no longer start where the first one did.
            continue;
        }
        ++compared;
        const auto withPins = readCard(listing, CardViewPurpose::KeyUse);
        EXPECT_FALSE(withPins->underSecureMessagingRules());
        EXPECT_EQ(withoutPins->readsKeys(), withPins->readsKeys());

        ASSERT_EQ(withoutPins->certificates().size(), withPins->certificates().size());
        for (std::size_t i = 0; i < withPins->certificates().size(); ++i) {
            const auto& a = withoutPins->certificates()[i];
            const auto& b = withPins->certificates()[i];
            EXPECT_EQ(a.certificate, b.certificate) << i;
            EXPECT_EQ(a.key, b.key) << i;
            const auto id = idOf(b.certificate.derBytes);
            const auto byA = withoutPins->resolveByCert(id);
            const auto byB = withPins->resolveByCert(id);
            ASSERT_EQ(byA.has_value(), byB.has_value()) << i;
            if (byA && byB) {
                EXPECT_EQ(byA->record, byB->record) << i;
                EXPECT_EQ(byA->plugin->pluginId(), byB->plugin->pluginId()) << i;
            } else {
                EXPECT_EQ(byA.error(), byB.error()) << i;
            }
        }
        ASSERT_EQ(withoutPins->keys().size(), withPins->keys().size());
        for (std::size_t i = 0; i < withPins->keys().size(); ++i) {
            const auto& a = withoutPins->keys()[i];
            const auto& b = withPins->keys()[i];
            EXPECT_EQ(a.record, b.record) << i;
            EXPECT_EQ(a.offered, b.offered) << i;
            EXPECT_EQ(a.plugin ? a.plugin->pluginId() : std::string{}, b.plugin ? b.plugin->pluginId() : std::string{})
                << i;
        }
    }
    EXPECT_GE(cards, 20U) << "the table has cards of one plugin";
    EXPECT_GE(compared, 20U) << "most of them without secure messaging";
}

// Two plugins can read the PIN of a key differently, and the PINs decide
// whether the key is offered: they are read.
TEST(CardView, ListingCertificatesOfTwoCandidatesReadsTheirPins)
{
    const auto s = Scenarios::twoPluginsDisagreeOnPinState();
    ASSERT_EQ(s.candidates().size(), 2U);
    const auto view = readCard(s, CardViewPurpose::CertificateListing);

    const std::vector everyList{CardEntry::ReadCertificates, CardEntry::ReadKeys, CardEntry::GetPinList};
    EXPECT_EQ(entriesOf(s, kFirst), everyList);
    EXPECT_EQ(entriesOf(s, kSecond), everyList);
    EXPECT_EQ(s.card->log.calls().size(), 6U) << describe(s.card->log.calls());
    const ListedCertificate* cert = listed(*view, s.certificate);
    ASSERT_NE(cert, nullptr);
    EXPECT_FALSE(cert->key.has_value()) << "two readings of its PIN: the key is not offered";
    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_FALSE(key.has_value());
    EXPECT_EQ(key.error(), KeyRefusal::Ambiguous);
}

// Only the listing of certificates leaves the PINs out: an operation with a
// key and a listing of PINs read every list of the one plugin.
TEST(CardView, EveryOtherReadOfOneCandidateReadsItsPins)
{
    {
        const auto s = Scenarios::operationalPinActiveKey();
        (void)readCard(s, CardViewPurpose::KeyUse);
        EXPECT_EQ(s.card->log.entries(),
                  (std::vector{CardEntry::ReadCertificates, CardEntry::ReadKeys, CardEntry::GetPinList}));
    }
    {
        const auto s = Scenarios::operationalPinActiveKey();
        (void)readCard(s, CardViewPurpose::PinManagement);
        EXPECT_EQ(s.card->log.entries(),
                  (std::vector{CardEntry::GetPinList, CardEntry::ReadCertificates, CardEntry::ReadKeys}));
    }
}

TEST(CardView, ReadingTheCardSpendsNothing)
{
    for (const auto& scenario : Scenarios::all()) {
        SCOPED_TRACE(scenario.name);
        const auto s = scenario.make();
        const auto before = s.card->counters();

        (void)readCard(s);
        (void)readCard(s, CardViewPurpose::CertificateListing);
        (void)readCard(s, CardViewPurpose::PinManagement);

        EXPECT_EQ(s.card->counters(), before);
        for (const auto& call : s.card->log.calls()) {
            EXPECT_TRUE(call.entry == CardEntry::ReadCertificates || call.entry == CardEntry::ReadKeys ||
                        call.entry == CardEntry::GetPinList)
                << describe(call);
        }
    }
}

TEST(CardView, CancelledReadCallsNoPlugin)
{
    const auto s = Scenarios::twoPluginsAgree();
    LibreSCRS::CancelSource source;
    source.requestCancel();

    const auto view = resolveCardView(*s.session, s.candidates(), CardViewPurpose::KeyUse, source.token());

    ASSERT_NE(view, nullptr);
    EXPECT_TRUE(s.card->log.calls().empty());
    EXPECT_TRUE(view->certificates().empty());
}

TEST(CardView, NullCandidateIsPassedOver)
{
    const auto s = Scenarios::operationalPinActiveKey();
    CandidateList candidates{nullptr};
    for (const auto& plugin : s.candidates()) {
        candidates.push_back(plugin);
    }

    const auto view = resolveCardView(*s.session, candidates, CardViewPurpose::KeyUse, LibreSCRS::CancelToken{});

    EXPECT_TRUE(view->resolveByCert(idOf(s.certificate)).has_value());
}
