// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The one resolution of a card: which plugin decides for a certificate, a key
// or a PIN, what the plugin after the card's view adds, what is offered, and
// what is sent to a card that runs under secure messaging. Every case reads a
// card of the shared table of card states and asserts on the answer and on the
// card's call log.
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
#include <expected>
#include <functional>
#include <memory>
#include <ostream>
#include <string>
#include <utility>
#include <variant>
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

// The card's view with what the plugin after it adds for every unblock the
// view has not judged: the view a listing of PINs judges on.
std::shared_ptr<const CardView> judged(const CardScenario& s, CardViewPurpose purpose = CardViewPurpose::KeyUse)
{
    return withSupplements(readCard(s, purpose), *s.session, LibreSCRS::CancelToken{});
}

// The card's view read for PIN management, with what the plugin after it
// adds for @p pin alone: the view a step of that PIN judges on.
std::shared_ptr<const CardView> judgedFor(const CardScenario& s, const LibreSCRS::Plugin::PinId& pin)
{
    return withSupplements(readCard(s, CardViewPurpose::PinManagement), *s.session, LibreSCRS::CancelToken{}, pin);
}

// The first plugin, the card's view, reads @p id with no unblock offered and
// @p recovery as how it is recovered, on top of whatever else it says.
void viewOffersNoUnblock(CardScenario& s, const LibreSCRS::Plugin::PinId& id, PinRecovery recovery)
{
    s.plugin(0).script.pinView = [said = s.plugin(0).script.pinView, id, recovery](PinStatusEntry& pin) {
        if (said && !said(pin)) {
            return false;
        }
        if (pin.id == id) {
            pin.unblockable = false;
            pin.unblockedBy.reset();
            pin.unblockStyle = LibreSCRS::Plugin::UnblockStyle::Unknown;
            pin.recovery = recovery;
        }
        return true;
    };
}

// @p plugin offers no change of any PIN, on top of whatever else it says.
void offersTheChangeShort(ScriptedCardPlugin& plugin)
{
    plugin.script.pinView = [said = plugin.script.pinView](PinStatusEntry& pin) {
        if (said && !said(pin)) {
            return false;
        }
        pin.canChange = false;
        return true;
    };
}

// @p plugin cannot tell whether a key can be activated, on top of whatever
// else it says.
void offersTheActivationShort(ScriptedCardPlugin& plugin)
{
    plugin.script.keyView = [said = plugin.script.keyView](KeyData& key) {
        if (said && !said(key)) {
            return false;
        }
        key.activatable = false;
        return true;
    };
}

// The same card with its plugins in the opposite priority order.
CardScenario reversed(CardScenario s)
{
    std::ranges::reverse(s.plugins);
    return s;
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

const std::vector<CardEntry> kKeyUse{CardEntry::ReadCertificates, CardEntry::ReadKeys, CardEntry::GetPinList};

} // namespace

// --- what the plugin after the card's view adds --------------------------------
//
// The plugin after the card's view is read only for the unblock of a blocked
// PIN the view has not judged. What it adds is that unblock alone, and only
// when it reads the PIN as the view does; the record, and every other step,
// stay the view's.

namespace {

// The plugin a step of @p pin goes through.
std::string stepPlugin(const ResolvedPin& pin, const std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>& instead)
{
    return (instead ? instead : pin.plugin)->pluginId();
}

} // namespace

TEST(CardView, OneViewKnowsStateOtherUnknownIsNotAmbiguous)
{
    for (const bool swapped : {false, true}) {
        SCOPED_TRACE(swapped);
        auto s = swapped ? reversed(Scenarios::twoPluginsOneReadsState()) : Scenarios::twoPluginsOneReadsState();
        Scenarios::Detail::block(s, s.pin);
        viewOffersNoUnblock(s, s.pin, PinRecovery::Unknown);
        const auto view = judged(s);

        const auto key = view->resolveByCert(idOf(s.certificate));
        ASSERT_TRUE(key.has_value());
        EXPECT_EQ(key->record.id, s.key);
        const auto pin = view->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->plugin->pluginId(), s.plugin(0).pluginId()) << "the record is the view's";
        EXPECT_EQ(pin->record.state, swapped ? PinState::Unknown : PinState::Blocked)
            << "the state is the view's, read or not";
        if (swapped) {
            // A view that did not read the PIN blocked has no unblock to leave
            // unjudged: the plugin after it is not asked.
            EXPECT_EQ(pin->unblockBy, nullptr);
            EXPECT_TRUE(s.card->log.entries(s.plugin(1).pluginId()).empty()) << describe(s.card->log.calls());
        } else {
            EXPECT_TRUE(pin->record.unblockable) << "what one plugin did not read is no disagreement";
            EXPECT_EQ(stepPlugin(*pin, pin->unblockBy), s.plugin(1).pluginId());
        }
    }
}

TEST(CardView, TwoKnownPinStatesDisagreeAddNoStep)
{
    auto s = Scenarios::twoPluginsDisagreeOnPinState();
    Scenarios::Detail::block(s, s.pin);
    viewOffersNoUnblock(s, s.pin, PinRecovery::Unknown);
    const auto view = judged(s);

    const auto pin = view->pin(s.pin);
    ASSERT_TRUE(pin.has_value()) << "the view's PIN stands";
    EXPECT_EQ(pin->record.state, PinState::Blocked);
    EXPECT_EQ(s.card->log.count(kSecond, CardEntry::GetPinList), 1U) << "the plugin after the view is asked";
    EXPECT_FALSE(pin->record.unblockable) << "the unblock the other plugin offers is not added";
    EXPECT_EQ(pin->unblockBy, nullptr);
    const PinStatusEntry* entry = listed(*view, s.pin);
    ASSERT_NE(entry, nullptr);
    EXPECT_FALSE(entry->unblockable);
    EXPECT_TRUE(view->resolveByCert(idOf(s.certificate)).has_value()) << "the key is the view's";
}

// A PIN that one plugin lists twice is offered for no change, unblock or
// activation: a mutation of it is refused (the PIN resolves to ListedTwice),
// and the list says the same. Listed twice by the plugin after the view, it
// adds no unblock to the view's PIN.
TEST(CardView, PinListedTwiceByAnotherViewIsOfferedForNoMutation)
{
    for (const std::size_t twice : {0U, 1U}) {
        SCOPED_TRACE(twice);
        CardScenario s = Scenarios::Detail::twoPluginCard();
        Scenarios::Detail::block(s, s.pin);
        viewOffersNoUnblock(s, s.pin, PinRecovery::Unknown);
        s.plugin(twice).script.pinView = [said = s.plugin(twice).script.pinView, puk = s.puk,
                                          to = s.pin](PinStatusEntry& pin) {
            if (said && !said(pin)) {
                return false;
            }
            if (pin.id == puk) {
                pin.id = to;
            }
            return true;
        };
        for (const auto purpose : {CardViewPurpose::PinManagement, CardViewPurpose::KeyUse}) {
            SCOPED_TRACE(static_cast<int>(purpose));
            s.card->log.clear();
            const auto view = judged(s, purpose);

            const auto pin = view->pin(s.pin);
            const PinStatusEntry* entry = listed(*view, s.pin);
            ASSERT_NE(entry, nullptr) << "the PIN is still listed";
            if (twice == 0U) {
                ASSERT_FALSE(pin.has_value());
                EXPECT_EQ(pin.error(), PinRefusal::ListedTwice);
                EXPECT_FALSE(entry->canChange);
                EXPECT_FALSE(entry->activatable);
                EXPECT_FALSE(entry->unblockedBy.has_value());
            } else {
                ASSERT_TRUE(pin.has_value());
                EXPECT_EQ(s.card->log.count(kSecond, CardEntry::GetPinList), 1U) << "the plugin after it is asked";
                EXPECT_EQ(pin->unblockBy, nullptr);
                EXPECT_TRUE(entry->canChange) << "the view's own steps stand";
            }
            EXPECT_FALSE(entry->unblockable);
        }
    }
}

TEST(CardView, ViewWithoutAuthoritativeReadNeitherOffersUnblockNorIsAmbiguous)
{
    for (const bool swapped : {false, true}) {
        SCOPED_TRACE(swapped);
        // Swapped, the card's view has no way to recover the blocked PIN, and
        // the plugin after it is asked for the unblock.
        const auto s = swapped ? reversed(Scenarios::twoPluginsOneWithoutRecoveryKnowledge())
                               : Scenarios::twoPluginsOneWithoutRecoveryKnowledge();
        const auto view = judged(s);

        EXPECT_TRUE(view->resolveByCert(idOf(s.certificate)).has_value());
        const auto pin = view->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->plugin->pluginId(), s.plugin(0).pluginId()) << "the record is the view's";
        EXPECT_EQ(stepPlugin(*pin, pin->unblockBy), kFirst) << "the plugin that knows how the PIN is recovered";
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
        // No certificate field: the plugin after the view is never asked for
        // certificates. ProvenAndCardDeclaredForTheSameKeyAgree covers a view
        // that declares the pairing instead of proving it.
    };
}

class CardViewNonStateField : public ::testing::TestWithParam<NonStateField>
{};

} // namespace

// The card's view has not judged the unblock of the key's blocked PIN, so the
// plugin after it is asked for its PINs. A field that is no state never makes
// the two disagree: the unblock is added whenever the other offers it, and
// every other field of the records is the view's. Keys are not asked about.
TEST_P(CardViewNonStateField, NonStateFieldsNeverCauseAmbiguity)
{
    const NonStateField& field = GetParam();
    auto s = Scenarios::onlyTheSecondPluginOffersTheUnblock();
    Scenarios::Detail::keyWaitsForActivation(s, true);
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
    const auto view = judged(s);

    EXPECT_EQ(s.card->log.count(kSecond, CardEntry::GetPinList), 1U);
    EXPECT_EQ(s.card->log.count(kSecond, CardEntry::ReadKeys), 0U) << "no key is asked about";
    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value()) << "a field that is no state is never a disagreement";
    EXPECT_EQ(key->plugin->pluginId(), kFirst);
    const auto ownKey = s.publishedKey(s.key, 0);
    ASSERT_TRUE(ownKey.has_value());
    EXPECT_EQ(key->record, *ownKey) << "the key is the view's";
    EXPECT_EQ(key->certificate.pairing, Pairing::Proven);

    const auto pin = view->pin(s.pin);
    ASSERT_TRUE(pin.has_value());
    EXPECT_EQ(pin->plugin->pluginId(), kFirst);
    const auto theirs = s.publishedPin(s.pin, 1);
    ASSERT_TRUE(theirs.has_value());
    auto expected = s.publishedPin(s.pin, 0);
    ASSERT_TRUE(expected.has_value());
    const bool offered = theirs->unblockable && theirs->recovery != PinRecovery::Unknown;
    if (offered) {
        expected->unblockable = true;
        expected->unblockedBy = theirs->unblockedBy;
        expected->unblockStyle = theirs->unblockStyle;
        expected->unblocksLeft = theirs->unblocksLeft;
        expected->recovery = theirs->recovery;
        if (!expected->blockedGuidance) {
            expected->blockedGuidance = theirs->blockedGuidance;
        }
    }
    EXPECT_EQ(pin->unblockBy != nullptr, offered) << "the unblock is added as the other offers it";
    EXPECT_EQ(pin->record, *expected) << "every other field is the view's";
}

INSTANTIATE_TEST_SUITE_P(EveryField, CardViewNonStateField, ::testing::ValuesIn(nonStateFields()),
                         [](const ::testing::TestParamInfo<NonStateField>& info) {
                             return std::string{info.param.name};
                         });

// --- where the plugin after the card's view is asked ---------------------------
//
// The card's view judges every step it publishes. The plugin after it is
// asked only for the unblock of a blocked PIN that is no unblocking code, that
// the view offers no unblock for and whose recovery the view has not judged
// (Unknown). A change, the activation of a transport PIN and the activation of
// a key are the view's alone, offered or not.

TEST(CardView, ATransportPinTheViewOffersNoActivationForIsNotSupplemented)
{
    auto s = Scenarios::Detail::twoPluginCard();
    Scenarios::Detail::putInTransport(s, /*activatable=*/true);
    s.plugin(0).script.pinView = [id = s.pin](PinStatusEntry& pin) {
        if (pin.id == id) {
            pin.activatable = false;
        }
        return true;
    };
    ASSERT_TRUE(s.publishedPin(s.pin, 1)->activatable) << "the plugin after the view would offer it";
    for (const auto purpose : {CardViewPurpose::PinManagement, CardViewPurpose::KeyUse}) {
        SCOPED_TRACE(static_cast<int>(purpose));
        s.card->log.clear();
        const auto view = judged(s, purpose);

        const auto pin = view->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->record.state, PinState::Transport);
        EXPECT_FALSE(pin->record.activatable) << "the view's judgement stands";
        EXPECT_EQ(pin->unblockBy, nullptr);
        EXPECT_TRUE(s.card->log.entries(kSecond).empty()) << describe(s.card->log.calls());
        const PinStatusEntry* entry = listed(*view, s.pin);
        ASSERT_NE(entry, nullptr);
        EXPECT_FALSE(entry->activatable);
    }
}

TEST(CardView, AnUnblockingCodeTheViewOffersNoChangeForIsNotSupplemented)
{
    auto s = Scenarios::Detail::twoPluginCard();
    s.plugin(1).script.pinView = [puk = s.puk](PinStatusEntry& pin) {
        if (pin.id == puk) {
            pin.canChange = true;
        }
        return true;
    };
    ASSERT_FALSE(s.publishedPin(s.puk, 0)->canChange);
    for (const auto purpose : {CardViewPurpose::PinManagement, CardViewPurpose::KeyUse}) {
        SCOPED_TRACE(static_cast<int>(purpose));
        s.card->log.clear();
        const auto view = judged(s, purpose);

        const auto puk = view->pin(s.puk);
        ASSERT_TRUE(puk.has_value());
        EXPECT_FALSE(puk->record.canChange) << "the view's judgement stands";
        EXPECT_TRUE(s.card->log.entries(kSecond).empty()) << describe(s.card->log.calls());
        const PinStatusEntry* entry = listed(*view, s.puk);
        ASSERT_NE(entry, nullptr);
        EXPECT_FALSE(entry->canChange);
    }
}

TEST(CardView, AKeyTheViewCannotActivateIsNotSupplemented)
{
    auto s = Scenarios::twoPluginsAgree();
    Scenarios::Detail::keyWaitsForActivation(s, true);
    offersTheActivationShort(s.plugin(0));
    // No PIN is short of a step either: the key is the only question.
    s.card->pin(s.puk).declared.canChange = true;
    const auto view = judged(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kFirst);
    EXPECT_TRUE(key->record.activationPending);
    EXPECT_FALSE(key->record.activatable) << "the view's judgement stands";
    EXPECT_EQ(s.card->log.count(kSecond, CardEntry::ReadKeys), 0U);
    EXPECT_TRUE(s.card->log.entries(kSecond).empty()) << describe(s.card->log.calls());
    const ListedKey* entry = listed(*view, s.key);
    ASSERT_NE(entry, nullptr);
    EXPECT_FALSE(entry->record.activatable);
}

namespace {

struct UnblockJudgement
{
    const char* name;
    // Arranges the card; the PIN asked about is returned.
    LibreSCRS::Plugin::PinId (*arrange)(CardScenario& s);
    // Whether the view has left the unblock unjudged, so the plugin after it
    // is asked and its unblock is taken.
    bool supplemented;
};

void PrintTo(const UnblockJudgement& c, std::ostream* os)
{
    *os << c.name;
}

const UnblockJudgement kUnblockJudgements[] = {
    {"BlockedNoUnblockRecoveryUnknown",
     [](CardScenario& s) {
         Scenarios::Detail::block(s, s.pin);
         viewOffersNoUnblock(s, s.pin, PinRecovery::Unknown);
         return s.pin;
     },
     true},
    {"BlockedNoUnblockIssuerRecovers",
     [](CardScenario& s) {
         Scenarios::Detail::block(s, s.pin);
         viewOffersNoUnblock(s, s.pin, PinRecovery::IssuerProcess);
         return s.pin;
     },
     false},
    {"BlockedNoUnblockNoRecovery",
     [](CardScenario& s) {
         Scenarios::Detail::block(s, s.pin);
         viewOffersNoUnblock(s, s.pin, PinRecovery::None);
         return s.pin;
     },
     false},
    {"BlockedUnblockableRecoveryUnknown",
     [](CardScenario& s) {
         Scenarios::Detail::block(s, s.pin);
         s.plugin(0).script.pinView = [id = s.pin](PinStatusEntry& pin) {
             if (pin.id == id) {
                 pin.recovery = PinRecovery::Unknown;
             }
             return true;
         };
         return s.pin;
     },
     false},
    {"UsableNoUnblockRecoveryUnknown",
     [](CardScenario& s) {
         viewOffersNoUnblock(s, s.pin, PinRecovery::Unknown);
         return s.pin;
     },
     false},
    {"BlockedUnblockingCode",
     [](CardScenario& s) {
         Scenarios::Detail::block(s, s.puk);
         viewOffersNoUnblock(s, s.puk, PinRecovery::Unknown);
         return s.puk;
     },
     false},
};

class CardViewUnblockJudgement : public ::testing::TestWithParam<UnblockJudgement>
{};

} // namespace

// The plugin after the view is read exactly when its unblock is taken: the
// one rule decides both whether it is asked and what is added.
TEST_P(CardViewUnblockJudgement, ThePluginAfterTheViewIsAskedOnlyForAnUnjudgedUnblock)
{
    const UnblockJudgement& c = GetParam();
    auto s = Scenarios::Detail::twoPluginCard();
    const auto id = c.arrange(s);
    const auto own = s.publishedPin(id, 0);
    ASSERT_TRUE(own.has_value());
    s.card->log.clear();

    const auto view = judgedFor(s, id);

    const auto pin = view->pin(id);
    ASSERT_TRUE(pin.has_value());
    EXPECT_EQ(pin->plugin->pluginId(), kFirst) << "the record is the view's";
    EXPECT_EQ(s.card->log.count(kSecond, CardEntry::GetPinList), c.supplemented ? 1U : 0U)
        << describe(s.card->log.calls());
    if (c.supplemented) {
        ASSERT_NE(pin->unblockBy, nullptr);
        EXPECT_EQ(pin->unblockBy->pluginId(), kSecond);
        EXPECT_TRUE(pin->record.unblockable);
        EXPECT_EQ(pin->record.recovery, PinRecovery::HolderViaPuk);
        EXPECT_EQ(pin->record.unblockedBy, s.puk);
    } else {
        EXPECT_EQ(pin->unblockBy, nullptr);
        EXPECT_EQ(pin->record, *own) << "the view's record, every step as it judges it";
    }
}

INSTANTIATE_TEST_SUITE_P(EveryJudgement, CardViewUnblockJudgement, ::testing::ValuesIn(kUnblockJudgements),
                         [](const ::testing::TestParamInfo<UnblockJudgement>& info) {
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
    // The verdict on the certificate is the card's view's alone: what a read
    // of the card with its first plugin only gives. The second plugin's
    // pairing is not read, so the order never lets the reading of one plugin
    // be chosen over another's.
    static void expectTheCardsViewAlone(const CardScenario& s)
    {
        const auto& der = s.*GetParam().certificate;
        const auto view = readCard(s);
        CardScenario alone = s;
        alone.plugins.resize(1);
        const auto first = readCard(alone);

        EXPECT_TRUE(s.card->log.entries(s.plugin(1).pluginId()).empty()) << describe(s.card->log.calls());
        const auto key = view->resolveByCert(idOf(der));
        const auto expected = first->resolveByCert(idOf(der));
        ASSERT_EQ(key.has_value(), expected.has_value());
        if (key) {
            EXPECT_EQ(key->record.id, expected->record.id);
            EXPECT_EQ(key->plugin, s.plugins.front());
        } else {
            EXPECT_EQ(key.error(), expected.error());
        }
        const ListedCertificate* cert = listed(*view, der);
        ASSERT_NE(cert, nullptr) << "the certificate is listed";
        EXPECT_EQ(cert->key.has_value(), key.has_value());
    }
};

} // namespace

TEST_P(CardViewPairingDisagreement, TheCardsViewAloneGivesTheVerdict)
{
    expectTheCardsViewAlone(GetParam().make());
}

TEST_P(CardViewPairingDisagreement, TheCardsViewAloneGivesTheVerdictInEitherOrder)
{
    // Whichever plugin comes first, its verdict is the answer, favourable or
    // not.
    expectTheCardsViewAlone(reversed(GetParam().make()));
}

INSTANTIATE_TEST_SUITE_P(EveryDisagreement, CardViewPairingDisagreement, ::testing::ValuesIn(kPairingDisagreements),
                         [](const ::testing::TestParamInfo<PairingDisagreement>& info) {
                             return std::string{info.param.name};
                         });

// Whichever of the two pairings the card's view gives, the key is offered.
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
        EXPECT_EQ(key->certificate.pairing, swapped ? Pairing::CardDeclared : Pairing::Proven);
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

// The record of a PIN is the card's view's, and so is every step but an
// unblock the view has not judged, which the plugin after it carries out when
// it offers it.
TEST(CardView, ThePinRecordIsTheViewsAndOnlyAnUnjudgedUnblockIsTheNextPlugins)
{
    {
        // The card's view reads no state and offers no change; the plugin
        // after it does both. The change is the view's judgement.
        auto s = reversed(Scenarios::twoPluginsOneReadsState());
        ASSERT_EQ(s.plugin(0).pluginId(), kSecond);
        offersTheChangeShort(s.plugin(0));
        const auto pin = judged(s)->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->plugin->pluginId(), kSecond);
        EXPECT_EQ(pin->record.state, PinState::Unknown);
        EXPECT_FALSE(pin->record.canChange);
        EXPECT_TRUE(s.card->log.entries(kFirst).empty()) << describe(s.card->log.calls());
    }
    {
        // Both read the state; only the plugin after the view knows how the
        // blocked PIN is recovered.
        const auto s = reversed(Scenarios::twoPluginsOneWithoutRecoveryKnowledge());
        const auto pin = judged(s)->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->plugin->pluginId(), kSecond);
        EXPECT_EQ(stepPlugin(*pin, pin->unblockBy), kFirst);
        EXPECT_EQ(pin->record.recovery, PinRecovery::HolderViaPuk);
    }
    {
        // The view knows the recovery and reads no state; the plugin after it
        // reads the PIN blocked. The view did not read it blocked, so it left
        // no unblock unjudged.
        auto s = Scenarios::firstPluginReadsNoStateSecondKnowsNoRecovery();
        const auto pin = judged(s)->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->plugin->pluginId(), kFirst);
        EXPECT_EQ(pin->record.state, PinState::Unknown) << "the state is the view's";
        EXPECT_EQ(pin->unblockBy, nullptr);
        EXPECT_TRUE(s.card->log.entries(kSecond).empty()) << describe(s.card->log.calls());
    }
    {
        // A view that offers every step is the only one there is.
        auto s = Scenarios::twoPluginsAgree();
        s.card->pin(s.puk).declared.canChange = true;
        const auto pin = judged(s)->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->plugin->pluginId(), kFirst);
        EXPECT_EQ(pin->unblockBy, nullptr);
        EXPECT_TRUE(s.card->log.entries(kSecond).empty()) << describe(s.card->log.calls());
    }
}

// The key goes through the card's view, with its PIN, its activation
// included.
TEST(CardView, DecidingPluginForKeyFollowsItsPin)
{
    auto s = Scenarios::twoPluginsAgree();
    Scenarios::Detail::keyWaitsForActivation(s, true);
    const auto view = judged(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kFirst);
    EXPECT_EQ(key->plugin, view->pin(s.pin)->plugin);
    EXPECT_TRUE(key->record.activationPending);
    EXPECT_TRUE(key->record.activatable) << "the view's own activation";
    EXPECT_EQ(s.card->log.count(kSecond, CardEntry::ReadKeys), 0U);
}

TEST(CardView, AnActivationTheViewDoesNotOfferIsNoOtherPlugins)
{
    {
        // The card's view reads the key as active: the plugin after it, which
        // reads it waiting, is not asked about the key.
        const auto s = Scenarios::keyWithoutPinPendingSecondPluginReadsIt();
        const auto view = judged(s);

        const auto key = view->resolveByCert(idOf(s.certificate));
        ASSERT_TRUE(key.has_value());
        EXPECT_EQ(key->plugin->pluginId(), kFirst);
        EXPECT_FALSE(key->record.activationPending);
        EXPECT_EQ(s.card->log.count(kSecond, CardEntry::ReadKeys), 0U);
    }
    {
        // The view reads that the key waits and cannot tell it can be
        // activated; the plugin after it can. The view's word stands.
        auto s = Scenarios::keyWithoutPinPendingSecondPluginReadsIt();
        s.plugin(0).script.keyView = [](KeyData& record) {
            record.activatable = false;
            return true;
        };
        const auto view = judged(s);

        const auto key = view->resolveByCert(idOf(s.certificate));
        ASSERT_TRUE(key.has_value());
        EXPECT_EQ(key->plugin->pluginId(), kFirst);
        EXPECT_TRUE(key->record.activationPending);
        EXPECT_FALSE(key->record.activatable);
        EXPECT_EQ(s.card->log.count(kSecond, CardEntry::ReadKeys), 0U);
    }
}

namespace {

// @p pin without the fields of the unblock a supplement may add.
PinStatusEntry withoutUnblock(PinStatusEntry pin)
{
    pin.unblockable = false;
    pin.unblockedBy.reset();
    pin.unblockStyle = {};
    pin.unblocksLeft = {};
    pin.recovery = PinRecovery::Unknown;
    pin.blockedGuidance.reset();
    return pin;
}

// The record @p plugin lists under @p id; null when it lists none.
std::optional<PinStatusEntry> listedBy(const LibreSCRS::Plugin::CardPlugin& plugin, const LibreSCRS::Plugin::PinId& id,
                                       LibreSCRS::SmartCard::CardSession& session)
{
    const auto published = plugin.getPINList(session);
    const auto same = std::ranges::find(published, id, &PinStatusEntry::id);
    return same == published.end() ? std::nullopt : std::optional{*same};
}

} // namespace

// The list carries the record of the plugin a change goes through. On a view
// with a supplement the record is still the view's plugin's, but for the
// unblock the supplement offers, which is offered by the plugin it goes
// through. A key is always the view's own.
TEST(CardView, RecordAndActionComeFromTheSamePlugin)
{
    std::vector<Scenarios::NamedScenario> scenarios = Scenarios::all();
    scenarios.push_back(Scenarios::NamedScenario{"onlyTheSecondPluginOffersTheUnblock",
                                                 &Scenarios::onlyTheSecondPluginOffersTheUnblock});
    scenarios.push_back(Scenarios::NamedScenario{"theSecondPluginNamesThePinOtherwise",
                                                 &Scenarios::theSecondPluginNamesThePinOtherwise});
    scenarios.push_back(
        Scenarios::NamedScenario{"theSecondPluginReadsAnotherState", &Scenarios::theSecondPluginReadsAnotherState});
    std::size_t supplementedSteps = 0;
    for (const auto& scenario : scenarios) {
        for (const bool supplemented : {false, true}) {
            SCOPED_TRACE(std::string{scenario.name} + (supplemented ? " supplemented" : ""));
            const auto s = scenario.make();
            const auto view = supplemented ? judged(s, CardViewPurpose::PinManagement) : readCard(s);

            for (const auto& listedPin : view->pins()) {
                const auto pin = view->pin(listedPin.id);
                if (!pin) {
                    continue;
                }
                const auto own = listedBy(*pin->plugin, pin->record.id, *s.session);
                ASSERT_TRUE(own.has_value()) << "the plugin that decides lists the PIN";
                EXPECT_EQ(listedPin, pin->record) << "the list carries the record of the plugin a change goes through";
                if (!pin->unblockBy) {
                    EXPECT_EQ(pin->record, *own) << "and the record is its own";
                    continue;
                }
                ++supplementedSteps;
                EXPECT_EQ(withoutUnblock(pin->record), withoutUnblock(*own))
                    << "the record is the view's but for the unblock";
                const auto theirs = listedBy(*pin->unblockBy, pin->record.id, *s.session);
                ASSERT_TRUE(theirs.has_value()) << "the plugin of the unblock lists the PIN";
                EXPECT_TRUE(theirs->unblockable && theirs->unblockedBy == pin->record.unblockedBy &&
                            theirs->recovery == pin->record.recovery)
                    << "and offers the unblock";
            }
            for (const auto& cert : view->certificates()) {
                const auto key = view->resolveByCert(idOf(cert.certificate.derBytes));
                if (!key) {
                    continue;
                }
                const auto described = key->plugin->readKeys(*s.session);
                const auto same = std::ranges::find(described, key->record.id, &KeyData::id);
                ASSERT_NE(same, described.end()) << "the plugin that decides describes the key";
                EXPECT_EQ(key->record, *same) << "and the record is its own";
                ASSERT_TRUE(cert.key.has_value());
                EXPECT_EQ(*cert.key, key->record)
                    << "the list carries the record of the plugin the operation goes through";
            }
        }
    }
    EXPECT_GT(supplementedSteps, 0U) << "a supplemented view adds an unblock for some card";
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

// The card's view cannot present the PIN of its key: the key is offered by
// no plugin. The plugin after the view is read only for a step, never to run
// a key the view lists.
TEST(CardView, PkiOnlyPluginNeverDecidesAPinProtectedKey)
{
    const auto s = Scenarios::firstPluginWithoutPinManagement();
    const auto view = judged(s);

    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_FALSE(key.has_value());
    EXPECT_EQ(key.error(), KeyRefusal::NotFound);
    EXPECT_TRUE(s.card->log.entries(kSecond).empty()) << describe(s.card->log.calls());
}

TEST(CardView, PinListIsReadOnlyFromPinManagementPlugins)
{
    const auto s = Scenarios::firstPluginWithoutPinManagement();
    const auto view = readCard(s, CardViewPurpose::PinManagement);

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

    EXPECT_TRUE(s.card->log.entries(kFirst).empty()) << "a plugin that reads no keys is never the view of a key";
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

TEST_P(CardViewUnderSecureMessaging, OnlyTheFirstPluginWithDataIsReadAndEveryListOfIt)
{
    for (const auto purpose : {CardViewPurpose::KeyUse, CardViewPurpose::CertificateListing}) {
        SCOPED_TRACE(static_cast<int>(purpose));
        const auto s = GetParam().make();
        const auto view = readCard(s, purpose);

        // A listing of certificates takes nothing from the PINs.
        const bool pins = purpose == CardViewPurpose::KeyUse;
        EXPECT_EQ(s.card->log.entries(kFirst),
                  pins ? kKeyUse : (std::vector{CardEntry::ReadCertificates, CardEntry::ReadKeys}));
        EXPECT_TRUE(s.card->log.calls(kSecond).empty()) << describe(s.card->log.calls(kSecond));
        EXPECT_EQ(view->readViews(), (std::vector<ReadView>{{kFirst, 1, 1, pins ? 2U : 0U}}));
        const auto key = view->resolveByCert(idOf(s.certificate));
        ASSERT_TRUE(key.has_value()) << "the one view decides";
        EXPECT_EQ(key->plugin->pluginId(), kFirst);
    }
}

TEST_P(CardViewUnderSecureMessaging, AListingOfPinsReadsEveryListOfTheFirstPluginWithPins)
{
    const auto s = GetParam().make();
    const auto view = readCard(s, CardViewPurpose::PinManagement);

    EXPECT_TRUE(s.card->log.calls(kSecond).empty()) << describe(s.card->log.calls(kSecond));
    EXPECT_EQ(s.card->log.entries(kFirst),
              (std::vector{CardEntry::GetPinList, CardEntry::ReadCertificates, CardEntry::ReadKeys}));
    EXPECT_EQ(view->pins().size(), 2U);
    EXPECT_EQ(view->pin(s.pin)->plugin->pluginId(), kFirst);
}

INSTANTIATE_TEST_SUITE_P(EveryWay, CardViewUnderSecureMessaging,
                         ::testing::ValuesIn(kSecureMessagingFromTheFirstPlugin),
                         [](const ::testing::TestParamInfo<Scenarios::NamedScenario>& info) {
                             return std::string{info.param.name};
                         });

TEST(CardView, AnAnnouncedChannelThatNeverComesUpChangesNothing)
{
    {
        // The first plugin manages PINs and reads no keys: it gets no call.
        const auto s = Scenarios::channelRequiredFirstCandidateWithoutCertificates();
        const auto view = readCard(s);

        EXPECT_TRUE(s.card->log.calls(kFirst).empty()) << describe(s.card->log.calls(kFirst));
        EXPECT_EQ(s.card->log.entries(kSecond), kKeyUse);
        EXPECT_FALSE(s.session->carriesSecureMessaging()) << "no channel was ever raised";
    }
    {
        // The first plugin's read fails before the channel is up.
        const auto s = Scenarios::channelRequiredFirstReadFailsBeforeChannel();
        const auto view = readCard(s);

        EXPECT_EQ(s.card->log.entries(kFirst), std::vector{CardEntry::ReadCertificates});
        EXPECT_EQ(s.card->log.entries(kSecond), kKeyUse);
        EXPECT_FALSE(s.session->carriesSecureMessaging()) << "no channel was ever raised";
    }
}

TEST(CardView, EmptyFirstViewUnderSecureMessagingIsPassedOver)
{
    const auto s = Scenarios::emptyFirstViewUnderSecureMessaging();
    const auto view = readCard(s);

    EXPECT_EQ(s.card->log.entries(kFirst), std::vector{CardEntry::ReadCertificates});
    EXPECT_EQ(s.card->log.entries(kSecond), kKeyUse);
    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kSecond);
}

TEST(CardView, APluginThatHandlesNoKeyAndNoPinIsNotAsked)
{
    const auto s = Scenarios::hybridCardOnContactReader();
    ASSERT_EQ(s.plugin(0).pluginId(), "scripted-document");
    const auto view = readCard(s);

    EXPECT_EQ(s.plugin(0).preReadAuthQueries(), 0U) << "a plugin that handles no key and no PIN is not asked";
    EXPECT_TRUE(s.card->log.calls("scripted-document").empty());
    EXPECT_EQ(s.card->log.count(kFirst, CardEntry::GetPinList), 1U);
    EXPECT_TRUE(s.card->log.calls(kSecond).empty()) << "the plugin after the card's view is not read";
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

    EXPECT_EQ(s.card->log.entries(kFirst), std::vector{CardEntry::ReadCertificates});
    EXPECT_EQ(s.card->log.entries(kSecond), kKeyUse);
    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kSecond);
}

TEST(CardView, EachListOfTheCardsViewIsReadExactlyOnce)
{
    for (const auto purpose :
         {CardViewPurpose::KeyUse, CardViewPurpose::CertificateListing, CardViewPurpose::PinManagement}) {
        SCOPED_TRACE(static_cast<int>(purpose));
        const auto s = Scenarios::twoPluginsAgree();
        const auto view = readCard(s, purpose);

        const bool pins = purpose != CardViewPurpose::CertificateListing;
        EXPECT_EQ(s.card->log.count(kFirst, CardEntry::ReadCertificates), 1U);
        EXPECT_EQ(s.card->log.count(kFirst, CardEntry::ReadKeys), 1U);
        EXPECT_EQ(s.card->log.count(kFirst, CardEntry::GetPinList), pins ? 1U : 0U);
        EXPECT_TRUE(s.card->log.calls(kSecond).empty()) << describe(s.card->log.calls());
        EXPECT_EQ(view->readViews(), (std::vector<ReadView>{{kFirst, 1, 1, pins ? 2U : 0U}}));
    }
}

// --- the card's view: its first plugin with data ------------------------------------

// The card's view is the first plugin whose list the read is for has data: a
// listing of certificates and an operation with a key read that plugin and
// leave the second untouched.
TEST(CardView, AListingOfCertificatesReadsOnlyTheFirstPluginWithCertificates)
{
    const auto s = Scenarios::twoPluginsAgree();
    const auto view = readCard(s, CardViewPurpose::CertificateListing);

    EXPECT_EQ(s.card->log.entries(kFirst), (std::vector{CardEntry::ReadCertificates, CardEntry::ReadKeys}))
        << describe(s.card->log.calls());
    EXPECT_TRUE(s.card->log.entries(kSecond).empty()) << describe(s.card->log.calls());
    EXPECT_EQ(view->readViews(), (std::vector<ReadView>{{kFirst, 1, 1, 0}}));
}

TEST(CardView, AnOperationWithAKeyReadsOnlyTheFirstPluginWithCertificates)
{
    const auto s = Scenarios::twoPluginsAgree();
    const auto view = readCard(s, CardViewPurpose::KeyUse);

    EXPECT_EQ(s.card->log.entries(kFirst),
              (std::vector{CardEntry::ReadCertificates, CardEntry::ReadKeys, CardEntry::GetPinList}))
        << describe(s.card->log.calls());
    EXPECT_TRUE(s.card->log.entries(kSecond).empty()) << describe(s.card->log.calls());
    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kFirst);
}

TEST(CardView, AListingOfPinsReadsOnlyTheFirstPluginWithPins)
{
    const auto s = Scenarios::twoPluginsAgree();
    const auto view = readCard(s, CardViewPurpose::PinManagement);

    EXPECT_EQ(s.card->log.entries(kFirst),
              (std::vector{CardEntry::GetPinList, CardEntry::ReadCertificates, CardEntry::ReadKeys}))
        << describe(s.card->log.calls());
    EXPECT_TRUE(s.card->log.entries(kSecond).empty()) << describe(s.card->log.calls());
    const auto pin = view->pin(s.pin);
    ASSERT_TRUE(pin.has_value());
    EXPECT_EQ(pin->plugin->pluginId(), kFirst);
}

// A plugin that makes nothing of the card is passed over with the one call
// that says so, and the next one is the card's view.
TEST(CardView, AFirstPluginWithNothingIsPassedOverWithOneCall)
{
    const auto s = Scenarios::firstPluginListsNothing();
    const auto view = readCard(s, CardViewPurpose::KeyUse);

    EXPECT_EQ(s.card->log.entries(kFirst), (std::vector{CardEntry::ReadCertificates})) << describe(s.card->log.calls());
    EXPECT_EQ(s.card->log.entries(kSecond),
              (std::vector{CardEntry::ReadCertificates, CardEntry::ReadKeys, CardEntry::GetPinList}));
    const auto key = view->resolveByCert(idOf(s.certificate));
    ASSERT_TRUE(key.has_value());
    EXPECT_EQ(key->plugin->pluginId(), kSecond);
}

// --- a listing of certificates from one plugin --------------------------------------

// The listing takes nothing from the PINs: they are not read.
TEST(CardView, ListingCertificatesOfOneCandidateReadsCertificatesAndKeysOnly)
{
    const auto s = Scenarios::operationalPinActiveKey();
    ASSERT_EQ(s.candidates().size(), 1U);
    const auto view = readCard(s, CardViewPurpose::CertificateListing);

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
        (void)readCard(full, CardViewPurpose::KeyUse);
        std::vector<CardEntry> expected;
        for (const auto entry : full.card->log.entries()) {
            if (entry != CardEntry::GetPinList) {
                expected.push_back(entry);
            }
        }
        EXPECT_EQ(listingCalls, expected) << describe(listing.card->log.calls());
        EXPECT_EQ(std::ranges::count(listingCalls, CardEntry::GetPinList), 0);
        const auto withPins = readCard(listing, CardViewPurpose::KeyUse);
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
}

// Two plugins can read the PIN of a key differently; a listing of
// certificates reads neither, and offers the key as the card's view pairs it.
TEST(CardView, ListingCertificatesOfTwoCandidatesReadsNoPin)
{
    const auto s = Scenarios::twoPluginsDisagreeOnPinState();
    ASSERT_EQ(s.candidates().size(), 2U);
    const auto view = readCard(s, CardViewPurpose::CertificateListing);

    EXPECT_EQ(s.card->log.entries(kFirst), (std::vector{CardEntry::ReadCertificates, CardEntry::ReadKeys}));
    EXPECT_TRUE(s.card->log.entries(kSecond).empty());
    EXPECT_EQ(s.card->log.count(CardEntry::GetPinList), 0U);
    const ListedCertificate* cert = listed(*view, s.certificate);
    ASSERT_NE(cert, nullptr);
    EXPECT_TRUE(cert->key.has_value()) << "the card's view offers it with its key";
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

// --- one key and its PIN, read alone ---------------------------------------------

namespace {

std::shared_ptr<const CardView> readForKey(const CardScenario& s, const KeySelector& key,
                                           const LibreSCRS::CancelToken& token = {})
{
    return resolveCardView(*s.session, s.candidates(), CardViewPurpose::KeyUse, token, key);
}

const std::vector<CardEntry> kKeyAlone{CardEntry::ReadCertificates, CardEntry::ReadKeyUse};
const std::vector<CardEntry> kKeyThenLists{CardEntry::ReadCertificates, CardEntry::ReadKeyUse, CardEntry::ReadKeys,
                                           CardEntry::GetPinList};
const std::vector<CardEntry> kListsOnly{CardEntry::ReadCertificates, CardEntry::ReadKeys, CardEntry::GetPinList};

// The key @p key in @p view, whichever way it was named.
std::expected<ResolvedKey, KeyRefusal> resolvedIn(const CardView& view, const KeySelector& key)
{
    if (const auto* certificate = std::get_if<CertId>(&key)) {
        return view.resolveByCert(certificate->hex);
    }
    return view.resolveByKey(std::get<LibreSCRS::Plugin::KeyId>(key));
}

} // namespace

TEST(CardViewKeyAlone, AReadyKeyIsReadWithoutAListing)
{
    for (const auto make : {&Scenarios::userPinAndSignPinKeys, &Scenarios::twoKeysSharingCardId,
                            &Scenarios::operationalPinActiveRsaKey, &Scenarios::keyWithoutPin}) {
        const auto s = make();
        for (const KeySelector& key : {KeySelector{CertId{idOf(s.certificate)}}, KeySelector{s.key}}) {
            s.card->log.clear();

            const auto view = readForKey(s, key);

            EXPECT_EQ(s.card->log.entries(), kKeyAlone) << describe(s.card->log.calls());
            const auto resolved = resolvedIn(*view, key);
            ASSERT_TRUE(resolved.has_value());
            EXPECT_EQ(resolved->record, s.publishedKey(s.key));
            EXPECT_EQ(resolved->certificate.derBytes, s.certificate);
            EXPECT_EQ(resolved->cardCertificates.size(), s.card->certificates.size()) << "the chain is whole";
            EXPECT_EQ(view->keys().size(), 1U);
            ASSERT_EQ(view->pins().size(), resolved->record.pin ? 1U : 0U);
            if (resolved->record.pin) {
                const auto pin = view->pin(*resolved->record.pin);
                ASSERT_TRUE(pin.has_value());
                EXPECT_EQ(pin->record.retriesLeft, 3);
                EXPECT_EQ(pin->record.minLength, 6U);
                EXPECT_EQ(pin->record.maxLength, 8U);
            }
        }
    }
}

// Named by its certificate or by its identity, a key resolves -- or is
// refused, for the same reason -- as on the whole card, in every state.
TEST(CardViewKeyAlone, EveryCardResolvesTheKeyAsItsListingDoes)
{
    for (const auto& scenario : Scenarios::all()) {
        const auto s = scenario.make();
        for (const KeySelector& key : {KeySelector{CertId{idOf(s.certificate)}}, KeySelector{s.key},
                                       KeySelector{CertId{idOf(s.otherCertificate)}}, KeySelector{s.otherKey}}) {
            SCOPED_TRACE(std::string{scenario.name} + ", selector " + std::to_string(key.index()));
            const auto whole = resolvedIn(*readCard(s), key);
            const auto alone = resolvedIn(*readForKey(s, key), key);

            ASSERT_EQ(alone.has_value(), whole.has_value());
            if (whole) {
                EXPECT_EQ(alone->record, whole->record);
                EXPECT_EQ(alone->plugin->pluginId(), whole->plugin->pluginId());
            } else {
                EXPECT_EQ(alone.error(), whole.error());
            }
        }
    }
}

// An answer that does not show the key ready -- a PIN in another state,
// without its tries, missing or another one, another key, one not activated
// yet, a protection nobody knows, no answer at all -- decides nothing: the
// plugin's lists do, read on from the certificates it has given.
TEST(CardViewKeyAlone, AnAnswerThatDoesNotShowTheKeyReadyGivesWayToTheLists)
{
    using LibreSCRS::Plugin::KeyUse;
    struct Case
    {
        const char* name;
        bool (*answer)(KeyUse&);
    };
    const Case cases[] = {
        {"none", [](KeyUse&) { return false; }},
        {"blocked", [](KeyUse& u) { return u.pin->state = PinState::Blocked, true; }},
        {"transport", [](KeyUse& u) { return u.pin->state = PinState::Transport, true; }},
        {"needs a change", [](KeyUse& u) { return u.pin->state = PinState::NeedsChange, true; }},
        {"unknown", [](KeyUse& u) { return u.pin->state = PinState::Unknown, true; }},
        {"no tries", [](KeyUse& u) { return u.pin->retriesLeft.reset(), true; }},
        {"no PIN", [](KeyUse& u) { return u.pin.reset(), true; }},
        {"another PIN", [](KeyUse& u) { return u.pin->id.reference ^= 1U, true; }},
        {"another key", [](KeyUse& u) { return u.key.id.bytes[0] ^= 1U, true; }},
        {"key not activated", [](KeyUse& u) { return u.key.activationPending = true; }},
        {"unknown protection", [](KeyUse& u) { return u.key.protection = KeyProtection::Unknown, true; }},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(c.name);
        const auto s = Scenarios::operationalPinActiveKey();
        s.plugin().script.keyUseView = c.answer;

        const auto view = readForKey(s, s.key);

        EXPECT_EQ(s.card->log.entries(), kKeyThenLists) << describe(s.card->log.calls());
        ASSERT_TRUE(view->resolveByKey(s.key).has_value()) << "never a key that is not there";
        const auto pin = view->pin(s.pin);
        ASSERT_TRUE(pin.has_value());
        EXPECT_EQ(pin->record, s.publishedPin(s.pin)) << "the listed record, whole";
    }
}

TEST(CardViewKeyAlone, AReadOfTheKeyThatThrowsGivesWayToTheLists)
{
    const auto s = Scenarios::operationalPinActiveKey();
    s.plugin().script.throwing.insert(CardEntry::ReadKeyUse);

    EXPECT_TRUE(readForKey(s, s.key)->resolveByKey(s.key).has_value());
    EXPECT_EQ(s.card->log.entries(), kKeyThenLists);
}

// Where the certificates name no key for the operation, or two, there is
// nothing to ask about alone.
TEST(CardViewKeyAlone, WithoutOneNamedKeyThePluginIsNotAskedForIt)
{
    const auto two = Scenarios::certificateListedUnderTwoKeys();
    for (const KeySelector& key : {KeySelector{CertId{idOf(two.certificate)}}, KeySelector{two.key}}) {
        two.card->log.clear();
        const auto view = readForKey(two, key);
        EXPECT_EQ(two.card->log.entries(), kListsOnly) << describe(two.card->log.calls());
        EXPECT_FALSE(resolvedIn(*view, key).has_value());
    }

    const auto unoffered = Scenarios::keyWithoutCertificate();
    EXPECT_FALSE(readForKey(unoffered, unoffered.otherKey)->resolveByKey(unoffered.otherKey).has_value());
    EXPECT_EQ(unoffered.card->log.entries(), kListsOnly);

    const auto mismatched = Scenarios::certificateWithMismatchedKey();
    (void)readForKey(mismatched, CertId{idOf(mismatched.certificate)});
    EXPECT_EQ(mismatched.card->log.entries(), kListsOnly);
}

// A plugin that lists no certificate is passed over with that one call, as in
// the whole read; the key is asked of the one that lists them.
TEST(CardViewKeyAlone, APluginWithoutCertificatesIsNotAskedForTheKey)
{
    const auto s = Scenarios::firstPluginListsNothing();

    const auto view = readForKey(s, s.key);

    EXPECT_EQ(s.card->log.entries(kFirst), std::vector{CardEntry::ReadCertificates});
    EXPECT_EQ(s.card->log.entries(kSecond), kKeyAlone);
    EXPECT_EQ(view->resolveByKey(s.key)->plugin->pluginId(), kSecond);
}

// The read ends between two calls, wherever the token is cancelled.
TEST(CardViewKeyAlone, ACancelledReadAsksNothingMore)
{
    for (const auto& [during, calls] :
         {std::pair{CardEntry::ReadCertificates, std::vector{CardEntry::ReadCertificates}},
          std::pair{CardEntry::ReadKeyUse, kKeyAlone}}) {
        const auto s = Scenarios::operationalPinActiveKey();
        LibreSCRS::CancelSource source;
        s.plugin().script.keyUseView = [](LibreSCRS::Plugin::KeyUse&) { return false; };
        s.plugin().script.onCall = [&source, during](CardEntry entry, LibreSCRS::SmartCard::CardSession&) {
            if (entry == during) {
                source.requestCancel();
            }
        };

        (void)readForKey(s, s.key, source.token());

        EXPECT_EQ(s.card->log.entries(), calls) << describe(s.card->log.calls());
    }
}
