// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// What comes before the PIN dialog of an operation with a key, over the
// scripted card: which state of the PIN and of the key offers a step, which
// ends the operation with a notice, and what bounds a request -- two steps at
// most, no step twice, one leave to manage the card's PINs, one unit of the
// budget of dialogs, nothing at all under the rules of secure messaging.
#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/operations/OperationBase.h> // OperationPhaseSink
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/value/PinIdText.h>
#include "operations/CardView.h"
#include "operations/KeyUsePreparation.h"

#include "fakes/CardScenarios.h"
#include "fakes/ListedPin.h"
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
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;

namespace {

namespace Scenarios = CardScenarios;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::PrompterWire::NoticeKind;
using LibreSCRS::PrompterWire::PromptPurpose;

LibreSCRS::Secure::String secret(std::string_view value)
{
    return LibreSCRS::Secure::String{value};
}

PromptResult oneSecret(std::string_view value)
{
    return PromptResult{PromptStatus::Ok, secret(value), ""};
}

PinChangePromptResult twoSecrets(std::string_view first, std::string_view second)
{
    return PinChangePromptResult{PromptStatus::Ok, secret(first), secret(second), ""};
}

// Answers each dialog with the next answer scripted for its kind, and keeps
// every dialog it was shown, in order. A dialog nobody scripted is a failure
// of the test, answered as a prompter that broke.
class SequencedPrompter final : public PrompterClientBase
{
public:
    enum class Kind { Pin, PinChange, Notice, ChannelSecret };
    struct Shown
    {
        Kind kind;
        PromptOptions options;
        std::optional<NoticeKind> notice;
    };

    std::deque<PromptResult> pins;
    std::deque<PinChangePromptResult> changes;
    PromptStatus noticeAnswer = PromptStatus::Ok;
    std::vector<Shown> shown;

    PromptResult requestPin(const PromptOptions& options) override
    {
        shown.push_back({Kind::Pin, options, std::nullopt});
        if (pins.empty()) {
            ADD_FAILURE() << "a PIN dialog nobody scripted";
            return PromptResult{PromptStatus::Error, std::nullopt, "unscripted"};
        }
        auto answer = std::move(pins.front());
        pins.pop_front();
        return answer;
    }
    PromptResult requestCan(const PromptOptions& options) override
    {
        shown.push_back({Kind::ChannelSecret, options, std::nullopt});
        return PromptResult{PromptStatus::Error, std::nullopt, "unscripted"};
    }
    PromptResult requestMrz(const PromptOptions& options) override
    {
        shown.push_back({Kind::ChannelSecret, options, std::nullopt});
        return PromptResult{PromptStatus::Error, std::nullopt, "unscripted"};
    }
    PinChangePromptResult requestPinChange(const PromptOptions& options) override
    {
        shown.push_back({Kind::PinChange, options, std::nullopt});
        if (changes.empty()) {
            ADD_FAILURE() << "a change dialog nobody scripted";
            return PinChangePromptResult{PromptStatus::Error, std::nullopt, std::nullopt, "unscripted"};
        }
        auto answer = std::move(changes.front());
        changes.pop_front();
        return answer;
    }
    PromptStatus showNotice(NoticeKind kind, const PromptOptions& options) override
    {
        shown.push_back({Kind::Notice, options, kind});
        return noticeAnswer;
    }
    void cancel(const std::string&) noexcept override {}

    [[nodiscard]] std::vector<Kind> kinds() const
    {
        std::vector<Kind> out;
        for (const auto& s : shown) {
            out.push_back(s.kind);
        }
        return out;
    }
    [[nodiscard]] bool askedForASecret() const
    {
        for (const auto& s : shown) {
            if (s.kind != Kind::Notice) {
                return true;
            }
        }
        return false;
    }
    [[nodiscard]] const Shown* lastNotice() const
    {
        for (auto it = shown.rbegin(); it != shown.rend(); ++it) {
            if (it->kind == Kind::Notice) {
                return &*it;
            }
        }
        return nullptr;
    }
};

class NullPhaseSink final : public OperationPhaseSink
{
public:
    void setPhase(std::uint32_t) noexcept override {}
};

[[nodiscard]] bool isMutation(CardEntry entry)
{
    return entry == CardEntry::ChangePin || entry == CardEntry::UnblockPin ||
           entry == CardEntry::ActivateTransportPin || entry == CardEntry::ActivateSigningKey;
}

// The calls of the log that change the card, in order.
std::vector<CardEntry> mutationsOf(const Scenarios::CardScenario& card)
{
    std::vector<CardEntry> out;
    for (const auto& call : card.card->log.calls()) {
        if (isMutation(call.entry)) {
            out.push_back(call.entry);
        }
    }
    return out;
}

// One card in the reader, the preparation of one request over it, and the
// counts of what the preparation asked for.
struct Rig
{
    explicit Rig(Scenarios::CardScenario scenario) : card(std::move(scenario)) {}

    Scenarios::CardScenario card;
    LmCredentialManager credentials;
    SequencedPrompter prompter;
    PromptSerializer serializer;
    NullPhaseSink phaseSink;
    LibreSCRS::CancelSource source;

    // The client's leave to manage the card's PINs; unset: not wired.
    std::function<bool()> mayManage = [] { return true; };
    int manageAsked = 0;
    // The budget of dialogs; unset: not wired.
    std::function<bool()> budget;
    int charges = 0;
    bool activatesTheKey = false;

    int readsAfterASteps = 0;
    int forgotten = 0;
    // The read the preparation is handed first; unset: the card as read now.
    std::shared_ptr<const CardView> firstRead;
    // The card's latest listing; unset: not wired.
    std::optional<CredentialSnapshot> listing;
    int listingAsked = 0;
    std::optional<KeyUsePreparation> preparation;

    [[nodiscard]] std::shared_ptr<const CardView> read() const
    {
        return resolveCardView(*card.session, card.candidates(), CardViewPurpose::KeyUse, LibreSCRS::CancelToken{});
    }

    KeyUseVerdict prepare()
    {
        card.card->log.clear();
        KeyUsePreparationDeps deps{
            .steps = PinStepEnv{
                .session = *card.session,
                .credentials = credentials,
                .prompter = prompter,
                .serializer = serializer,
                .phaseSink = phaseSink,
                .cardKey = "card-A",
                .requester = "test-client",
                .artifact = "signature",
                .token = source.token(),
                .underSecureMessaging = false,
                .readAgain =
                    [this] {
                        ++readsAfterASteps;
                        return read();
                    },
                .forgetDeposit = [this](const LibreSCRS::Plugin::PinId&) { ++forgotten; },
                // The preparation names the key of the operation in each step.
                .keyLabel = {},
            },
            .resolve = [key = card.key](const CardView& view) { return view.resolveByKey(key); },
            .mayManageCredentials = mayManage ? std::function<bool()>{[this] {
                ++manageAsked;
                return mayManage();
            }}
                                              : std::function<bool()>{},
            .chargeRequest = budget ? std::function<bool()>{[this] {
                ++charges;
                return budget();
            }}
                                    : std::function<bool()>{},
            .operationActivatesTheKey = activatesTheKey,
            .listing = listing ? std::function<std::optional<CredentialSnapshot>()>{[this] {
                ++listingAsked;
                return listing;
            }}
                               : std::function<std::optional<CredentialSnapshot>()>{},
        };
        preparation.emplace(std::move(deps));
        return preparation->prepare(firstRead ? firstRead : read());
    }
};

using Kind = SequencedPrompter::Kind;

} // namespace

// --- one row of the table each -----------------------------------------------

TEST(KeyUsePreparation, BlockedPinWithHolderRecoveryOffersUnblock)
{
    Rig rig{Scenarios::blockedPinHolderRecoveryResetOnly()};
    rig.prompter.pins.push_back(oneSecret(Scenarios::kPukValue));

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_EQ(rig.prompter.kinds(), (std::vector{Kind::Pin}));
    EXPECT_EQ(rig.prompter.shown.front().options.purpose, PromptPurpose::Unblock);
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{CardEntry::UnblockPin}));
    EXPECT_EQ(rig.card.card->pin(rig.card.pin).retriesLeft, 3) << "the PIN was reset";
    EXPECT_TRUE(rig.preparation->reachedCard());
}

// The card's view offers no unblock for the key's blocked PIN; the plugin
// after it does. The preparation asks that plugin for its PINs, offers the
// unblock and carries it out through it.
TEST(KeyUsePreparation, AnUnblockOnlyThePluginAfterTheViewOffersIsOfferedThroughIt)
{
    Rig rig{Scenarios::onlyTheSecondPluginOffersTheUnblock()};
    rig.prompter.pins.push_back(oneSecret(Scenarios::kPukValue));

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_EQ(rig.prompter.kinds(), (std::vector{Kind::Pin}));
    EXPECT_EQ(rig.prompter.shown.front().options.purpose, PromptPurpose::Unblock);
    std::vector<std::string> through;
    for (const auto& call : rig.card.card->log.calls()) {
        if (isMutation(call.entry)) {
            through.push_back(call.pluginId);
        }
    }
    EXPECT_EQ(through, std::vector<std::string>{"scripted-second"}) << describe(rig.card.card->log.calls());
    EXPECT_EQ(rig.card.card->pin(rig.card.pin).retriesLeft, 3) << "the PIN was reset";
}

// The view has not judged the unblock of the key's blocked PIN, and the plugin
// after it reads the PIN apart (under another identity, or in another state):
// it is asked and adds nothing. A view that knows only the issuer recovers the
// PIN has judged the unblock: the plugin after it is not asked. Either way no
// step is offered, the operation ends with the notice the view gives, and no
// secret is asked for.
TEST(KeyUsePreparation, APluginAfterTheViewThatReadsThePinApartOffersNoStep)
{
    using Make = Scenarios::CardScenario (*)();
    const std::pair<Make, std::size_t> cases[] = {
        {&Scenarios::theSecondPluginNamesThePinOtherwise, 1U},
        {&Scenarios::theSecondPluginReadsAnotherState, 1U},
        {&Scenarios::theSecondPluginReadsAnotherRecovery, 0U},
    };
    for (const auto& [make, asked] : cases) {
        Rig rig{make()};

        const auto verdict = rig.prepare();

        EXPECT_EQ(verdict.end, KeyUseEnd::PinBlocked);
        EXPECT_FALSE(rig.prompter.askedForASecret());
        EXPECT_TRUE(mutationsOf(rig.card).empty());
        EXPECT_EQ(rig.card.card->log.count("scripted-second", CardEntry::GetPinList), asked)
            << describe(rig.card.card->log.calls());
    }
}

// The card's view offers no activation of the key's transport PIN, or of the
// key; the plugin after it would. The preparation gives the view's notice,
// asks no other plugin and changes nothing.
TEST(KeyUsePreparation, AnActivationTheViewDoesNotOfferIsNotTakenFromAnotherPlugin)
{
    struct Case
    {
        const char* name;
        void (*arrange)(Scenarios::CardScenario&);
        NoticeKind notice;
    };
    const Case cases[] = {
        {"transportPin",
         [](Scenarios::CardScenario& s) {
             Scenarios::Detail::putInTransport(s, /*activatable=*/true);
             s.plugin(0).script.pinView = [id = s.pin](LibreSCRS::Plugin::PinStatusEntry& pin) {
                 if (pin.id == id) {
                     pin.activatable = false;
                     pin.canChange = false;
                 }
                 return true;
             };
         },
         NoticeKind::PinTransport},
        {"key",
         [](Scenarios::CardScenario& s) {
             Scenarios::Detail::keyWaitsForActivation(s, /*activatable=*/true);
             s.plugin(0).script.keyView = [](LibreSCRS::Plugin::KeyData& key) {
                 key.activatable = false;
                 return true;
             };
         },
         NoticeKind::KeyNotActive},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(c.name);
        auto scenario = Scenarios::Detail::twoPluginCard();
        c.arrange(scenario);
        Rig rig{std::move(scenario)};

        const auto verdict = rig.prepare();

        EXPECT_EQ(verdict.end, KeyUseEnd::KeyNotActive);
        ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
        EXPECT_EQ(rig.prompter.shown.front().notice, c.notice);
        EXPECT_TRUE(mutationsOf(rig.card).empty());
        EXPECT_TRUE(rig.card.card->log.calls("scripted-second").empty()) << describe(rig.card.card->log.calls());
    }
}

// A key whose PIN the view offers every step for: the read and the
// preparation ask the plugin after the view nothing.
TEST(KeyUsePreparation, AKeyTheViewOffersEverythingForAsksNoOtherPlugin)
{
    Rig rig{Scenarios::twoPluginsAgree()};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_TRUE(rig.card.card->log.calls("scripted-second").empty()) << describe(rig.card.card->log.calls());
}

class BlockedPinWithoutHolderRecovery
    : public ::testing::TestWithParam<std::pair<std::string, Scenarios::CardScenario (*)()>>
{};

TEST_P(BlockedPinWithoutHolderRecovery, BlockedPinWithoutHolderRecoveryShowsANotice)
{
    Rig rig{GetParam().second()};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::PinBlocked);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    const auto& notice = rig.prompter.shown.front();
    EXPECT_EQ(notice.notice, NoticeKind::PinBlocked);
    EXPECT_EQ(notice.options.recovery, GetParam().first);
    EXPECT_EQ(notice.options.pinId, pinIdText(rig.card.pin).value());
    EXPECT_EQ(notice.options.pinKind, "sign");
    if (GetParam().first != "unknown") {
        EXPECT_EQ(notice.options.guidanceKey, "scripted.pin.blocked");
    }
    EXPECT_TRUE(mutationsOf(rig.card).empty());
}

INSTANTIATE_TEST_SUITE_P(KeyUsePreparation, BlockedPinWithoutHolderRecovery,
                         ::testing::Values(std::pair{std::string{"issuerProcess"},
                                                     &Scenarios::blockedPinIssuerRecovery},
                                           std::pair{std::string{"none"}, &Scenarios::blockedPinNoRecovery},
                                           std::pair{std::string{"unknown"}, &Scenarios::blockedPinRecoveryUnknown}),
                         [](const auto& info) { return info.param.first; });

TEST(KeyUsePreparation, BlockedPukUsesThePukGuidance)
{
    Rig rig{Scenarios::blockedPinBlockedUnblockingCode()};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::PinBlocked);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.front().notice, NoticeKind::PinBlocked);
    EXPECT_EQ(rig.prompter.shown.front().options.guidanceKey, "scripted.code.blocked");
    EXPECT_TRUE(mutationsOf(rig.card).empty());
}

// A blocked PIN's notice names the PUK as the way out only while the PUK can
// still do it; else the holder is told nothing of the way.
TEST(KeyUsePreparation, BlockedPinNoticeNamesAUsablePukAsTheWayOut)
{
    Rig rig{Scenarios::blockedPinHolderRecoveryResetOnly()};
    rig.mayManage = [] { return false; };

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::PinBlocked);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.front().options.recovery, "holderViaPuk");
}

TEST(KeyUsePreparation, BlockedPinNoticeDoesNotNameABlockedPuk)
{
    Rig rig{Scenarios::blockedPinBlockedUnblockingCode()};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::PinBlocked);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.front().options.recovery, "unknown");
}

TEST(KeyUsePreparation, BlockedPinNoticeDoesNotNameAUsedUpPuk)
{
    auto scenario = Scenarios::blockedPinHolderRecoveryResetOnly();
    scenario.card->pin(scenario.puk).usesLeft = 0;
    Rig rig{std::move(scenario)};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::PinBlocked);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.front().options.recovery, "unknown");
    EXPECT_TRUE(mutationsOf(rig.card).empty());
}

TEST(KeyUsePreparation, PinThatNeedsChangeOffersTheChange)
{
    Rig rig{Scenarios::pinNeedsChangeChangeable()};
    rig.prompter.changes.push_back(twoSecrets(Scenarios::kPinValue, Scenarios::kNewPinValue));

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_EQ(rig.prompter.kinds(), (std::vector{Kind::PinChange}));
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{CardEntry::ChangePin}));
    EXPECT_EQ(rig.forgotten, 1) << "a value deposited for the old PIN is forgotten";
}

TEST(KeyUsePreparation, PinThatNeedsChangeButCannotChangeShowsANotice)
{
    Rig rig{Scenarios::pinNeedsChangeNotChangeable()};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::KeyNotActive);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.front().notice, NoticeKind::PinNeedsChange);
    EXPECT_TRUE(mutationsOf(rig.card).empty());
}

TEST(KeyUsePreparation, TransportPinOffersActivation)
{
    Rig rig{Scenarios::transportPinActivatableKeyActive()};
    rig.prompter.changes.push_back(twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue));

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_EQ(rig.prompter.kinds(), (std::vector{Kind::PinChange}));
    EXPECT_EQ(rig.prompter.shown.front().options.purpose, PromptPurpose::ActivatePin);
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{CardEntry::ActivateTransportPin}));
}

TEST(KeyUsePreparation, TransportPinThatCannotBeActivatedShowsANotice)
{
    Rig rig{Scenarios::transportPinNotActivatable()};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::KeyNotActive);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.front().notice, NoticeKind::PinTransport);
    EXPECT_TRUE(mutationsOf(rig.card).empty());
}

TEST(KeyUsePreparation, PendingKeyThatCanBeActivatedIsActivated)
{
    Rig rig{Scenarios::operationalPinKeyPendingActivatable()};
    rig.prompter.pins.push_back(oneSecret(Scenarios::kPinValue));

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_TRUE(verdict.keyActivated);
    EXPECT_EQ(rig.prompter.kinds(), (std::vector{Kind::Pin}));
    EXPECT_EQ(rig.prompter.shown.front().options.purpose, PromptPurpose::ActivateKey);
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{CardEntry::ActivateSigningKey}));
    EXPECT_FALSE(rig.card.card->key(rig.card.key).record.activationPending);
}

TEST(KeyUsePreparation, PendingKeyWithoutProvenActivationShowsANotice)
{
    Rig rig{Scenarios::operationalPinKeyPendingNotActivatable()};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::KeyNotActive);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.front().notice, NoticeKind::KeyNotActive);
    EXPECT_EQ(rig.prompter.shown.front().options.guidanceKey, "scripted.key.activation");
    EXPECT_EQ(rig.prompter.shown.front().options.keyLabel, "Signature key");
    EXPECT_TRUE(mutationsOf(rig.card).empty());
}

TEST(KeyUsePreparation, UnknownStateAsksNormally)
{
    Rig rig{Scenarios::pinStateUnread()};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_TRUE(rig.prompter.shown.empty());
    EXPECT_TRUE(mutationsOf(rig.card).empty());
    EXPECT_EQ(rig.manageAsked, 0);
    ASSERT_TRUE(verdict.key.has_value());
    EXPECT_EQ(verdict.key->record.id, rig.card.key);
    EXPECT_EQ(verdict.prompt.pinId, pinIdText(rig.card.pin).value());
    EXPECT_EQ(verdict.prompt.pinKind, "sign");
    EXPECT_EQ(verdict.prompt.keyLabel, "Signature key");
    EXPECT_EQ(verdict.prompt.minLength, 6U);
    EXPECT_EQ(verdict.prompt.maxLength, 8U);
}

// --- the order of the table and its bounds -----------------------------------

TEST(KeyUsePreparation, FirstMatchingRowWins)
{
    // Blocked with no recovery the holder has, and the key waits for an
    // activation the holder could take: the block decides.
    auto s = Scenarios::blockedPinNoRecovery();
    Scenarios::Detail::keyWaitsForActivation(s, true);
    Rig rig{std::move(s)};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::PinBlocked);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.front().notice, NoticeKind::PinBlocked);
    EXPECT_TRUE(mutationsOf(rig.card).empty());
}

TEST(KeyUsePreparation, EachRowFiresAtMostOnce)
{
    // The card takes the change and still says the PIN has to be changed.
    Rig rig{Scenarios::pinNeedsChangeChangeable()};
    rig.card.plugin().script.pinView = [pin = rig.card.pin](LibreSCRS::Plugin::PinStatusEntry& entry) {
        if (entry.id == pin) {
            entry.state = PinState::NeedsChange;
        }
        return true;
    };
    rig.prompter.changes.push_back(twoSecrets(Scenarios::kPinValue, Scenarios::kNewPinValue));

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::KeyNotActive);
    EXPECT_EQ(rig.prompter.kinds(), (std::vector{Kind::PinChange, Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.back().notice, NoticeKind::PinNeedsChange);
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{CardEntry::ChangePin}));
}

TEST(KeyUsePreparation, ThirdPreparationStepIsNotOffered)
{
    // Blocked; in transport underneath; the key activation fails once after
    // the card took the PIN: a third step would be the key's.
    Rig rig{Scenarios::blockedTransportPinKeyActivationFailsOnce()};
    rig.prompter.pins.push_back(oneSecret(Scenarios::kPukValue));
    rig.prompter.changes.push_back(twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue));

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::KeyNotActive);
    EXPECT_EQ(rig.preparation->stepsTaken(), 2);
    EXPECT_EQ(rig.prompter.kinds(), (std::vector{Kind::Pin, Kind::PinChange, Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.back().notice, NoticeKind::KeyNotActive);
    const auto mutations = mutationsOf(rig.card);
    ASSERT_FALSE(mutations.empty());
    EXPECT_EQ(mutations.front(), CardEntry::UnblockPin);
    EXPECT_EQ(std::count(mutations.begin(), mutations.end(), CardEntry::UnblockPin), 1);
    EXPECT_EQ(std::count(mutations.begin(), mutations.end(), CardEntry::ActivateTransportPin), 1);
    EXPECT_LE(std::count(mutations.begin(), mutations.end(), CardEntry::ActivateSigningKey), 1)
        << "only the one the combined step made";
}

namespace {

// The PIN has to be changed and the key then waits for its activation: two
// dialogs, one per step.
Scenarios::CardScenario changeThenActivateKey()
{
    auto s = Scenarios::pinNeedsChangeChangeable();
    Scenarios::Detail::keyWaitsForActivation(s, true);
    return s;
}

void scriptChangeThenActivateKey(SequencedPrompter& prompter)
{
    prompter.changes.push_back(twoSecrets(Scenarios::kPinValue, Scenarios::kNewPinValue));
    prompter.pins.push_back(oneSecret(Scenarios::kNewPinValue));
}

} // namespace

class CancelAnywhere : public ::testing::TestWithParam<int>
{};

TEST_P(CancelAnywhere, CancelAnywhereEndsTheOperation)
{
    const int dialog = GetParam();
    Rig rig{changeThenActivateKey()};
    scriptChangeThenActivateKey(rig.prompter);
    if (dialog == 0) {
        rig.prompter.changes.front() = PinChangePromptResult{PromptStatus::Cancelled, std::nullopt, std::nullopt, ""};
    } else {
        rig.prompter.pins.front() = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};
    }

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::Cancelled);
    EXPECT_EQ(rig.prompter.shown.size(), static_cast<std::size_t>(dialog + 1)) << "nothing after the cancel";
    const auto mutations = mutationsOf(rig.card);
    EXPECT_EQ(mutations.size(), static_cast<std::size_t>(dialog)) << "no call after the cancel";
    if (dialog == 1) {
        EXPECT_EQ(mutations, (std::vector{CardEntry::ChangePin}));
    }
}

INSTANTIATE_TEST_SUITE_P(KeyUsePreparation, CancelAnywhere, ::testing::Values(0, 1),
                         [](const auto& info) { return info.param == 0 ? "FirstDialog" : "SecondDialog"; });

TEST(KeyUsePreparation, TimeoutIsEntryExpired)
{
    Rig rig{Scenarios::pinNeedsChangeChangeable()};
    rig.prompter.changes.push_back(PinChangePromptResult{PromptStatus::Timeout, std::nullopt, std::nullopt, ""});

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::EntryExpired);
    EXPECT_TRUE(mutationsOf(rig.card).empty());
}

TEST(KeyUsePreparation, BlockedWithoutHolderRecoveryNeverAsksForASecret)
{
    for (auto make : {&Scenarios::blockedPinIssuerRecovery, &Scenarios::blockedPinNoRecovery,
                      &Scenarios::blockedPinRecoveryUnknown, &Scenarios::blockedPinBlockedUnblockingCode}) {
        Rig rig{make()};

        (void)rig.prepare();

        EXPECT_FALSE(rig.prompter.askedForASecret());
        EXPECT_EQ(rig.manageAsked, 0) << "no step was in question";
        EXPECT_TRUE(mutationsOf(rig.card).empty());
    }
}

TEST(KeyUsePreparation, NoticeFailureDoesNotChangeTheOutcome)
{
    for (const auto answer : {PromptStatus::Ok, PromptStatus::Cancelled, PromptStatus::Timeout, PromptStatus::Error}) {
        Rig blocked{Scenarios::blockedPinNoRecovery()};
        blocked.prompter.noticeAnswer = answer;
        EXPECT_EQ(blocked.prepare().end, KeyUseEnd::PinBlocked);

        Rig pending{Scenarios::operationalPinKeyPendingNotActivatable()};
        pending.prompter.noticeAnswer = answer;
        EXPECT_EQ(pending.prepare().end, KeyUseEnd::KeyNotActive);
    }
}

TEST(KeyUsePreparation, PreparationIsChargedOncePerRequest)
{
    // A budget of exactly one unit: two steps and the notice that ends the
    // request on the third fit in it.
    Rig rig{Scenarios::blockedTransportPinKeyActivationFailsOnce()};
    int units = 1;
    rig.budget = [&units] { return units-- > 0; };
    rig.prompter.pins.push_back(oneSecret(Scenarios::kPukValue));
    rig.prompter.changes.push_back(twoSecrets(Scenarios::kTransportValue, Scenarios::kNewPinValue));

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::KeyNotActive);
    EXPECT_EQ(rig.charges, 1);
    EXPECT_EQ(rig.prompter.shown.size(), 3U);
    EXPECT_TRUE(rig.preparation->charged());

    Rig quiet{Scenarios::pinStateUnread()};
    quiet.budget = [] { return true; };
    EXPECT_EQ(quiet.prepare().end, KeyUseEnd::Ready);
    EXPECT_EQ(quiet.charges, 0) << "no dialog of the preparation: the PIN dialog is charged by the operation";
    EXPECT_FALSE(quiet.preparation->charged());
}

TEST(KeyUsePreparation, RateLimitedRequestOpensNoNotice)
{
    for (auto make : {&Scenarios::blockedPinNoRecovery, &Scenarios::pinNeedsChangeChangeable,
                      &Scenarios::operationalPinKeyPendingNotActivatable}) {
        Rig rig{make()};
        rig.budget = [] { return false; };

        const auto verdict = rig.prepare();

        EXPECT_EQ(verdict.end, KeyUseEnd::RateLimited);
        EXPECT_TRUE(rig.prompter.shown.empty());
        EXPECT_TRUE(mutationsOf(rig.card).empty());
    }
}

// The leave to take a step spends a unit of the client's credential changes;
// a request the budget of dialogs refuses spends none.
TEST(KeyUsePreparation, RateLimitedRequestSpendsNoUnitOfCredentialChanges)
{
    for (auto make : {&Scenarios::blockedPinHolderRecoveryResetOnly, &Scenarios::pinNeedsChangeChangeable,
                      &Scenarios::transportPinActivatableKeyActive, &Scenarios::operationalPinKeyPendingActivatable}) {
        Rig rig{make()};
        rig.budget = [] { return false; };

        const auto verdict = rig.prepare();

        EXPECT_EQ(verdict.end, KeyUseEnd::RateLimited);
        EXPECT_EQ(rig.manageAsked, 0);
        EXPECT_TRUE(rig.prompter.shown.empty());
    }
}

// Each notice that ends the request is named on its verdict, for the message
// the operation ends with.
TEST(KeyUsePreparation, VerdictNamesTheNoticeThatEndedIt)
{
    using LibreSCRS::PrompterWire::NoticeKind;
    const std::vector<std::pair<Scenarios::CardScenario (*)(), NoticeKind>> cases{
        {&Scenarios::blockedPinNoRecovery, NoticeKind::PinBlocked},
        {&Scenarios::pinNeedsChangeNotChangeable, NoticeKind::PinNeedsChange},
        {&Scenarios::transportPinNotActivatable, NoticeKind::PinTransport},
        {&Scenarios::operationalPinKeyPendingNotActivatable, NoticeKind::KeyNotActive},
    };
    for (const auto& [make, kind] : cases) {
        Rig rig{make()};

        const auto verdict = rig.prepare();

        EXPECT_EQ(verdict.notice, std::optional{kind});
    }
    Rig ready{Scenarios::operationalPinActiveKey()};
    EXPECT_EQ(ready.prepare().notice, std::nullopt);
}

TEST(KeyUsePreparation, EachStateNoStepMendsHasAMessageOfItsOwn)
{
    using LibreSCRS::PrompterWire::NoticeKind;
    const auto changed = keyUseMessage(NoticeKind::PinNeedsChange);
    const auto transport = keyUseMessage(NoticeKind::PinTransport);
    const auto inactive = keyUseMessage(NoticeKind::KeyNotActive);
    EXPECT_STREQ(changed.key, "op.pin_needs_change");
    EXPECT_STREQ(transport.key, "op.pin_transport");
    EXPECT_STREQ(inactive.key, "op.key_not_active");
}

namespace {

// The card's lists as the plugin gives them, with the read's decision that the
// rules of secure messaging hold: a session that carries none.
std::shared_ptr<const CardView> readUnderTheRules(const Scenarios::CardScenario& card)
{
    CardView::PluginView view;
    const auto& plugin = card.plugins.front();
    view.plugin = plugin;
    view.certificates = plugin->readCertificates(*card.session);
    view.keys = plugin->readKeys(*card.session);
    view.pins = plugin->getPINList(*card.session);
    return std::make_shared<const CardView>(std::vector{std::move(view)},
                                            CardView::ReadFacts{.underSecureMessagingRules = true});
}

} // namespace

class UnderSecureMessaging : public ::testing::TestWithParam<bool>
{};

TEST_P(UnderSecureMessaging, PreparationIsNeverOfferedUnderSecureMessaging)
{
    const bool channelOnTheSession = GetParam();
    for (auto make : {&Scenarios::blockedPinHolderRecoveryResetOnly, &Scenarios::pinNeedsChangeChangeable,
                      &Scenarios::transportPinActivatableKeyActive, &Scenarios::operationalPinKeyPendingActivatable}) {
        Rig rig{make()};
        // The plugin reads the state even so: the decision of the read, not
        // an empty list, is what keeps the step back.
        rig.card.plugin().script.readsStateUnderSecureMessaging = true;
        if (channelOnTheSession) {
            LibreSCRS::SmartCard::Testing::installStandInChannel(
                *rig.card.session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);
            rig.firstRead = rig.read();
            ASSERT_TRUE(rig.firstRead->underSecureMessagingRules());
        } else {
            rig.firstRead = readUnderTheRules(rig.card);
            ASSERT_FALSE(rig.card.session->carriesSecureMessaging());
        }

        (void)rig.prepare();

        EXPECT_FALSE(rig.prompter.askedForASecret());
        EXPECT_TRUE(mutationsOf(rig.card).empty());
        EXPECT_EQ(rig.readsAfterASteps, 0);
        EXPECT_EQ(rig.manageAsked, 0) << "no step is in question at all";
    }
}

INSTANTIATE_TEST_SUITE_P(KeyUsePreparation, UnderSecureMessaging, ::testing::Bool(),
                         [](const auto& info) { return info.param ? "ChannelOnTheSession" : "DecisionOfTheRead"; });

namespace {

// A read under the rules of secure messaging as the plugins make it: the key
// and its certificate, and no PIN listed.
std::shared_ptr<const CardView> readUnderTheRulesListingNoPin(const Scenarios::CardScenario& card)
{
    CardView::PluginView view;
    const auto& plugin = card.plugins.front();
    view.plugin = plugin;
    view.certificates = plugin->readCertificates(*card.session);
    view.keys = plugin->readKeys(*card.session);
    return std::make_shared<const CardView>(std::vector{std::move(view)},
                                            CardView::ReadFacts{.underSecureMessagingRules = true});
}

// A listing of @p card's PIN, made in another session.
CredentialSnapshot listedSignPin(const Scenarios::CardScenario& card)
{
    return ListedPin::listing(card.pin, card.key);
}

} // namespace

TEST(KeyUsePreparation, PromptUnderSecureMessagingNamesThePinAsTheListingDid)
{
    Rig rig{Scenarios::operationalPinActiveKey()};
    rig.firstRead = readUnderTheRulesListingNoPin(rig.card);
    rig.listing = listedSignPin(rig.card);

    const auto verdict = rig.prepare();

    ASSERT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_EQ(verdict.prompt.pinKind, "sign");
    EXPECT_EQ(verdict.prompt.pinId, pinIdText(rig.card.pin).value());
    EXPECT_EQ(verdict.prompt.pinLabel, ListedPin::kLabel);
    EXPECT_EQ(verdict.prompt.minLength, 5U);
    EXPECT_EQ(verdict.prompt.maxLength, 9U);
    EXPECT_EQ(verdict.prompt.retriesLeft, std::nullopt) << "a count of tries from another session is never shown";
    EXPECT_EQ(verdict.prompt.retriesMax, std::nullopt);
}

TEST(KeyUsePreparation, PromptUnderSecureMessagingWithoutAListingNamesAPinOfUnknownKind)
{
    Rig rig{Scenarios::operationalPinActiveKey()};
    rig.firstRead = readUnderTheRulesListingNoPin(rig.card);

    const auto verdict = rig.prepare();

    ASSERT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_EQ(verdict.prompt.pinKind, "unknown");
    EXPECT_EQ(verdict.prompt.pinId, pinIdText(rig.card.pin).value());
    EXPECT_TRUE(verdict.prompt.pinLabel.empty());
    EXPECT_EQ(verdict.prompt.minLength, 0U);

    // A listing that does not name the PIN names nothing either.
    Rig other{Scenarios::operationalPinActiveKey()};
    other.firstRead = readUnderTheRulesListingNoPin(other.card);
    other.listing = CredentialSnapshot{};
    EXPECT_EQ(other.prepare().prompt.pinKind, "unknown");
}

// A listed PIN of the same name that protects another key is another card's,
// or another plugin's: it lends the dialog neither its kind nor its label.
TEST(KeyUsePreparation, PromptUnderSecureMessagingTakesNothingFromARecordOfAnotherKey)
{
    Rig rig{Scenarios::operationalPinActiveKey()};
    rig.firstRead = readUnderTheRulesListingNoPin(rig.card);
    LibreSCRS::Plugin::KeyId elsewhere;
    elsewhere.bytes.fill(0x5A);
    ASSERT_NE(elsewhere, rig.card.key);
    rig.listing = ListedPin::listing(rig.card.pin, elsewhere);

    const auto verdict = rig.prepare();

    ASSERT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_EQ(verdict.prompt.pinKind, "unknown");
    EXPECT_EQ(verdict.prompt.pinId, pinIdText(rig.card.pin).value()) << "the key's own record names its PIN";
    EXPECT_TRUE(verdict.prompt.pinLabel.empty());
    EXPECT_EQ(verdict.prompt.minLength, 0U);
    EXPECT_EQ(verdict.prompt.maxLength, 0U);
}

// Two listed records of the key's PIN that both protect the key leave it open
// which one is the card's: the dialog takes neither, and says only what the
// key itself does, as with no listing at all.
TEST(KeyUsePreparation, PromptUnderSecureMessagingTakesNothingFromTwoRecordsOfTheKeysPin)
{
    Rig bare{Scenarios::operationalPinActiveKey()};
    bare.firstRead = readUnderTheRulesListingNoPin(bare.card);
    const auto keyOnly = bare.prepare();
    ASSERT_EQ(keyOnly.end, KeyUseEnd::Ready);

    Rig rig{Scenarios::operationalPinActiveKey()};
    rig.firstRead = readUnderTheRulesListingNoPin(rig.card);
    rig.listing = listedSignPin(rig.card);
    CredentialRecord twin = rig.listing->records.front();
    twin.kind = "user";
    twin.label = "The same PIN, listed again";
    twin.minLength = 4;
    twin.maxLength = 4;
    rig.listing->records.push_back(std::move(twin));

    const auto verdict = rig.prepare();

    ASSERT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_GE(rig.listingAsked, 1) << "the listing was consulted";
    const auto& prompt = verdict.prompt;
    EXPECT_EQ(prompt.pinKind, "unknown");
    EXPECT_EQ(prompt.pinId, pinIdText(rig.card.pin).value()) << "the key's own record names its PIN";
    EXPECT_TRUE(prompt.pinLabel.empty());
    EXPECT_EQ(prompt.minLength, 0U);
    EXPECT_EQ(prompt.maxLength, 0U);
    EXPECT_EQ(prompt.retriesLeft, std::nullopt);
    EXPECT_EQ(prompt.retriesMax, std::nullopt);
    EXPECT_EQ(prompt.keyLabel, keyOnly.prompt.keyLabel);
    EXPECT_EQ(prompt.cardLabel, keyOnly.prompt.cardLabel);
    EXPECT_EQ(prompt.pinId, keyOnly.prompt.pinId);
}

TEST(KeyUsePreparation, PromptOutsideSecureMessagingIsTheReadsNotTheListings)
{
    Rig rig{Scenarios::operationalPinActiveKey()};
    rig.listing = listedSignPin(rig.card);

    const auto verdict = rig.prepare();

    ASSERT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_EQ(verdict.prompt.pinLabel, "Signature PIN");
    EXPECT_EQ(verdict.prompt.retriesLeft, std::optional<std::uint32_t>{3});
    EXPECT_EQ(rig.listingAsked, 0);
}

TEST(KeyUsePreparation, PromptCarriesNoCountOfTriesUnderSecureMessaging)
{
    Rig rig{Scenarios::operationalPinActiveKey()};
    rig.card.plugin().script.readsStateUnderSecureMessaging = true;
    rig.firstRead = readUnderTheRules(rig.card);

    const auto verdict = rig.prepare();

    ASSERT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_EQ(verdict.prompt.retriesLeft, std::nullopt);
    EXPECT_EQ(verdict.prompt.retriesMax, std::nullopt);

    Rig plain{Scenarios::operationalPinActiveKey()};
    const auto outside = plain.prepare();
    ASSERT_EQ(outside.end, KeyUseEnd::Ready);
    EXPECT_EQ(outside.prompt.retriesLeft, std::optional<std::uint32_t>{3});
}

TEST(KeyUsePreparation, CardIsReadAgainAfterEachPreparationStep)
{
    Rig rig{changeThenActivateKey()};
    scriptChangeThenActivateKey(rig.prompter);

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_EQ(rig.preparation->stepsTaken(), 2);
    EXPECT_EQ(rig.readsAfterASteps, 2);
    EXPECT_EQ(mutationsOf(rig.card), (std::vector{CardEntry::ChangePin, CardEntry::ActivateSigningKey}));
}

// --- the leave to manage the card's PINs -------------------------------------

struct DeniedCase
{
    std::string name;
    Scenarios::CardScenario (*make)();
    NoticeKind notice;
    KeyUseEnd end;
};

class DeniedByTheManageGate : public ::testing::TestWithParam<DeniedCase>
{};

TEST_P(DeniedByTheManageGate, PreparationDeniedByTheManageGateShowsANoticeAndAsksNoSecret)
{
    Rig rig{GetParam().make()};
    rig.mayManage = [] { return false; };

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, GetParam().end);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.front().notice, GetParam().notice);
    EXPECT_EQ(rig.manageAsked, 1);
    EXPECT_TRUE(mutationsOf(rig.card).empty());
    EXPECT_FALSE(rig.preparation->reachedCard());
}

INSTANTIATE_TEST_SUITE_P(KeyUsePreparation, DeniedByTheManageGate,
                         ::testing::Values(DeniedCase{"Unblock", &Scenarios::blockedPinHolderRecoveryResetOnly,
                                                      NoticeKind::PinBlocked, KeyUseEnd::PinBlocked},
                                           DeniedCase{"Change", &Scenarios::pinNeedsChangeChangeable,
                                                      NoticeKind::PinNeedsChange, KeyUseEnd::KeyNotActive},
                                           DeniedCase{"ActivatePin", &Scenarios::transportPinActivatableKeyActive,
                                                      NoticeKind::PinTransport, KeyUseEnd::KeyNotActive},
                                           DeniedCase{"ActivateKey", &Scenarios::operationalPinKeyPendingActivatable,
                                                      NoticeKind::KeyNotActive, KeyUseEnd::KeyNotActive}),
                         [](const auto& info) { return info.param.name; });

TEST(KeyUsePreparation, ManageGateIsAskedLazilyAndAtMostOnce)
{
    Rig usable{Scenarios::operationalPinActiveKey()};
    EXPECT_EQ(usable.prepare().end, KeyUseEnd::Ready);
    EXPECT_EQ(usable.manageAsked, 0);

    Rig chain{changeThenActivateKey()};
    scriptChangeThenActivateKey(chain.prompter);
    EXPECT_EQ(chain.prepare().end, KeyUseEnd::Ready);
    EXPECT_EQ(chain.preparation->stepsTaken(), 2);
    EXPECT_EQ(chain.manageAsked, 1);
    // A later read in the same request asks no more.
    EXPECT_EQ(chain.preparation->prepare(chain.read()).end, KeyUseEnd::Ready);
    EXPECT_EQ(chain.manageAsked, 1);
}

TEST(KeyUsePreparation, UnwiredManageGateDenies)
{
    Rig rig{Scenarios::pinNeedsChangeChangeable()};
    rig.mayManage = {};

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::KeyNotActive);
    ASSERT_EQ(rig.prompter.kinds(), (std::vector{Kind::Notice}));
    EXPECT_EQ(rig.prompter.shown.front().notice, NoticeKind::PinNeedsChange);
    EXPECT_TRUE(mutationsOf(rig.card).empty());
}

// --- an operation that is the activation of its key --------------------------

TEST(KeyUsePreparation, KeyTheOperationActivatesIsReadyRatherThanAStep)
{
    Rig rig{Scenarios::operationalPinKeyPendingActivatable()};
    rig.activatesTheKey = true;

    const auto verdict = rig.prepare();

    EXPECT_EQ(verdict.end, KeyUseEnd::Ready);
    EXPECT_FALSE(verdict.keyActivated);
    EXPECT_TRUE(rig.prompter.shown.empty());
    EXPECT_EQ(rig.manageAsked, 0);
}
