// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The prompter vocabulary every host and every prompter shares. The
// expectations are literals: a prompter built from another tree speaks these
// exact words, so the test must not derive them from the code under test.
#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include "operations/PromptContext.h"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <string_view>
#include <utility>

namespace {

using LibreSCRS::Agent::PromptStatus;
using LibreSCRS::Agent::promptStatusFor;
using LibreSCRS::Agent::Operations::PromptKind;
using LibreSCRS::PrompterWire::PromptReplyStatus;
using namespace std::string_view_literals;

namespace PW = LibreSCRS::PrompterWire;

TEST(PrompterVocabulary, ASecretIsBoundedAtEightKibibytes)
{
    EXPECT_EQ(PW::kMaxSecretBytes, 8U * 1024U);
}

TEST(PrompterVocabulary, EveryReplyStatusHasItsWordAndBack)
{
    constexpr std::array table{
        std::pair{PromptReplyStatus::Ok, "ok"sv},
        std::pair{PromptReplyStatus::Cancelled, "cancelled"sv},
        std::pair{PromptReplyStatus::Error, "error"sv},
        std::pair{PromptReplyStatus::Unauthorized, "unauthorized"sv},
        std::pair{PromptReplyStatus::Timeout, "timeout"sv},
        std::pair{PromptReplyStatus::OkMrz, "ok_mrz"sv},
        std::pair{PromptReplyStatus::OkNoNew, "ok_no_new"sv},
    };
    ASSERT_EQ(table.size(), static_cast<std::size_t>(PromptReplyStatus::OkNoNew) + 1) << "a status is missing";
    for (std::size_t i = 0; i < table.size(); ++i) {
        const auto [status, word] = table[i];
        EXPECT_EQ(static_cast<std::size_t>(status), i) << "row " << i << " is out of order";
        EXPECT_EQ(PW::replyStatusToken(status), word);
        EXPECT_EQ(PW::replyStatusFromToken(word), status) << word;
    }
}

TEST(PrompterVocabulary, AWordNobodyDefinedIsNoStatus)
{
    EXPECT_EQ(PW::replyStatusFromToken("OK"), std::nullopt);
    EXPECT_EQ(PW::replyStatusFromToken(""), std::nullopt);
    EXPECT_EQ(PW::replyStatusFromToken("ok_can"), std::nullopt);
}

TEST(PrompterVocabulary, EveryKindHasItsWordAndBack)
{
    constexpr std::array table{
        std::pair{PromptKind::Pin, "pin"sv},
        std::pair{PromptKind::Can, "can"sv},
        std::pair{PromptKind::Mrz, "mrz"sv},
        std::pair{PromptKind::ChangePin, "change_pin"sv},
    };
    ASSERT_EQ(table.size(), static_cast<std::size_t>(PromptKind::ChangePin) + 1) << "a kind is missing";
    for (const auto& [kind, word] : table) {
        EXPECT_EQ(PW::kindToken(kind), word);
        EXPECT_EQ(PW::kindFromToken(word), kind) << word;
    }
    EXPECT_EQ(PW::kindFromToken("passport"), std::nullopt);
    // A notice collects nothing, so it is no secret kind: its own words are
    // the notice kinds.
    EXPECT_TRUE(PW::kindToken(PromptKind::Notice).empty());
    EXPECT_EQ(PW::kindFromToken("notice"), std::nullopt);
    EXPECT_EQ(PW::kindFromToken(""), std::nullopt);
    // An unknown alternative kind grants no time, rather than some default.
    EXPECT_EQ(LibreSCRS::Agent::Operations::deadlineForWireKind("passport"), 0U);
    EXPECT_EQ(LibreSCRS::Agent::Operations::deadlineForWireKind("mrz"), 300'000U);
}

TEST(PrompterVocabulary, EveryReplyMeansOneOutcome)
{
    struct Row
    {
        PromptReplyStatus reply;
        bool mrzOffered;
        PromptStatus want;
    };
    constexpr std::array table{
        Row{PromptReplyStatus::Ok, false, PromptStatus::Ok},
        Row{PromptReplyStatus::Ok, true, PromptStatus::Ok},
        Row{PromptReplyStatus::Cancelled, false, PromptStatus::Cancelled},
        Row{PromptReplyStatus::Error, false, PromptStatus::Error},
        // The prompter refusing the agent is a misconfiguration, not success.
        Row{PromptReplyStatus::Unauthorized, false, PromptStatus::Error},
        // The clock, not the holder.
        Row{PromptReplyStatus::Timeout, false, PromptStatus::Timeout},
        Row{PromptReplyStatus::OkMrz, true, PromptStatus::Ok},
        // Nobody offered the MRZ form, so there is no slot for an MRZ.
        Row{PromptReplyStatus::OkMrz, false, PromptStatus::Error},
        // A single field has no new PIN to leave unentered.
        Row{PromptReplyStatus::OkNoNew, false, PromptStatus::Error},
        Row{PromptReplyStatus::OkNoNew, true, PromptStatus::Error},
    };
    for (const auto& row : table) {
        EXPECT_EQ(promptStatusFor(row.reply, row.mrzOffered), row.want)
            << PW::replyStatusToken(row.reply) << " offered=" << row.mrzOffered;
    }
}

TEST(PrompterVocabulary, EveryPurposeHasItsWordAndBack)
{
    using PW::PromptPurpose;
    constexpr std::array table{
        std::pair{PromptPurpose::Use, "use"sv},
        std::pair{PromptPurpose::Change, "change"sv},
        std::pair{PromptPurpose::ActivatePin, "activate_pin"sv},
        std::pair{PromptPurpose::Unblock, "unblock"sv},
        std::pair{PromptPurpose::ActivateKey, "activate_key"sv},
    };
    ASSERT_EQ(table.size(), static_cast<std::size_t>(PromptPurpose::ActivateKey) + 1) << "a purpose is missing";
    for (const auto& [purpose, word] : table) {
        EXPECT_EQ(PW::purposeToken(purpose), word);
        EXPECT_EQ(PW::purposeFromToken(word), purpose) << word;
    }
    EXPECT_EQ(PW::purposeFromToken(""), std::nullopt);
    EXPECT_EQ(PW::purposeFromToken("Use"), std::nullopt);
    EXPECT_EQ(PW::purposeFromToken("sign"), std::nullopt);
}

// Which form each purpose is asked in: the PUK alone or the key's PIN in one
// field, an old or transport PIN and a new one in two.
TEST(PrompterVocabulary, EachPurposeFitsItsForm)
{
    using PW::PromptPurpose;
    struct Row
    {
        PromptPurpose purpose;
        bool singleField;
        bool changeForm;
    };
    constexpr std::array table{
        Row{PromptPurpose::Use, true, false},         Row{PromptPurpose::ActivateKey, true, false},
        Row{PromptPurpose::Unblock, true, true},      Row{PromptPurpose::Change, false, true},
        Row{PromptPurpose::ActivatePin, false, true},
    };
    for (const auto& row : table) {
        EXPECT_EQ(PW::purposeFitsKind(row.purpose, PromptKind::Pin), row.singleField) << PW::purposeToken(row.purpose);
        EXPECT_EQ(PW::purposeFitsKind(row.purpose, PromptKind::ChangePin), row.changeForm)
            << PW::purposeToken(row.purpose);
        for (const auto other : {PromptKind::Can, PromptKind::Mrz, PromptKind::Notice}) {
            EXPECT_FALSE(PW::purposeFitsKind(row.purpose, other)) << "only a PIN dialog carries a purpose";
        }
    }
}

TEST(PrompterVocabulary, EveryNoticeKindHasItsWordAndBack)
{
    using PW::NoticeKind;
    constexpr std::array table{
        std::pair{NoticeKind::PinBlocked, "pin_blocked"sv},
        std::pair{NoticeKind::PinNeedsChange, "pin_needs_change"sv},
        std::pair{NoticeKind::PinTransport, "pin_transport"sv},
        std::pair{NoticeKind::KeyNotActive, "key_not_active"sv},
    };
    ASSERT_EQ(table.size(), static_cast<std::size_t>(NoticeKind::KeyNotActive) + 1) << "a notice kind is missing";
    for (const auto& [kind, word] : table) {
        EXPECT_EQ(PW::noticeKindToken(kind), word);
        EXPECT_EQ(PW::noticeKindFromToken(word), kind) << word;
    }
    EXPECT_EQ(PW::noticeKindFromToken("pin"), std::nullopt);
}

TEST(PrompterVocabulary, KeyActivationHasItsTwoWords)
{
    EXPECT_EQ(PW::keyActivationToken(PW::KeyActivation::Included), "included"sv);
    EXPECT_EQ(PW::keyActivationToken(PW::KeyActivation::NotAvailable), "not_available"sv);
    EXPECT_EQ(PW::keyActivationFromToken("included"), PW::KeyActivation::Included);
    EXPECT_EQ(PW::keyActivationFromToken("not_available"), PW::KeyActivation::NotAvailable);
    EXPECT_EQ(PW::keyActivationFromToken("yes"), std::nullopt);
}

// "Keep the current PIN" is success only for the request that offered it.
TEST(PrompterVocabulary, AChangeReplyMeansOneOutcome)
{
    using LibreSCRS::Agent::pinChangeStatusFor;
    struct Row
    {
        PromptReplyStatus reply;
        bool newPinOptional;
        PromptStatus want;
    };
    constexpr std::array table{
        Row{PromptReplyStatus::Ok, false, PromptStatus::Ok},
        Row{PromptReplyStatus::Ok, true, PromptStatus::Ok},
        Row{PromptReplyStatus::OkNoNew, true, PromptStatus::Ok},
        Row{PromptReplyStatus::OkNoNew, false, PromptStatus::Error},
        Row{PromptReplyStatus::Cancelled, false, PromptStatus::Cancelled},
        Row{PromptReplyStatus::Timeout, true, PromptStatus::Timeout},
        Row{PromptReplyStatus::Error, true, PromptStatus::Error},
        Row{PromptReplyStatus::Unauthorized, false, PromptStatus::Error},
        // The change form has no MRZ.
        Row{PromptReplyStatus::OkMrz, true, PromptStatus::Error},
    };
    for (const auto& row : table) {
        EXPECT_EQ(pinChangeStatusFor(row.reply, row.newPinOptional), row.want)
            << PW::replyStatusToken(row.reply) << " optional=" << row.newPinOptional;
    }
}

} // namespace
