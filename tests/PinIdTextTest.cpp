// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The text a PIN goes by on the wire: one string per PinId, a different one for
// every different PinId, and none at all for a PinId that names nothing.
#include <LibreSCRS/Agent/value/PinIdText.h>

#include <LibreSCRS/Plugin/KeyIdentity.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

using LibreSCRS::Agent::pinIdText;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinScope;

PinId global(std::uint8_t reference)
{
    return PinId{.reference = reference, .scope = PinScope::Global, .dfPath = {}};
}
PinId application(std::uint8_t reference)
{
    return PinId{.reference = reference, .scope = PinScope::Application, .dfPath = {}};
}
PinId inDf(std::uint8_t reference, std::vector<std::uint8_t> path)
{
    return PinId{.reference = reference, .scope = PinScope::Df, .dfPath = std::move(path)};
}

// Every PinId here has a name; no two are equal.
std::vector<PinId> namedPins()
{
    return {
        global(0x00),
        global(0x01),
        global(0x92),
        global(0xFF),
        application(0x00),
        application(0x01),
        application(0x92),
        application(0xFF),
        inDf(0x92, {0x0D, 0xF5}),
        inDf(0x92, {0x0D, 0xF6}),
        inDf(0x01, {0x0D, 0xF5}),
        inDf(0x92, {0x50, 0x15, 0x0D, 0xF5}),
        inDf(0x92, {0x0A, 0x00}),
        inDf(0x92, {0xA0, 0x00}),
        inDf(0x00, {0x00, 0x00}),
        inDf(0xFF, {0xFF, 0xFF}),
    };
}

TEST(PinIdText, GlobalPinIsItsReference)
{
    EXPECT_EQ(pinIdText(global(0x92)), "0x92");
}

TEST(PinIdText, ApplicationPinCarriesTheApplicationMark)
{
    EXPECT_EQ(pinIdText(application(0x92)), "0x92@app");
}

TEST(PinIdText, PinOfAnotherDirectoryCarriesItsPath)
{
    EXPECT_EQ(pinIdText(inDf(0x92, {0x0D, 0xF5})), "0x92@0df5");
    EXPECT_EQ(pinIdText(inDf(0x92, {0x50, 0x15, 0x0D, 0xF5})), "0x92@50150df5");
}

TEST(PinIdText, ReferenceIsTwoLowerCaseHexDigits)
{
    EXPECT_EQ(pinIdText(global(0x00)), "0x00");
    EXPECT_EQ(pinIdText(global(0x0A)), "0x0a");
    EXPECT_EQ(pinIdText(global(0xFF)), "0xff");
    EXPECT_EQ(pinIdText(inDf(0xAB, {0xCD, 0xEF})), "0xab@cdef");
}

TEST(PinIdText, SameReferenceInTwoDirectoriesIsTwoTexts)
{
    const auto first = pinIdText(inDf(0x92, {0x0D, 0xF5}));
    const auto second = pinIdText(inDf(0x92, {0x0D, 0xF6}));
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    EXPECT_NE(*first, *second);
}

TEST(PinIdText, SameReferenceUnderThreeScopesIsThreeTexts)
{
    const auto asGlobal = pinIdText(global(0x92));
    const auto asApplication = pinIdText(application(0x92));
    const auto asDf = pinIdText(inDf(0x92, {0x0D, 0xF5}));
    ASSERT_TRUE(asGlobal && asApplication && asDf);
    EXPECT_NE(*asGlobal, *asApplication);
    EXPECT_NE(*asGlobal, *asDf);
    EXPECT_NE(*asApplication, *asDf);
}

TEST(PinIdText, DirectoryPinWithoutAPathHasNoText)
{
    EXPECT_EQ(pinIdText(inDf(0x92, {})), std::nullopt);
}

// A path belongs to the directory scope alone. A PinId of another scope that
// carries one is not the form a plugin publishes; giving it the text of the
// PinId without the path would name two different PinIds alike.
TEST(PinIdText, PathOutsideTheDirectoryScopeHasNoText)
{
    EXPECT_EQ(pinIdText(PinId{.reference = 0x92, .scope = PinScope::Global, .dfPath = {0x0D, 0xF5}}), std::nullopt);
    EXPECT_EQ(pinIdText(PinId{.reference = 0x92, .scope = PinScope::Application, .dfPath = {0x0D, 0xF5}}),
              std::nullopt);
}

TEST(PinIdText, ScopeTheCoderDoesNotKnowHasNoText)
{
    EXPECT_EQ(pinIdText(PinId{.reference = 0x92, .scope = static_cast<PinScope>(0x7F), .dfPath = {}}), std::nullopt);
}

TEST(PinIdText, EqualPinIdsGiveEqualTexts)
{
    const auto pins = namedPins();
    const auto again = namedPins();
    for (std::size_t i = 0; i < pins.size(); ++i) {
        ASSERT_EQ(pins[i], again[i]);
        EXPECT_EQ(pinIdText(pins[i]), pinIdText(again[i])) << "row " << i;
    }
}

TEST(PinIdText, DifferentPinIdsGiveDifferentTexts)
{
    const auto pins = namedPins();
    for (std::size_t i = 0; i < pins.size(); ++i) {
        const auto left = pinIdText(pins[i]);
        ASSERT_TRUE(left.has_value()) << "row " << i;
        for (std::size_t j = i + 1; j < pins.size(); ++j) {
            ASSERT_NE(pins[i], pins[j]) << "rows " << i << " and " << j << " are the same PinId";
            EXPECT_NE(left, pinIdText(pins[j])) << "rows " << i << " and " << j << " share the text " << *left;
        }
    }
}

// Every reference byte, under every scope: 768 PinIds, 768 texts.
TEST(PinIdText, EveryReferenceUnderEveryScopeHasItsOwnText)
{
    std::vector<std::string> texts;
    for (int reference = 0; reference <= 0xFF; ++reference) {
        const auto byte = static_cast<std::uint8_t>(reference);
        for (const PinId& pin : {global(byte), application(byte), inDf(byte, {0x0D, 0xF5})}) {
            const auto text = pinIdText(pin);
            ASSERT_TRUE(text.has_value()) << "reference " << reference;
            texts.push_back(*text);
        }
    }
    std::ranges::sort(texts);
    EXPECT_EQ(std::ranges::adjacent_find(texts), texts.end());
    EXPECT_EQ(texts.size(), 768U);
}

} // namespace
