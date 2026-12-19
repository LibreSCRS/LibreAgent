// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include <LibreSCRS/AgentClient/CredentialTypes.h>

#include <QByteArray>
#include <QList>
#include <QVariant>
#include <QVariantMap>

#include <gtest/gtest.h>

using namespace LibreSCRS::AgentClient;

TEST(CredentialTypes, RecordParsesFullRecord)
{
    QVariantMap m;
    m[QStringLiteral("id")] = QStringLiteral("user:0x86");
    m[QStringLiteral("label")] = QStringLiteral("User PIN");
    m[QStringLiteral("kind")] = QStringLiteral("user");
    m[QStringLiteral("state")] = QStringLiteral("operational");
    m[QStringLiteral("retries_left")] = 3;
    m[QStringLiteral("retries_max")] = 3;
    m[QStringLiteral("can_change")] = true;
    m[QStringLiteral("unblockable")] = true;
    m[QStringLiteral("activatable")] = false;
    m[QStringLiteral("recovery")] = QStringLiteral("holderViaPuk");
    m[QStringLiteral("protects")] = QVariant::fromValue(QList<QByteArray>{QByteArray(32, '\x01')});
    m[QStringLiteral("unblocked_by")] = QStringLiteral("0x93");
    const CredentialRecord r = CredentialRecord::fromVariantMap(m);
    EXPECT_EQ(r.id, QStringLiteral("user:0x86"));
    EXPECT_EQ(r.kind, CredentialKind::User);
    EXPECT_EQ(r.state, CredentialState::Operational);
    ASSERT_TRUE(r.retriesLeft.has_value());
    EXPECT_EQ(*r.retriesLeft, 3);
    EXPECT_TRUE(r.canChange);
    EXPECT_TRUE(r.unblockable);
    EXPECT_EQ(r.recovery, RecoveryPath::HolderViaPuk);
    EXPECT_EQ(r.protects, QList<QByteArray>{QByteArray(32, '\x01')});
    EXPECT_EQ(r.unblockedBy, std::optional<QString>(QStringLiteral("0x93")));
    EXPECT_TRUE(r.extra.isEmpty()); // every key above is a consumed, typed key
}

TEST(CredentialTypes, OmittedIntsStayNullopt)
{
    QVariantMap m;
    m[QStringLiteral("id")] = QStringLiteral("puk:0x93");
    m[QStringLiteral("kind")] = QStringLiteral("puk");
    m[QStringLiteral("state")] = QStringLiteral("operational");
    m[QStringLiteral("can_change")] = false;
    m[QStringLiteral("unblockable")] = false;
    m[QStringLiteral("activatable")] = false;
    m[QStringLiteral("protects")] = QVariant::fromValue(QList<QByteArray>{});
    const CredentialRecord r = CredentialRecord::fromVariantMap(m);
    EXPECT_FALSE(r.retriesLeft.has_value());
    EXPECT_FALSE(r.unblockedBy.has_value());
    EXPECT_TRUE(r.protects.isEmpty());
    EXPECT_FALSE(r.usesLeft.has_value());
    EXPECT_FALSE(r.usesMax.has_value());
    EXPECT_EQ(r.kind, CredentialKind::Puk);
}

TEST(CredentialTypes, UnknownTokensAreSafe)
{
    QVariantMap m;
    m[QStringLiteral("kind")] = QStringLiteral("wat");
    m[QStringLiteral("state")] = QStringLiteral("nope");
    m[QStringLiteral("recovery")] = QStringLiteral("??");
    const CredentialRecord r = CredentialRecord::fromVariantMap(m);
    EXPECT_EQ(r.kind, CredentialKind::Unknown);
    EXPECT_EQ(r.state, CredentialState::Unknown);
    EXPECT_EQ(r.recovery, RecoveryPath::Unknown);
}

TEST(CredentialTypes, PinResultParses)
{
    QVariantMap m;
    m[QStringLiteral("outcome")] = QStringLiteral("invalidPin");
    m[QStringLiteral("retries_left")] = 2;
    m[QStringLiteral("blocked")] = false;
    const PinResult r = PinResult::fromVariantMap(m);
    EXPECT_EQ(r.outcome, CredentialOutcome::InvalidPin);
    ASSERT_TRUE(r.retriesLeft.has_value());
    EXPECT_EQ(*r.retriesLeft, 2);
    EXPECT_FALSE(r.blocked);
    EXPECT_FALSE(r.pinStateAfter.has_value()) << "an absent state stays absent, never Unknown";
}

// The key-activation members a PIN record carried before the key record
// existed are not read into the record any more: a stray one is an unknown
// key and lands in `extra` like every other.
TEST(CredentialTypes, KeyActivationLivesOnTheKeyRecord)
{
    QVariantMap m;
    m[QStringLiteral("id")] = QStringLiteral("0x92@0df5");
    m[QStringLiteral("key_activation_pending")] = true;
    const CredentialRecord r = CredentialRecord::fromVariantMap(m);
    EXPECT_TRUE(r.extra.contains(QStringLiteral("key_activation_pending")));
}

// Wire-key drift guard: the snake_case key strings below are the VERBATIM
// record/result key set of the frozen credential wire contract — both wires
// carry the same spellings, and this client mirrors them by hand, so the
// production demarshaller and ordinary self-consistent fixtures could drift
// TOGETHER; this fixture freezes the contract spelling. Every key carries a
// non-default value and every demarshaled field must come back non-default —
// a client-side key rename (e.g. reading "retriesLeft" where the agent emits
// "retries_left") fails loudly here while passing every self-consistent test.
// Keep byte-identical to the contract.
TEST(CredentialTypes, ContractVerbatimRecordKeySetDemarshalsEveryFieldNonDefault)
{
    const QVariantMap wire{
        {QStringLiteral("id"), QStringLiteral("user:0x86")},
        {QStringLiteral("label"), QStringLiteral("User PIN")},
        {QStringLiteral("kind"), QStringLiteral("user")},
        {QStringLiteral("state"), QStringLiteral("operational")},
        {QStringLiteral("retries_left"), 3},
        {QStringLiteral("retries_max"), 5},
        {QStringLiteral("uses_left"), 28},
        {QStringLiteral("uses_max"), 40},
        {QStringLiteral("unblocks_left"), 19},
        {QStringLiteral("can_change"), true},
        {QStringLiteral("unblockable"), true},
        {QStringLiteral("activatable"), true},
        {QStringLiteral("recovery"), QStringLiteral("holderViaPuk")},
        {QStringLiteral("protects"),
         QVariant::fromValue(QList<QByteArray>{QByteArray(32, '\x0a'), QByteArray(32, '\x0b')})},
        {QStringLiteral("unblocked_by"), QStringLiteral("0x93@0df5")},
        {QStringLiteral("blocked_guidance_key"), QStringLiteral("librescrs.pin.blocked.issuer")},
        {QStringLiteral("blocked_guidance_fallback"), QStringLiteral("Contact the issuer.")},
    };
    const CredentialRecord r = CredentialRecord::fromVariantMap(wire);
    EXPECT_EQ(r.id, QStringLiteral("user:0x86"));
    EXPECT_EQ(r.label, QStringLiteral("User PIN"));
    EXPECT_EQ(r.kind, CredentialKind::User);
    EXPECT_EQ(r.state, CredentialState::Operational);
    ASSERT_TRUE(r.retriesLeft && r.retriesMax && r.usesLeft && r.usesMax && r.unblocksLeft);
    EXPECT_EQ(*r.retriesLeft, 3);
    EXPECT_EQ(*r.retriesMax, 5);
    EXPECT_EQ(*r.usesLeft, 28);
    EXPECT_EQ(*r.usesMax, 40);
    EXPECT_EQ(*r.unblocksLeft, 19);
    EXPECT_TRUE(r.canChange);
    EXPECT_TRUE(r.unblockable);
    EXPECT_TRUE(r.activatable);
    EXPECT_EQ(r.recovery, RecoveryPath::HolderViaPuk);
    EXPECT_EQ(r.protects, (QList<QByteArray>{QByteArray(32, '\x0a'), QByteArray(32, '\x0b')}));
    EXPECT_EQ(r.unblockedBy, std::optional<QString>(QStringLiteral("0x93@0df5")));
    ASSERT_TRUE(r.blockedGuidanceKey && r.blockedGuidanceFallback);
    EXPECT_EQ(*r.blockedGuidanceKey, QStringLiteral("librescrs.pin.blocked.issuer"));
    EXPECT_EQ(*r.blockedGuidanceFallback, QStringLiteral("Contact the issuer."));
    EXPECT_TRUE(r.extra.isEmpty()); // the full consumed key set leaves no leftovers
}

// The result half of the guard above: the uniform mutation-result key set,
// contract-verbatim, every field non-default. Its own case rather than more
// keys in the record fixture, because the two maps travel on different wire
// messages and can drift independently.
TEST(CredentialTypes, ContractVerbatimResultKeySetDemarshalsEveryFieldNonDefault)
{
    const QVariantMap wire{
        {QStringLiteral("outcome"), QStringLiteral("invalidPin")},
        {QStringLiteral("retries_left"), 2},
        {QStringLiteral("blocked"), true},
        {QStringLiteral("pin_state_after"), QStringLiteral("blocked")},
    };
    const PinResult r = PinResult::fromVariantMap(wire);
    EXPECT_EQ(r.outcome, CredentialOutcome::InvalidPin);
    ASSERT_TRUE(r.retriesLeft.has_value());
    EXPECT_EQ(*r.retriesLeft, 2);
    EXPECT_TRUE(r.blocked);
    EXPECT_EQ(r.pinStateAfter, std::optional<CredentialState>(CredentialState::Blocked));
    EXPECT_TRUE(r.extra.isEmpty()); // the full consumed key set leaves no leftovers
}

// Append-only wire growth: keys this client build does not know must reach
// the consumer via the `extra` pass-through, never be dropped.
TEST(CredentialTypes, UnknownKeysPassThroughExtra)
{
    QVariantMap m;
    m[QStringLiteral("id")] = QStringLiteral("user:0x86");
    m[QStringLiteral("kind")] = QStringLiteral("user");
    m[QStringLiteral("some_future_counter")] = 7;
    const CredentialRecord r = CredentialRecord::fromVariantMap(m);
    EXPECT_EQ(r.extra.size(), 1);
    EXPECT_EQ(r.extra.value(QStringLiteral("some_future_counter")).toInt(), 7);

    QVariantMap p;
    p[QStringLiteral("outcome")] = QStringLiteral("ok");
    p[QStringLiteral("some_future_flag")] = true;
    const PinResult pr = PinResult::fromVariantMap(p);
    EXPECT_EQ(pr.outcome, CredentialOutcome::Ok);
    EXPECT_EQ(pr.extra.size(), 1);
    EXPECT_TRUE(pr.extra.value(QStringLiteral("some_future_flag")).toBool());
}
