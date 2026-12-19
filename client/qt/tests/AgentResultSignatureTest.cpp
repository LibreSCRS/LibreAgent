// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Pins the registered D-Bus signatures of the typed Result payload types to
// the frozen agent XML, independent of any FakeAgent/bus (no dbus-run-session
// needed — QDBusMetaType::typeToSignature works off the registered type alone).
// The agent's org.librescrs.Agent.Operation.Certificates1.Result emits
// a(sba{sa{s(ssv)}}uasasubaysubsay) plus the key records aa{sv}, and Identity1.Result emits a{sa{s(sssv)}}; if a
// client struct member drifts (e.g. a cert field value silently demarshaled as
// a plain string instead of a variant `v`) the typed Result never demarshals
// against the real agent and signing never proceeds. These asserts catch that
// at build/test time rather than only against a live daemon.
//
// Adapted from the lifted KDE suite of the same name: the wire-shape mirror
// types moved from the KDE client's own headers into this repo's INTERNAL
// dbus/Marshal.h (IdentityFields -> IdentityFieldsWire, CertificateList ->
// CertListWire, PhotoMap -> PhotoMapWire; CredentialRecordsWire kept its name).

#include "KeyRecords.h"
#include "dbus/Marshal.h"

#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <gtest/gtest.h>

using namespace LibreSCRS::AgentClient;

// The certificates Result demarshals into CertListWire; its registered
// signature MUST equal the frozen Certificates1.xml `a(sba{sa{s(ssv)}}uasasubaysubsay)`
// (the last two members: the pairing token and the key identity), and the key
// records beside it are `aa{sv}`.
// The field tuple's third member is a variant `v`, NOT a string `s` — emitting
// (sss) here would make the real agent's payload undemarshalable.
TEST(AgentResultSignature, CertificateListMatchesXml)
{
    ensureDBusMetatypes();
    const QByteArray sig = QDBusMetaType::typeToSignature(QMetaType::fromType<CertListWire>());
    EXPECT_EQ(sig, QByteArray("a(sba{sa{s(ssv)}}uasasubaysubsay)"));
    EXPECT_EQ(QDBusMetaType::typeToSignature(QMetaType::fromType<KeyRecordsWire>()), QByteArray("aa{sv}"));
}

// A pairing token this build does not know reads as NoKey, and the key the
// entry names goes with it: an unknown token is never read as a key on offer.
// The same holds for a key named beside a pairing that offers none, and for a
// key identity that is not 32 bytes.
TEST(CertificateDecode, UnknownPairingReadsAsNoKey)
{
    const auto entry = [](const char* pairing, const QByteArray& key) {
        CertInfoWire wire;
        wire.certId = QStringLiteral("c");
        wire.pairing = QLatin1String(pairing);
        wire.keyIdentity = key;
        return wire;
    };
    const QByteArray key(32, '\x7e');
    const auto infos = toCertificateInfos({entry("aPairingFromANewerAgent", key), entry("keyMismatch", {}),
                                           entry("proven", key), entry("cardDeclared", key)});
    ASSERT_TRUE(infos.has_value());
    ASSERT_EQ(infos->size(), 4);
    EXPECT_EQ(infos->at(0).pairing, CertificatePairing::NoKey);
    EXPECT_TRUE(infos->at(0).keyIdentity.isEmpty()) << "an unknown pairing must not leave a key on offer";
    EXPECT_EQ(infos->at(1).pairing, CertificatePairing::KeyMismatch);
    EXPECT_TRUE(infos->at(1).keyIdentity.isEmpty());
    EXPECT_EQ(infos->at(2).pairing, CertificatePairing::Proven);
    EXPECT_EQ(infos->at(2).keyIdentity, key);
    EXPECT_EQ(infos->at(3).pairing, CertificatePairing::CardDeclared);
    EXPECT_EQ(infos->at(3).keyIdentity, key);
}

// What the socket codec refuses a frame for, the bus decode refuses the whole
// result for: a key identity that is not 32 bytes (under any pairing), and a
// key named beside a known pairing that offers none. One such entry among
// well-formed ones is enough.
TEST(CertificateDecode, AMalformedEntryRefusesTheWholeResult)
{
    const auto entry = [](const char* pairing, const QByteArray& key) {
        CertInfoWire wire;
        wire.certId = QStringLiteral("c");
        wire.pairing = QLatin1String(pairing);
        wire.keyIdentity = key;
        return wire;
    };
    const QByteArray key(32, '\x7e');
    const QByteArray shortKey(31, '\x7e');
    EXPECT_FALSE(toCertificateInfos({entry("proven", key), entry("proven", shortKey)}).has_value());
    EXPECT_FALSE(toCertificateInfos({entry("cardDeclared", shortKey)}).has_value());
    EXPECT_FALSE(toCertificateInfos({entry("aPairingFromANewerAgent", shortKey)}).has_value());
    EXPECT_FALSE(toCertificateInfos({entry("keyMismatch", key)}).has_value());
    EXPECT_FALSE(toCertificateInfos({entry("noKey", key)}).has_value());
    EXPECT_TRUE(toCertificateInfos({entry("proven", key), entry("noKey", {})}).has_value());
}

// A protection token this build does not know reads as Unknown and the PIN
// it names is dropped with it; the known token "unknown" naming a PIN is a
// malformed record instead, as the socket codec holds it.
TEST(KeyDecode, OnlyAnUnrecognisedProtectionDropsItsPin)
{
    const auto record = [](const char* protection) {
        return QVariantMap{{QStringLiteral("key_identity"), QByteArray(32, '\x7e')},
                           {QStringLiteral("protection"), QLatin1String(protection)},
                           {QStringLiteral("pin_id"), QStringLiteral("0x92@0df5")}};
    };
    const std::optional<KeyInfo> newer = keyInfoFromRecord(record("aProtectionFromANewerAgent"));
    ASSERT_TRUE(newer.has_value());
    EXPECT_EQ(newer->protection, KeyProtection::Unknown);
    EXPECT_FALSE(newer->pinId.has_value());
    EXPECT_FALSE(keyInfoFromRecord(record("unknown")).has_value());
}

// The identity Result demarshals into IdentityFieldsWire; its registered
// signature MUST equal the frozen Identity1.xml `a{sa{s(sssv)}}` — the
// four-member tuple (labelKey, labelFallback, type, variant value).
TEST(AgentResultSignature, IdentityFieldsMatchesXml)
{
    ensureDBusMetatypes();
    const QByteArray sig = QDBusMetaType::typeToSignature(QMetaType::fromType<IdentityFieldsWire>());
    EXPECT_EQ(sig, QByteArray("a{sa{s(sssv)}}"));
}

// pin the ObjectManager wire shapes — the interface-props map a{sa{sv}}
// and the GetManagedObjects map a{oa{sa{sv}}}. A drift here breaks discovery
// demarshalling against the real agent.
TEST(AgentResultSignature, ObjectManagerMapsMatchXml)
{
    ensureDBusMetatypes();
    EXPECT_EQ(QDBusMetaType::typeToSignature(QMetaType::fromType<AgentInterfaceProps>()), QByteArray("a{sa{sv}}"));
    EXPECT_EQ(QDBusMetaType::typeToSignature(QMetaType::fromType<QMap<QDBusObjectPath, AgentInterfaceProps>>()),
              QByteArray("a{oa{sa{sv}}}"));
}

// The GetPhoto Result demarshals into PhotoMapWire; its registered signature
// MUST equal the frozen Photo1.xml `a{sh}` (groupKey:fieldKey -> sealed memfd).
// A drift here (e.g. demarshaling the fd as a plain `s` path) makes the real
// agent's sealed-memfd payload undemarshalable and the photo never arrives.
TEST(AgentResultSignature, PhotoMapMatchesXml)
{
    ensureDBusMetatypes();
    EXPECT_EQ(QDBusMetaType::typeToSignature(QMetaType::fromType<PhotoMapWire>()), QByteArray("a{sh}"));
}

// The ListCredentials records demarshal into CredentialRecordsWire; its
// registered signature MUST equal the frozen Credentials1.xml `aa{sv}`, and the
// per-record/result payload maps must stay a plain `a{sv}` — a drift here makes
// the real agent's credential records undemarshalable.
TEST(AgentResultSignature, CredentialRecordsMatchXml)
{
    ensureDBusMetatypes();
    EXPECT_EQ(QDBusMetaType::typeToSignature(QMetaType::fromType<CredentialRecordsWire>()),
              QByteArray("aa{sv}")); // ListCredentials records
    EXPECT_EQ(QDBusMetaType::typeToSignature(QMetaType::fromType<QVariantMap>()),
              QByteArray("a{sv}")); // result payload
}

// The cert-payload demarshal test lives in AgentCardTest.cpp
// (DemarshalRealShapedCertPayload): a standalone QDBusArgument does not
// round-trip write->read without going through the bus marshaller, so the
// real-shaped-payload demarshal test is bus-backed there, with the FakeAgent
// hand-marshalling the (sba{sa{s(ssv)}}uasasubaysub) struct via a raw signal (NOT
// the client's operator<<).
