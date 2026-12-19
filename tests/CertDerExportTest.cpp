// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "operations/CertDerExport.h"
#include "util/Sha256Hex.h" // sha256Hex
#include "fakes/CardScenarios.h"
#include <gtest/gtest.h>
#include <vector>

using namespace LibreSCRS::Agent;

TEST(CertDerExport, MatchesByCertIdSha256)
{
    std::vector<std::uint8_t> derA{0xde, 0xad, 0xbe, 0xef};
    std::vector<std::uint8_t> derB{0x01, 0x02, 0x03};
    std::vector<std::vector<std::uint8_t>> certs{derA, derB};
    const std::string idB = sha256Hex(derB);

    auto found = Operations::matchCertDer(certs, idB);
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(*found, derB);

    EXPECT_FALSE(Operations::matchCertDer(certs, "0000").has_value());
    EXPECT_FALSE(Operations::matchCertDer({}, idB).has_value());
}

namespace {

namespace Scenarios = LibreSCRS::Agent::Operations::CardScenarios;
using LibreSCRS::Agent::Operations::CardEntry;

LibreSCRS::Plugin::KeyId keyNoCertificateNames()
{
    LibreSCRS::Plugin::KeyId key;
    key.bytes.fill(0xE7);
    return key;
}

} // namespace

// The export by key answers with the certificate the card offers the key
// through, and only with one over that key.
TEST(CertDerExportByKey, AnswersWithTheCertificateThatOffersTheKey)
{
    Scenarios::CardScenario s = Scenarios::operationalPinActiveKey();
    const auto der = Operations::exportKeyCertDer(s.candidates(), s.key, *s.session);
    ASSERT_TRUE(der.has_value());
    EXPECT_EQ(*der, s.certificate);
    EXPECT_FALSE(Operations::exportKeyCertDer(s.candidates(), keyNoCertificateNames(), *s.session).has_value());
}

// Outside secure messaging a key no plugin's certificates offer is looked for
// with every plugin.
TEST(CertDerExportByKey, OutsideSecureMessagingEveryPluginIsAsked)
{
    Scenarios::CardScenario s = Scenarios::Detail::twoPluginCard();
    EXPECT_FALSE(Operations::exportKeyCertDer(s.candidates(), keyNoCertificateNames(), *s.session).has_value());
    EXPECT_EQ(s.card->log.count("scripted-first", CardEntry::ReadCertificates), 1u);
    EXPECT_EQ(s.card->log.count("scripted-second", CardEntry::ReadCertificates), 1u);
}

// Under the rules of secure messaging -- a plugin says the card asks for a
// channel, or the first read raises one -- the first plugin with data is the
// only one touched: the second is never called, whether or not the key was
// found.
TEST(CertDerExportByKey, UnderSecureMessagingTheSecondPluginIsUntouched)
{
    for (const bool announced : {true, false}) {
        Scenarios::CardScenario s = announced ? Scenarios::firstReadRaisesLiveChannelAnnounced()
                                              : Scenarios::firstReadRaisesLiveChannelUnannounced();
        EXPECT_FALSE(Operations::exportKeyCertDer(s.candidates(), keyNoCertificateNames(), *s.session).has_value());
        EXPECT_EQ(s.card->log.count("scripted-first", CardEntry::ReadCertificates), 1u) << announced;
        EXPECT_TRUE(s.card->log.calls("scripted-second").empty()) << "announced=" << announced;
    }
}

// The export by certificate id is what the agent reads once its read cache no
// longer holds the certificate. Under the rules of secure messaging it keeps
// the rule of every read of the card: the first plugin with data is the only
// one touched, whether or not the certificate is found there. The whole log
// is that plugin's one certificate read.
TEST(CertDerExport, UnderSecureMessagingTheSecondPluginIsUntouched)
{
    for (const bool announced : {true, false}) {
        for (const bool known : {true, false}) {
            Scenarios::CardScenario s = announced ? Scenarios::firstReadRaisesLiveChannelAnnounced()
                                                  : Scenarios::firstReadRaisesLiveChannelUnannounced();
            const std::string certId = known ? sha256Hex(s.certificate) : std::string(64, '0');
            const auto der = Operations::exportCertDer(s.candidates(), certId, *s.session);
            EXPECT_EQ(der.has_value(), known) << "announced=" << announced << " known=" << known;
            const auto& calls = s.card->log.calls();
            ASSERT_EQ(calls.size(), 1u) << "announced=" << announced << " known=" << known;
            EXPECT_EQ(calls.front().pluginId, "scripted-first");
            EXPECT_EQ(calls.front().entry, CardEntry::ReadCertificates);
        }
    }
}

// Outside secure messaging a certificate id the first plugin does not list is
// looked for with every plugin.
TEST(CertDerExport, OutsideSecureMessagingEveryPluginIsAsked)
{
    Scenarios::CardScenario s = Scenarios::Detail::twoPluginCard();
    EXPECT_FALSE(Operations::exportCertDer(s.candidates(), std::string(64, '0'), *s.session).has_value());
    EXPECT_EQ(s.card->log.count("scripted-first", CardEntry::ReadCertificates), 1u);
    EXPECT_EQ(s.card->log.count("scripted-second", CardEntry::ReadCertificates), 1u);
}
