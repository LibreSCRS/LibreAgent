// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Deterministic, card-free unit coverage for what LmSigner::sign and
// LmCertificateReader::read take from the card view: the key a certId
// resolves to, and the certificates a read lists. Both are exercised here
// against stub plugins that return canned CertificateData (no real signing
// engine, no real card I/O), through the production resolution of the card.
//
// The expected certId is computed with the production sha256Hex(DER) so each
// case is a true known-answer test, not a tautology against the same code path.
#include "util/Sha256Hex.h" // sha256Hex (certId)
#include <LibreSCRS/Agent/config/ConfigStore.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/operations/RsaPublicKey.h> // fallbackKeyIdFromCertDer
#include <LibreSCRS/Agent/operations/SigningEngineProvider.h>
#include "fakes/CardScenarios.h"
#include "operations/CardView.h"
#include "fakes/ScriptedCardPlugin.h"
#include "../src/operations/LmSignResultMapping.h" // mapSigningResultStatus (extracted, unit-testable)

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Signing/SigningResult.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/Secure/String.h>
#include <gtest/gtest.h>
#include <cstdint>
#include <filesystem>
#include <algorithm>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
namespace sign = LibreSCRS::Signing;

namespace {

// Stub CardPlugin whose readCertificates returns a canned list (or throws),
// and whose readKeys describes every key those certificates name. The rest of
// the CardPlugin surface is unused by the routing decisions under test.
class CertStubPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    CertStubPlugin(std::string id, std::vector<LibreSCRS::Plugin::CertificateData> certs, bool throwOnRead = false)
        : m_certs(std::move(certs)), m_throw(throwOnRead)
    {
        setIdentity(std::move(id), 0);
    }

    // false: the plugin names keys on its certificates and describes none.
    bool describesKeys = true;
    mutable int keyReads = 0;

    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return LibreSCRS::Plugin::CardCapabilities::PKI | LibreSCRS::Plugin::CardCapabilities::PinManagement;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }

protected:
    std::vector<LibreSCRS::Plugin::CertificateData>
    doReadCertificates(LibreSCRS::SmartCard::CardSession&) const override
    {
        if (m_throw) {
            throw std::runtime_error{"stub: readCertificates failed"};
        }
        return m_certs;
    }
    std::vector<LibreSCRS::Plugin::KeyData> doReadKeys(LibreSCRS::SmartCard::CardSession&) const override
    {
        ++keyReads;
        std::vector<LibreSCRS::Plugin::KeyData> keys;
        if (!describesKeys) {
            return keys;
        }
        for (const auto& cd : m_certs) {
            if (cd.key && std::ranges::find(keys, *cd.key, &LibreSCRS::Plugin::KeyData::id) == keys.end()) {
                // A key used without a PIN: one the card view offers.
                auto& key = keys.emplace_back();
                key.id = *cd.key;
                key.protection = LibreSCRS::Plugin::KeyProtection::None;
            }
        }
        return keys;
    }
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession&, GroupCallback) const override
    {
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }

private:
    std::vector<LibreSCRS::Plugin::CertificateData> m_certs;
    bool m_throw;
};

// The name of a key; `tag` tells one key from another.
LibreSCRS::Plugin::KeyId keyNamed(std::uint8_t tag)
{
    LibreSCRS::Plugin::KeyId id;
    id.bytes.fill(tag);
    return id;
}

// A certificate the card pairs with a key (a signing candidate).
LibreSCRS::Plugin::CertificateData certWithDer(std::vector<std::uint8_t> der, std::uint8_t keyTag = 0x01)
{
    LibreSCRS::Plugin::CertificateData cd;
    cd.derBytes = std::move(der);
    cd.pairing = LibreSCRS::Plugin::Pairing::Proven;
    cd.key = keyNamed(keyTag);
    return cd;
}

// A certificate the card lists with no key of its own (an issuer's).
LibreSCRS::Plugin::CertificateData certWithoutKey(std::vector<std::uint8_t> der)
{
    LibreSCRS::Plugin::CertificateData cd;
    cd.derBytes = std::move(der);
    return cd;
}

std::shared_ptr<CertStubPlugin> mkStub(std::string id, std::vector<LibreSCRS::Plugin::CertificateData> certs,
                                       bool throwOnRead = false)
{
    return std::make_shared<CertStubPlugin>(std::move(id), std::move(certs), throwOnRead);
}

// A detached CardSession: the stubs ignore it, so it is never touched. Shared
// across cases.
std::shared_ptr<LibreSCRS::SmartCard::CardSession> detachedSession()
{
    return LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
}

// The card as a flow reads it for the use of a key.
std::shared_ptr<const CardView> viewOf(const CandidateList& candidates,
                                       const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session)
{
    return resolveCardView(*session, candidates, CardViewPurpose::KeyUse, LibreSCRS::CancelToken{});
}

} // namespace

// --- the key a certId resolves to (what LmSigner::sign is handed) ----------

TEST(LmSeamsRouting, SkipsAThrowingCandidateAndChoosesTheNextOwner)
{
    const std::vector<std::uint8_t> derTarget{0xDE, 0xAD, 0xBE, 0xEF};
    const std::string certId = sha256Hex(derTarget);

    // First candidate throws on readCertificates, which CardPlugin turns into
    // an empty listing; the owner is the second.
    CandidateList candidates{
        mkStub("plugin-throws", {}, /*throwOnRead=*/true),
        mkStub("plugin-owner", {certWithDer(derTarget)}),
    };
    auto session = detachedSession();

    auto sel = viewOf(candidates, session)->resolveByCert(certId);
    ASSERT_TRUE(sel.has_value()) << "a throwing candidate is skipped, not fatal";
    EXPECT_EQ(sel->plugin->pluginId(), "plugin-owner");
    EXPECT_EQ(sel->certificate.derBytes, derTarget);
    EXPECT_EQ(sel->record.id, sel->certificate.key) << "with the record of the key that certificate names";
}

TEST(LmSeamsRouting, NoCandidateOwnsCertIdYieldsNullopt)
{
    const std::vector<std::uint8_t> derA{0x11};
    const std::vector<std::uint8_t> derB{0x22};
    const std::string certIdAbsent = sha256Hex(std::vector<std::uint8_t>{0x99, 0x88}); // owned by nobody

    CandidateList candidates{
        mkStub("plugin-a", {certWithDer(derA)}),
        mkStub("plugin-b", {certWithDer(derB)}),
    };
    auto session = detachedSession();

    auto sel = viewOf(candidates, session)->resolveByCert(certIdAbsent);
    ASSERT_FALSE(sel.has_value());
    EXPECT_EQ(sel.error(), KeyRefusal::NotFound) << "an unowned certId is a key not found";
    EXPECT_EQ(unresolvedKeyOutcome(sel.error()).status, SignOutcome::Status::KeyNotFound);
}

// A certificate whose plugin does not describe the key it names: the card's
// view is that plugin, and the plugin after it is not read to find the key.
// The key is not offered; an operation does not reach for a plugin the view is
// not.
TEST(LmSeamsRouting, AKeyOnlyAPluginAfterTheCardsViewDescribesIsNotOffered)
{
    const std::vector<std::uint8_t> der{0x6C, 0x6D};
    auto owner = mkStub("plugin-owner", {certWithDer(der, 0x10)});
    owner->describesKeys = false;
    auto other = mkStub("plugin-other", {certWithDer(der, 0x10)});
    CandidateList candidates{owner, other};
    auto session = detachedSession();

    auto sel = viewOf(candidates, session)->resolveByCert(sha256Hex(der));
    ASSERT_FALSE(sel.has_value());
    EXPECT_EQ(sel.error(), KeyRefusal::NotFound);

    // With the plugins the other way round, the one that describes the key
    // is the card's view, and the key is used through it.
    CandidateList reversed{other, owner};
    auto through = viewOf(reversed, session)->resolveByCert(sha256Hex(der));
    ASSERT_TRUE(through.has_value());
    EXPECT_EQ(through->plugin->pluginId(), "plugin-other");
    EXPECT_EQ(through->record.id, keyNamed(0x10));
}

// --- LmSigner::sign: one read of the card per signature -----------------

namespace {

LibreSCRS::Auth::CredentialResult aPin(const LibreSCRS::Auth::AuthRequirement&)
{
    std::vector<LibreSCRS::Auth::CredentialEntry> values;
    values.emplace_back("pin", LibreSCRS::Secure::String{CardScenarios::kPinValue});
    return LibreSCRS::Auth::CredentialResult::ok(std::move(values));
}

} // namespace

// The agent reads the card's certificates to find the key the request names;
// the signing service then signs with that key and builds the chain from the
// same read. Reading them a second time costs a SELECT and READ BINARY per
// certificate -- under secure messaging on an eID -- and lets a second rule
// choose again.
TEST(LmSignerSign, OneSignatureReadsTheCardsCertificatesOnceAndSignsWithTheChosenKey)
{
    namespace fs = std::filesystem;
    const auto dir = fs::temp_directory_path() / "la-lmsigner-one-read";
    fs::remove_all(dir);
    {
        Config::ConfigStore cfg{dir / "agent.conf", dir / "cache"};
        ASSERT_TRUE(cfg.setTsaUrls(std::vector<std::string>{}).ok);
        SigningEngineProvider engine{cfg};
        ASSERT_NE(engine.snapshot().engine, nullptr);
        LmSigner signer{engine};

        // Two keys under one PIN; the request names the second.
        CardScenarios::CardScenario card = CardScenarios::operationalPinActiveRsaKey();
        CardScenarios::Detail::addSecondKey(card, {0x02}, card.pin);
        SignParams params;
        params.certId = sha256Hex(card.otherCertificate);
        params.inputDocument = {'a', ' ', 'd', 'o', 'c', 'u', 'm', 'e', 'n', 't'};
        params.format = "cades";
        params.level = "b-b";
        params.packaging = "enveloped";

        const auto key = viewOf(card.candidates(), card.session)->resolveByCert(params.certId);
        ASSERT_TRUE(key.has_value());
        const auto out = signer.sign(card.session, params, *key, aPin, LibreSCRS::CancelToken{});

        EXPECT_EQ(out.status, SignOutcome::Status::Ok) << out.msgFallback;
        EXPECT_FALSE(out.signedDocumentBytes.empty());
        EXPECT_EQ(card.card->log.count(CardEntry::ReadCertificates), 1u)
            << "the certificates are read once per signature: by the card view, never by the signer";
        std::vector<LibreSCRS::Plugin::KeyId> signedWith;
        for (const CardCall& call : card.card->log.calls()) {
            if (call.entry == CardEntry::Sign && call.key) {
                signedWith.push_back(*call.key);
            }
        }
        EXPECT_EQ(signedWith, std::vector<LibreSCRS::Plugin::KeyId>{card.otherKey})
            << "one signature, by the key the request names";
        EXPECT_EQ(card.card->pin(card.pin).retriesLeft, 3) << "the card took the PIN";
    }
    fs::remove_all(dir);
}

// A certificate the card lists without a key names no key to sign with:
// not found, before any PIN is asked for or any key touched.
TEST(LmSeamsRouting, ACertificateWithoutAKeyIsNotASigningKey)
{
    const std::vector<std::uint8_t> der{0x7A, 0x7B};
    CandidateList candidates{mkStub("plugin-no-key", {certWithoutKey(der)})};
    auto session = detachedSession();

    auto sel = viewOf(candidates, session)->resolveByCert(sha256Hex(der));
    ASSERT_FALSE(sel.has_value());
    EXPECT_EQ(sel.error(), KeyRefusal::NotFound);
}

// --- LmCertificateReader::read (first-non-empty routing) ------------------

TEST(LmCertReaderRouting, FirstCandidateWithANonEmptyCertListWins)
{
    const std::vector<std::uint8_t> derA{0x01, 0x02};
    const std::vector<std::uint8_t> derB{0x03, 0x04};
    // First candidate is empty; the second has the certs.
    CandidateList candidates{
        mkStub("empty", {}),
        mkStub("has-certs", {certWithDer(derA), certWithDer(derB)}),
    };
    auto session = detachedSession();

    auto outcome = LmCertificateReader{}.read(*viewOf(candidates, session));
    EXPECT_EQ(outcome.status, CertReadOutcome::Status::Ok);
    ASSERT_EQ(outcome.certs.size(), 2u) << "the first non-empty candidate's certs are returned";
}

TEST(LmCertReaderRouting, AllEmptyCandidatesYieldOkWithNoCerts)
{
    CandidateList candidates{mkStub("empty-1", {}), mkStub("empty-2", {})};
    auto session = detachedSession();

    auto outcome = LmCertificateReader{}.read(*viewOf(candidates, session));
    EXPECT_EQ(outcome.status, CertReadOutcome::Status::Ok) << "all-empty is Ok-with-no-certs, not an error";
    EXPECT_TRUE(outcome.certs.empty());
}

// The read's throw does not cross CardPlugin::readCertificates: it arrives as
// an empty list, and the next candidate's certificates are the answer.
TEST(LmCertReaderRouting, ThrowingCandidateIsSkippedThenNextOwnerWins)
{
    const std::vector<std::uint8_t> der{0xAB, 0xCD};
    CandidateList candidates{
        mkStub("throws", {}, /*throwOnRead=*/true),
        mkStub("has-certs", {certWithDer(der)}),
    };
    auto session = detachedSession();

    auto outcome = LmCertificateReader{}.read(*viewOf(candidates, session));
    EXPECT_EQ(outcome.status, CertReadOutcome::Status::Ok);
    ASSERT_EQ(outcome.certs.size(), 1u) << "a throwing candidate is skipped, the next owner wins";
}

// The certificate listing tells a key activatable only when a certificate of
// the same listing offers it, over a channel too: a key that only a certificate
// with another public key names is not on offer, so not activatable.
TEST(LmCertReaderRouting, UnderSecureMessagingAKeyOnlyAMismatchedCertificateNamesIsNotActivatable)
{
    namespace Scenarios = LibreSCRS::Agent::Operations::CardScenarios;
    for (const auto pairing : {LibreSCRS::Plugin::Pairing::Proven, LibreSCRS::Plugin::Pairing::KeyMismatch}) {
        Scenarios::CardScenario s = Scenarios::firstReadRaisesLiveChannelAnnounced();
        Scenarios::Detail::keyWaitsForActivation(s, /*activatable=*/true);
        ASSERT_FALSE(s.card->certificates.empty());
        s.card->certificates.front().pairing = pairing;
        ASSERT_EQ(s.card->certificates.front().key, std::optional{s.key}) << "the certificate names the key";

        const auto view =
            resolveCardView(*s.session, s.candidates(), CardViewPurpose::KeyUse, LibreSCRS::CancelToken{});
        const auto outcome = LmCertificateReader{}.read(*view);
        ASSERT_EQ(outcome.status, CertReadOutcome::Status::Ok);
        const auto key = std::ranges::find(outcome.keys, s.key.bytes, &KeyRecord::keyIdentity);
        ASSERT_NE(key, outcome.keys.end()) << "the key is listed either way";
        EXPECT_EQ(key->activatable, pairing == LibreSCRS::Plugin::Pairing::Proven) << static_cast<int>(pairing);
    }
}

namespace {

// The certificate snapshot @p outcome lists for @p der; null when none.
const CertSnapshot* listedFor(const CertReadOutcome& outcome, const std::vector<std::uint8_t>& der)
{
    const auto it = std::ranges::find(outcome.certs, sha256Hex(der), &CertSnapshot::certId);
    return it == outcome.certs.end() ? nullptr : &*it;
}

} // namespace

// A certificate the card pairs with its key by the public key carries the iD
// the card gives that key, which nothing in the certificate names.
TEST(LmCertReaderRouting, ACertificatePairedByItsPublicKeyCarriesTheFoundKeysId)
{
    namespace Scenarios = LibreSCRS::Agent::Operations::CardScenarios;
    const auto s = Scenarios::operationalPinActiveKey();
    const auto view =
        resolveCardView(*s.session, s.candidates(), CardViewPurpose::CertificateListing, LibreSCRS::CancelToken{});
    const auto outcome = LmCertificateReader{}.read(*view);
    ASSERT_EQ(outcome.status, CertReadOutcome::Status::Ok);
    const CertSnapshot* cert = listedFor(outcome, s.certificate);
    ASSERT_NE(cert, nullptr);
    ASSERT_EQ(cert->pairing, CertPairing::Proven);
    EXPECT_EQ(cert->keyId, (std::vector<std::uint8_t>{0x01})) << "the card's own iD of the key";
    EXPECT_NE(cert->keyId, fallbackKeyIdFromCertDer(s.certificate));
}

// Two keys of one card that the card gives one iD: each certificate carries the
// iD the agent computes from its own key instead, so no two keys of the
// listing share a CKA_ID.
TEST(LmCertReaderRouting, TwoKeysSharingACardIdGetTheirOwnIds)
{
    namespace Scenarios = LibreSCRS::Agent::Operations::CardScenarios;
    const auto s = Scenarios::twoKeysSharingCardId();
    const auto view =
        resolveCardView(*s.session, s.candidates(), CardViewPurpose::CertificateListing, LibreSCRS::CancelToken{});
    const auto outcome = LmCertificateReader{}.read(*view);
    ASSERT_EQ(outcome.status, CertReadOutcome::Status::Ok);
    const CertSnapshot* first = listedFor(outcome, s.certificate);
    const CertSnapshot* second = listedFor(outcome, s.otherCertificate);
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    ASSERT_TRUE(first->keyIdentity.has_value()) << "both certificates offer their keys";
    ASSERT_TRUE(second->keyIdentity.has_value());
    EXPECT_EQ(first->keyId, fallbackKeyIdFromCertDer(s.certificate));
    EXPECT_EQ(second->keyId, fallbackKeyIdFromCertDer(s.otherCertificate));
    EXPECT_NE(first->keyId, second->keyId);
}

// The production card-view source: a listing of certificates asks the card's
// view for its certificates and keys only; an operation with a key and a
// listing of PINs ask it for every list. A plugin after the card's view is not
// asked.
TEST(LmCardViewSourceRouting, OnlyTheCertificateListingOfOnePluginLeavesOutItsPins)
{
    namespace Scenarios = LibreSCRS::Agent::Operations::CardScenarios;
    using Entry = CardEntry;
    const LibreSCRS::Auth::CredentialProvider noSecret = [](const LibreSCRS::Auth::AuthRequirement&) {
        return LibreSCRS::Auth::CredentialResult::cancelled();
    };
    LmCardViewSource source;
    {
        const auto s = Scenarios::operationalPinActiveKey();
        (void)source.readForCertificateListing(s.session, s.candidates(), noSecret, LibreSCRS::CancelToken{});
        EXPECT_EQ(s.card->log.entries(), (std::vector{Entry::ReadCertificates, Entry::ReadKeys}));
    }
    {
        const auto s = Scenarios::operationalPinActiveKey();
        (void)source.read(s.session, s.candidates(), noSecret, LibreSCRS::CancelToken{});
        EXPECT_EQ(s.card->log.entries(), (std::vector{Entry::ReadCertificates, Entry::ReadKeys, Entry::GetPinList}));
    }
    {
        const auto s = Scenarios::operationalPinActiveKey();
        (void)source.readForPinManagement(s.session, s.candidates(), noSecret, LibreSCRS::CancelToken{});
        EXPECT_EQ(s.card->log.entries(), (std::vector{Entry::GetPinList, Entry::ReadCertificates, Entry::ReadKeys}));
    }
    {
        const auto s = Scenarios::twoPluginsAgree();
        (void)source.readForCertificateListing(s.session, s.candidates(), noSecret, LibreSCRS::CancelToken{});
        EXPECT_EQ(s.card->log.entries(), (std::vector{Entry::ReadCertificates, Entry::ReadKeys}))
            << "two plugins: the card's view alone, and no PIN";
    }
}

// --- mapSigningResultStatus (BatchSignFlow's halt-code seam) ---------------
//
// BatchSignFlow's own unit tests exercise a fake Signer and can only prove
// its OWN classification of SignOutcome::Status::AuthFailed/CardBlocked into
// the two halt codes (ErrorCode::CredentialWrong/CredentialBlocked) — they
// never invoke LmSigner, so they would silently miss a regression in HOW an
// LM SigningResult is classified into those two statuses in the first
// place. These two cases close that gap: LM's own PinVerificationFailed and
// CardBlocked statuses, constructed via their real named factories (no live
// card, no signing engine), must still reach the exact two SignOutcome
// values BatchSignFlow halts a batch on.

TEST(LmSeamsResultMapping, PinVerificationFailedMapsToTheStatusBatchSignFlowHaltsOn)
{
    const auto result = sign::SigningResult::pinVerificationFailed(LibreSCRS::Auth::ErrorKeys::genericComm());
    EXPECT_EQ(mapSigningResultStatus(result), SignOutcome::Status::AuthFailed);
}

TEST(LmSeamsResultMapping, CardBlockedMapsToTheStatusBatchSignFlowHaltsOn)
{
    const auto result = sign::SigningResult::cardBlocked(LibreSCRS::Auth::ErrorKeys::genericComm());
    EXPECT_EQ(mapSigningResultStatus(result), SignOutcome::Status::CardBlocked);
}

// A refused long-term signature keeps its reason, by the engine's status.
TEST(LmSeamsResultMapping, LongTermRefusalsKeepTheirReason)
{
    namespace EK = LibreSCRS::Auth::ErrorKeys;
    EXPECT_EQ(mapSigningResultStatus(sign::SigningResult::certificateChainIncomplete(EK::certificateChainIncomplete())),
              SignOutcome::Status::ChainIncomplete);
    EXPECT_EQ(mapSigningResultStatus(sign::SigningResult::revocationUnavailable(EK::revocationFetchFailed())),
              SignOutcome::Status::RevocationUnavailable);
    EXPECT_EQ(mapSigningResultStatus(sign::SigningResult::tsaRevocationUnavailable(EK::tsaRevocationFetchFailed())),
              SignOutcome::Status::TsaRevocationUnavailable);
}

// The engine rejects the trust configuration at every level, before it looks at
// the signer: ChainIncomplete would tell the user about an issuer nobody looked
// for and advise a level that fails the same way. Both flows take this status.
TEST(LmSeamsResultMapping, ARejectedTrustConfigurationIsNotAnUnknownIssuer)
{
    EXPECT_EQ(mapSigningResultStatus(sign::SigningResult::trustStoreUnavailableDiagnosticOnly("no eager list")),
              SignOutcome::Status::SigningEngineError);
}

// The engine's English lines for these refusals are the client library's own
// sentences (FailureCopyTest pins the same words). A client then recognises
// the line as its headline and does not repeat it under the translation.
TEST(LmSeamsResultMapping, LongTermRefusalsAreWordedAsTheClientsWordThem)
{
    namespace EK = LibreSCRS::Auth::ErrorKeys;
    EXPECT_EQ(EK::certificateChainIncomplete().defaultText,
              "The document was not signed: the issuer of the signing certificate was not found in the Trusted Lists "
              "that could be loaded. Check the internet connection and the Trusted Lists in the settings, then try "
              "again, or choose level B-T.");
    EXPECT_EQ(EK::revocationFetchFailed().defaultText,
              "The document was not signed: the signing certificate could not be confirmed as valid. It may be "
              "revoked, or its status is not available right now. Check the internet connection and try again; if it "
              "keeps happening, contact the certificate's issuer.");
    EXPECT_EQ(EK::tsaRevocationFetchFailed().defaultText,
              "The document was not signed: the certificate of the timestamp server (TSA) could not be confirmed as "
              "valid. Choose level B-T or another TSA server.");
}

TEST(LmSeamsResultMapping, OkMapsToOk)
{
    const auto result = sign::SigningResult::okWithBytes({0x01, 0x02});
    EXPECT_EQ(mapSigningResultStatus(result), SignOutcome::Status::Ok);
}
