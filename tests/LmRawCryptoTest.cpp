// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Hermetic unit for the LmRawCrypto seam: the RawCryptoStatus enum (distinct
// values the D-Bus host maps onto the wire), the pure DER and mechanism
// helpers, and the raw operations on a key resolved off a card double -- the
// mechanism each runs, the consent rule and where the operation's PIN is
// deposited and when it is erased.
#include "operations/CardView.h"
#include "operations/LmRawCrypto.h"

#include "TestCertMint.h"
#include "fakes/CardScenarios.h"
#include "fakes/ScriptedCardPlugin.h"

#include "util/Sha256Hex.h"
#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h> // CanonicalPublicKey
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <gtest/gtest.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent::Operations;
using LibreSCRS::Agent::Mechanism;

namespace {

// Mint a self-signed v3 RSA cert with the given keyUsage extension; return DER.
std::vector<std::uint8_t> makeV3DerWithKeyUsage(const char* keyUsageValue)
{
    EVP_PKEY* pkey = EVP_RSA_gen(2048);
    EXPECT_NE(pkey, nullptr);
    X509* x = X509_new();
    EXPECT_NE(x, nullptr);
    X509_set_version(x, 2); // v3
    ASN1_INTEGER_set(X509_get_serialNumber(x), 0x1234);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 60L * 60 * 24 * 365);
    X509_set_pubkey(x, pkey);
    // Built, then set: OpenSSL 4 hands out the certificate's own name as const.
    X509_NAME* name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("rawcrypto-kat"), -1,
                               -1, 0);
    X509_set_issuer_name(x, name);
    X509_set_subject_name(x, name);
    X509_NAME_free(name);
    if (keyUsageValue != nullptr) {
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, x, x, nullptr, nullptr, 0);
        if (X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, NID_key_usage, keyUsageValue)) {
            X509_add_ext(x, ext, -1);
            X509_EXTENSION_free(ext);
        }
    }
    EXPECT_GT(X509_sign(x, pkey, EVP_sha256()), 0);
    unsigned char* der = nullptr;
    const int len = i2d_X509(x, &der);
    std::vector<std::uint8_t> out;
    if (len > 0 && der != nullptr) {
        out.assign(der, der + len);
    }
    OPENSSL_free(der);
    X509_free(x);
    EVP_PKEY_free(pkey);
    return out;
}

} // namespace

TEST(LmRawCrypto, StatusEnumHasDistinctValues)
{
    EXPECT_NE(static_cast<int>(RawCryptoStatus::Ok), static_cast<int>(RawCryptoStatus::KeyNotFound));
    EXPECT_NE(static_cast<int>(RawCryptoStatus::KeyNotFound), static_cast<int>(RawCryptoStatus::CardError));
    EXPECT_NE(static_cast<int>(RawCryptoStatus::AuthFailed), static_cast<int>(RawCryptoStatus::Ok));
    EXPECT_NE(static_cast<int>(RawCryptoStatus::NotSupported), static_cast<int>(RawCryptoStatus::CardError));
    EXPECT_NE(static_cast<int>(RawCryptoStatus::ConsentRequired), static_cast<int>(RawCryptoStatus::Ok));
    EXPECT_NE(static_cast<int>(RawCryptoStatus::KeyMismatch), static_cast<int>(RawCryptoStatus::CardError));
}

TEST(LmRawCrypto, DefaultResultIsCardError)
{
    // A default-constructed result must NOT read as Ok — a dropped/forgotten
    // assignment fails closed (no phantom success with empty bytes).
    RawCryptoResult r;
    EXPECT_NE(r.status, RawCryptoStatus::Ok);
    EXPECT_TRUE(r.bytes.empty());
}

// Decrypt key-usage routing assertion (pure DER predicate): a key whose cert
// keyUsage is signature-only must be refused for decrypt (-> NotSupported);
// keyEncipherment / dataEncipherment certs pass; absent keyUsage is permissive.
TEST(LmRawCrypto, KeyUsageGatePermitsEnciphermentRefusesSignatureOnly)
{
    // PKS signature key (ksc): digitalSignature + nonRepudiation, NO encipher.
    const auto signOnly = makeV3DerWithKeyUsage("digitalSignature,nonRepudiation");
    ASSERT_FALSE(signOnly.empty());
    EXPECT_FALSE(certKeyUsagePermitsDecrypt(signOnly)) << "a sign-only key must be refused for decrypt";

    // PKS decrypt key (kxc): keyEncipherment.
    const auto encipher = makeV3DerWithKeyUsage("keyEncipherment");
    ASSERT_FALSE(encipher.empty());
    EXPECT_TRUE(certKeyUsagePermitsDecrypt(encipher)) << "a keyEncipherment key must permit decrypt";

    const auto dataEncipher = makeV3DerWithKeyUsage("dataEncipherment");
    ASSERT_FALSE(dataEncipher.empty());
    EXPECT_TRUE(certKeyUsagePermitsDecrypt(dataEncipher)) << "a dataEncipherment key must permit decrypt";
}

TEST(LmRawCrypto, KeyUsageGateIsPermissiveWhenAbsentOrUnparseable)
{
    // No keyUsage extension at all -> permissive (the card stays the authority).
    const auto noKu = makeV3DerWithKeyUsage(nullptr);
    ASSERT_FALSE(noKu.empty());
    EXPECT_TRUE(certKeyUsagePermitsDecrypt(noKu)) << "absent keyUsage must be permissive";

    // Garbage DER -> unparseable -> permissive (defer to the card).
    const std::vector<std::uint8_t> garbage{0x00, 0x01, 0x02, 0x03};
    EXPECT_TRUE(certKeyUsagePermitsDecrypt(garbage)) << "unparseable DER must be permissive";
}

namespace {

// Mint a self-signed EC cert on the named curve; return DER.
std::vector<std::uint8_t> makeEcDer(const char* curve)
{
    EVP_PKEY* pkey = EVP_EC_gen(curve);
    EXPECT_NE(pkey, nullptr);
    X509* x = X509_new();
    EXPECT_NE(x, nullptr);
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 0x5678);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 60L * 60 * 24 * 365);
    X509_set_pubkey(x, pkey);
    // Built, then set: OpenSSL 4 hands out the certificate's own name as const.
    X509_NAME* name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("rawcrypto-ec-kat"), -1,
                               -1, 0);
    X509_set_issuer_name(x, name);
    X509_set_subject_name(x, name);
    X509_NAME_free(name);
    EXPECT_GT(X509_sign(x, pkey, EVP_sha384()), 0);
    unsigned char* der = nullptr;
    const int len = i2d_X509(x, &der);
    std::vector<std::uint8_t> out;
    if (len > 0 && der != nullptr) {
        out.assign(der, der + len);
    }
    OPENSSL_free(der);
    X509_free(x);
    EVP_PKEY_free(pkey);
    return out;
}

} // namespace

// --- signRaw end-to-end mechanism routing (hermetic, no card) -------------
//
// The key is resolved off the stub's certificates and keys, as the flow's
// read of the card resolves it; a recording stub captures the mechanism
// signRaw dispatches to and the PIN it hands the plugin, so a regression in
// the EC-vs-RSA routing, the pre-hashed-ECDSA mechanism, or the PIN's
// deposit-and-erase is caught without a live card.

namespace {

using LibreSCRS::Agent::sha256Hex;
using LibreSCRS::Plugin::CardCapabilities;
using LibreSCRS::Plugin::DecipherMechanism;
using LibreSCRS::Plugin::DecipherResult;
using LibreSCRS::Plugin::DecipherResultOutcome;
using LibreSCRS::Plugin::SignMechanism;
using LibreSCRS::Plugin::SignResult;
using LibreSCRS::Plugin::SignResultOutcome;

// The PIN the stub's key is under.
const LibreSCRS::Plugin::PinId kKeyPin{0x81, LibreSCRS::Plugin::PinScope::Application, {}};

// (the PIN, the value was empty) of one depositPin call.
using Deposit = std::pair<LibreSCRS::Plugin::PinId, bool>;

// A certificate and what the card says of its key: the stub publishes the
// first as its certificate and the rest as the record of the key it names.
struct KeyedCert : LibreSCRS::Plugin::CertificateData
{
    bool alwaysAuthenticate = false;
    bool canSignPss = false;
    bool canDerive = false;
    // Empty: a key the card runs without a PIN.
    std::optional<LibreSCRS::Plugin::PinId> pin = kKeyPin;
    // false, with no `pin`: the card does not say how the key is protected.
    bool protectionKnown = true;
    // The key pair the card signs with; its public key is the record's.
    TestKey signer;
};

// Pairs the certificate with a key on the card; `tag` tells keys apart. The
// key is a real pair of the certificate's family, so a signature the stub
// returns is one the agent's own check accepts. The certificate itself is
// over another key pair: the check is against the key the record names.
// A failure throws: the factories that call it return a value, so an
// ASSERT here would only leave its own frame, and the test would go on
// with a certificate that names no key.
void pairWithKey(KeyedCert& cert, std::uint16_t tag)
{
    const unsigned char* cursor = cert.derBytes.data();
    X509* x = d2i_X509(nullptr, &cursor, static_cast<long>(cert.derBytes.size()));
    if (x == nullptr) {
        throw std::logic_error("pair the certificate once it has a body");
    }
    const bool ec = EVP_PKEY_get_base_id(X509_get0_pubkey(x)) == EVP_PKEY_EC;
    X509_free(x);
    cert.signer = testKey(ec ? TestKeyAlgorithm::EcP256 : TestKeyAlgorithm::Rsa2048, 1000 + tag);
    const auto publicKey = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(publicKeyOf(cert.signer));
    if (!publicKey.has_value()) {
        throw std::logic_error("the test key has no canonical public key");
    }
    cert.pairing = LibreSCRS::Plugin::Pairing::Proven;
    cert.key = publicKey->id;
}

class RecordingStubPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    RecordingStubPlugin(std::string id, KeyedCert cert) : m_cert(std::move(cert))
    {
        setIdentity(std::move(id), 0);
    }

    CardCapabilities capabilities() const override
    {
        return CardCapabilities::PKI | CardCapabilities::PinManagement;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }
    void setAlwaysAuthenticate(bool on)
    {
        m_cert.alwaysAuthenticate = on;
    }
    LibreSCRS::Auth::PreReadAuthMethod preReadAuth(LibreSCRS::SmartCard::CardSession&) const override
    {
        return m_preReadAuth;
    }

    // Mutable capture (the crypto NVIs are const).
    mutable int m_readCalls = 0;
    mutable int m_signCalls = 0;
    mutable int m_decipherCalls = 0;
    mutable std::optional<SignMechanism> m_lastSignMechanism;
    mutable std::optional<DecipherMechanism> m_lastDecipherMechanism;
    // Every depositPin call, in order.
    std::vector<Deposit> m_deposits;
    // The key each sign and decipher named, in order.
    mutable std::vector<LibreSCRS::Plugin::KeyId> m_keysUsed;
    // false: a plugin that keeps no PIN (depositPin answers false to a value).
    bool m_keepsDeposits = true;
    bool m_throwOnErase = false;
    bool m_throwOnSign = false;
    // false: a DigestInfo card, which has no hash-on-card RSA_SHA256.
    bool m_signsHashOnCard = true;
    // false: a plugin that pads no RSA-PSS block.
    bool m_signsPss = true;
    // The length of the secret an ECDH answers with (a P-384 key's is 48).
    std::size_t m_ecdhSecretLength = 48;
    // Can: a PACE card whose RSA key hashes the message itself.
    LibreSCRS::Auth::PreReadAuthMethod m_preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::None;
    SignResultOutcome m_signOutcome = SignResultOutcome::Ok;
    DecipherResultOutcome m_decipherOutcome = DecipherResultOutcome::Ok;

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession&, GroupCallback) const override
    {
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }
    std::vector<LibreSCRS::Plugin::CertificateData>
    doReadCertificates(LibreSCRS::SmartCard::CardSession&) const override
    {
        ++m_readCalls;
        return {static_cast<const LibreSCRS::Plugin::CertificateData&>(m_cert)};
    }
    std::vector<LibreSCRS::Plugin::KeyData> doReadKeys(LibreSCRS::SmartCard::CardSession&) const override
    {
        if (!m_cert.key) {
            return {};
        }
        LibreSCRS::Plugin::KeyData key;
        key.id = *m_cert.key;
        if (m_cert.signer.pkey) {
            key.publicKey = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(publicKeyOf(m_cert.signer))->spki;
        }
        key.protection = m_cert.pin               ? LibreSCRS::Plugin::KeyProtection::Pin
                         : m_cert.protectionKnown ? LibreSCRS::Plugin::KeyProtection::None
                                                  : LibreSCRS::Plugin::KeyProtection::Unknown;
        key.pin = m_cert.pin;
        key.canSign = true;
        key.canDecipher = true;
        key.canDerive = m_cert.canDerive;
        key.canSignPss = m_cert.canSignPss;
        key.alwaysAuthenticate = m_cert.alwaysAuthenticate;
        return {key};
    }
    bool doDepositPin(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::PinId& pin,
                      const LibreSCRS::Secure::String& value) override
    {
        m_deposits.emplace_back(pin, value.empty());
        if (m_throwOnErase && value.empty()) {
            throw std::runtime_error("card gone");
        }
        return value.empty() || m_keepsDeposits;
    }
    SignResult doSign(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::KeyId& key,
                      std::span<const std::uint8_t> data, SignMechanism mechanism) const override
    {
        ++m_signCalls;
        m_keysUsed.push_back(key);
        m_lastSignMechanism = mechanism;
        if (m_throwOnSign) {
            throw std::runtime_error("reader gone");
        }
        SignResult r;
        if (mechanism == SignMechanism::RSA_SHA256 && !m_signsHashOnCard) {
            r.outcome = SignResultOutcome::NotImplemented;
            return r;
        }
        const bool pss = mechanism == SignMechanism::RSA_PSS_SHA256 || mechanism == SignMechanism::RSA_PSS_SHA384 ||
                         mechanism == SignMechanism::RSA_PSS_SHA512;
        if (pss && !m_signsPss) {
            r.outcome = SignResultOutcome::NotImplemented;
            return r;
        }
        r.outcome = m_signOutcome;
        if (r.outcome == SignResultOutcome::Ok) {
            auto signature =
                m_cert.signer.pkey ? ScriptedCardDetail::signWith(m_cert.signer, mechanism, data) : std::nullopt;
            if (!signature) {
                r.outcome = SignResultOutcome::PluginError;
                return r;
            }
            r.signature = std::move(*signature);
        }
        return r;
    }
    DecipherResult doDecipher(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::KeyId& key,
                              std::span<const std::uint8_t>, DecipherMechanism mechanism) const override
    {
        ++m_decipherCalls;
        m_keysUsed.push_back(key);
        m_lastDecipherMechanism = mechanism;
        DecipherResult r;
        r.outcome = m_decipherOutcome;
        if (r.outcome == DecipherResultOutcome::Ok && mechanism == DecipherMechanism::ECDH_RAW) {
            r.plaintext.assign(m_ecdhSecretLength, 0x5A);
        } else if (r.outcome == DecipherResultOutcome::Ok) {
            r.plaintext = {0x11, 0x22};
        }
        return r;
    }

private:
    KeyedCert m_cert;
};

KeyedCert ecCert(std::uint16_t keyFid)
{
    KeyedCert cd;
    cd.derBytes = makeEcDer("P-384");
    pairWithKey(cd, keyFid);
    return cd;
}

KeyedCert rsaCert(std::uint16_t keyFid, bool alwaysAuthenticate)
{
    KeyedCert cd;
    cd.derBytes = makeV3DerWithKeyUsage("digitalSignature,keyEncipherment");
    pairWithKey(cd, keyFid);
    cd.alwaysAuthenticate = alwaysAuthenticate;
    return cd;
}

// The key a flow would hand the operation: the one its read of the card
// resolves the certId to.
ResolvedKey resolved(const CandidateList& candidates, const std::string& certId,
                     LibreSCRS::SmartCard::CardSession& session)
{
    auto key =
        resolveCardView(session, candidates, CardViewPurpose::KeyUse, LibreSCRS::CancelToken{})->resolveByCert(certId);
    EXPECT_TRUE(key.has_value()) << "the stub owns the certificate";
    return key.value_or(ResolvedKey{});
}

// The sign operation as a request runs it: checked against the key the
// request named -- here the key the certificate names, as a client that read
// the listing names it.
RawCryptoResult signRaw(const ResolvedKey& key, Mechanism mechanism, std::span<const std::uint8_t> input,
                        const LibreSCRS::Secure::String* pin, LibreSCRS::SmartCard::CardSession& session,
                        LibreSCRS::CancelToken token)
{
    return LibreSCRS::Agent::Operations::signRaw(key.certificate.key.value_or(key.record.id), key, mechanism, input,
                                                 pin, session, token);
}

// What the raw flow does before any prompt: resolve the key on its read of
// the card, then check the request against it.
struct Checked
{
    RawCryptoStatus status = RawCryptoStatus::CardError;
    std::optional<ResolvedKey> key; // engaged iff status == Ok
};

Checked preflightOn(const CandidateList& candidates, const std::string& certId, Mechanism mechanism,
                    std::span<const std::uint8_t> input, LibreSCRS::SmartCard::CardSession& session)
{
    auto key =
        resolveCardView(session, candidates, CardViewPurpose::KeyUse, LibreSCRS::CancelToken{})->resolveByCert(certId);
    if (!key) {
        return {.status = RawCryptoStatus::KeyNotFound, .key = std::nullopt};
    }
    const RawCryptoStatus status = preflight(*key, mechanism, input, session);
    if (status != RawCryptoStatus::Ok) {
        return {.status = status, .key = std::nullopt};
    }
    return {.status = status, .key = std::move(*key)};
}

} // namespace

TEST(LmRawCrypto, SignRawRoutesEcKeyToEcdsaMechanism)
{
    auto cert = ecCert(0x47);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};

    // A 48-byte (SHA-384) digest drives the SHA-384 mechanism.
    const std::vector<std::uint8_t> digest(48, 0xAB);
    const auto result = signRaw(resolved(candidates, certId, *session), Mechanism::EcdsaSign, digest, &pin, *session,
                                LibreSCRS::CancelToken{});

    EXPECT_EQ(result.status, RawCryptoStatus::Ok);
    ASSERT_TRUE(stub->m_lastSignMechanism.has_value());
    EXPECT_EQ(*stub->m_lastSignMechanism, SignMechanism::ECDSA_SHA384) << "EC key must route to pre-hashed ECDSA";
    EXPECT_EQ(stub->m_signCalls, 1);
}

TEST(LmRawCrypto, SignRawEcPathFailsClosedOnWrongPin)
{
    // The plugin presents the PIN in the sign's own card transaction and
    // reports the card's refusal; nothing is signed and the host hears
    // AuthFailed, as it does for any PIN the card rejects.
    auto cert = ecCert(0x47);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    stub->m_signOutcome = SignResultOutcome::PinIncorrect;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"000000"};

    const std::vector<std::uint8_t> digest(48, 0xAB);
    const auto result = signRaw(resolved(candidates, certId, *session), Mechanism::EcdsaSign, digest, &pin, *session,
                                LibreSCRS::CancelToken{});

    EXPECT_EQ(result.status, RawCryptoStatus::AuthFailed);
    EXPECT_TRUE(result.bytes.empty()) << "a refused PIN yields no signature";
}

TEST(LmRawCrypto, SignRawEcMechanismFollowsDigestLength)
{
    auto cert = ecCert(0x47);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};

    const std::vector<std::uint8_t> digest(32, 0xCD); // SHA-256 sized
    const auto result = signRaw(resolved(candidates, certId, *session), Mechanism::EcdsaSign, digest, &pin, *session,
                                LibreSCRS::CancelToken{});

    EXPECT_EQ(result.status, RawCryptoStatus::Ok);
    ASSERT_TRUE(stub->m_lastSignMechanism.has_value());
    EXPECT_EQ(*stub->m_lastSignMechanism, SignMechanism::ECDSA_SHA256) << "input.size() drives the mechanism value";
}

// --- the card's per-operation consent rule and the PIN's lifetime ----------

TEST(LmRawCrypto, SignRawWithoutAPinAsksForConsentOnAKeyTheCardMarks)
{
    auto cert = rsaCert(0x9C, /*alwaysAuthenticate=*/true);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");

    const std::vector<std::uint8_t> input(51, 0x30);
    const auto result = signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, input, /*pin=*/nullptr,
                                *session, LibreSCRS::CancelToken{});

    EXPECT_EQ(result.status, RawCryptoStatus::ConsentRequired);
    EXPECT_TRUE(result.alwaysAuthenticate);
    EXPECT_EQ(stub->m_signCalls, 0) << "the key must not be used without this operation's PIN";
}

TEST(LmRawCrypto, DecryptRawWithoutAPinAsksForConsentOnAKeyTheCardMarks)
{
    auto cert = rsaCert(0x9D, /*alwaysAuthenticate=*/true);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");

    const std::vector<std::uint8_t> ciphertext(256, 0x42);
    const auto result = decryptRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Decrypt, ciphertext,
                                   nullptr, *session, LibreSCRS::CancelToken{});

    EXPECT_EQ(result.status, RawCryptoStatus::ConsentRequired);
    EXPECT_EQ(stub->m_decipherCalls, 0) << "the key must not be used without this operation's PIN";
}

TEST(LmRawCrypto, AnOrdinaryKeyWithoutAPinSignsUnderTheLease)
{
    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");

    const std::vector<std::uint8_t> input(51, 0x30);
    const auto result = signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, input, nullptr,
                                *session, LibreSCRS::CancelToken{});

    EXPECT_EQ(result.status, RawCryptoStatus::Ok);
    EXPECT_FALSE(result.alwaysAuthenticate);
    EXPECT_EQ(stub->m_signCalls, 1);
    EXPECT_TRUE(stub->m_deposits.empty()) << "no PIN given, none handed over or erased";
}

TEST(LmRawCrypto, AMarkedKeyKeepsNoPinPastItsOperation)
{
    auto cert = rsaCert(0x9C, /*alwaysAuthenticate=*/true);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("pkcs15", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};

    const std::vector<std::uint8_t> input(32, 0x11);
    const auto result = signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, input, &pin, *session,
                                LibreSCRS::CancelToken{});

    EXPECT_EQ(result.status, RawCryptoStatus::Ok);
    EXPECT_TRUE(result.alwaysAuthenticate);
    ASSERT_EQ(stub->m_deposits.size(), 2u);
    EXPECT_EQ(stub->m_deposits[0], (Deposit{kKeyPin, false})) << "the PIN is handed to the plugin for this operation";
    EXPECT_EQ(stub->m_deposits[1], (Deposit{kKeyPin, true})) << "and only the PIN is erased once the operation is done";
}

TEST(LmRawCrypto, AnOrdinaryKeyKeepsItsPinForTheLease)
{
    // A hash-on-card card signs only with a deposited PIN, so an ordinary
    // key's deposit serves the rest of the lease; it reaches the card only
    // through the plugin, never through a separate VERIFY.
    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("pkcs15", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};

    const std::vector<std::uint8_t> input(32, 0x11);
    const auto result = signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, input, &pin, *session,
                                LibreSCRS::CancelToken{});
    ASSERT_EQ(result.status, RawCryptoStatus::Ok);
    EXPECT_FALSE(result.alwaysAuthenticate);
    ASSERT_EQ(stub->m_deposits.size(), 1u) << "an ordinary key's deposit serves the rest of the lease";
    EXPECT_EQ(stub->m_deposits[0], (Deposit{kKeyPin, false}));
}

TEST(LmRawCrypto, ARefusedPinOnAnOrdinaryKeyIsErased)
{
    // The host ends the lease on AuthFailed; the PIN the card refused must not
    // stay behind for the plugin to present again.
    auto cert = ecCert(0x9A);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    stub->m_signOutcome = SignResultOutcome::PinIncorrect;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"000000"};

    const std::vector<std::uint8_t> digest(32, 0xCD);
    EXPECT_EQ(signRaw(resolved(candidates, certId, *session), Mechanism::EcdsaSign, digest, &pin, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::AuthFailed);
    ASSERT_EQ(stub->m_deposits.size(), 2u);
    EXPECT_EQ(stub->m_deposits[1], (Deposit{kKeyPin, true}));
}

TEST(LmRawCrypto, AFailedOperationOnAnOrdinaryKeyErasesItsPin)
{
    // Only a PIN that just worked is kept: a lease does not start on a failure.
    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("pkcs15", cert);
    stub->m_signOutcome = SignResultOutcome::PluginError;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};

    const std::vector<std::uint8_t> input(32, 0x11);
    EXPECT_EQ(signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, input, &pin, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::CardError);
    ASSERT_EQ(stub->m_deposits.size(), 2u);
    EXPECT_TRUE(stub->m_deposits[1].second);
}

// The plugin's throw does not cross CardPlugin::sign: it arrives as the
// plugin-error outcome, which costs the kept PIN like any other failure.
TEST(LmRawCrypto, AnOrdinaryKeysPinIsErasedWhenTheOperationThrows)
{
    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("pkcs15", cert);
    stub->m_throwOnSign = true;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};

    const std::vector<std::uint8_t> input(32, 0x11);
    EXPECT_EQ(signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, input, &pin, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::CardError);
    EXPECT_EQ(stub->m_signCalls, 1) << "the throw came from the plugin's own sign";
    ASSERT_EQ(stub->m_deposits.size(), 2u);
    EXPECT_TRUE(stub->m_deposits[1].second) << "erased after the contained throw";
}

// What can still throw out of the operation is this side's own work around
// the plugin call; a log sink that throws stands in for it. The PIN kept for
// the lease is erased before the exception leaves, as for a failed outcome.
TEST(LmRawCrypto, AKeptPinIsErasedWhenTheWorkAroundThePluginCallThrows)
{
    struct ThrowingWarnSink
    {
        ThrowingWarnSink()
        {
            LibreSCRS::log::init([](LibreSCRS::log::Level level, std::string_view) {
                if (level == LibreSCRS::log::Level::Warn) {
                    throw std::runtime_error("log sink refused the line");
                }
            });
        }
        ~ThrowingWarnSink()
        {
            LibreSCRS::log::resetForTest();
        }
    };

    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("pkcs15", cert);
    stub->m_signOutcome = SignResultOutcome::NotImplemented; // its answer is logged
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const auto key = resolved(candidates, certId, *session);

    const std::vector<std::uint8_t> input(32, 0x11);
    {
        const ThrowingWarnSink sink;
        EXPECT_THROW(
            (void)signRaw(key, Mechanism::RsaPkcs1Sign, input, /*pin=*/nullptr, *session, LibreSCRS::CancelToken{}),
            std::runtime_error);
    }
    EXPECT_EQ(stub->m_signCalls, 1) << "the throw came after the plugin answered";
    ASSERT_EQ(stub->m_deposits.size(), 1u) << "the kept PIN was not erased";
    EXPECT_EQ(stub->m_deposits[0], (Deposit{kKeyPin, true}));
}

TEST(LmRawCrypto, AKeptPinTheCardRefusesIsErased)
{
    // An ordinary key's PIN stays deposited for the lease. If the card refuses
    // it later (the PIN was changed meanwhile), the plugin must not present it
    // again for the next caller: every attempt would cost a retry nobody typed.
    auto cert = ecCert(0x9A);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    stub->m_signOutcome = SignResultOutcome::PinIncorrect;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");

    const std::vector<std::uint8_t> digest(32, 0xCD);
    EXPECT_EQ(signRaw(resolved(candidates, certId, *session), Mechanism::EcdsaSign, digest, /*pin=*/nullptr, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::AuthFailed);
    ASSERT_EQ(stub->m_deposits.size(), 1u);
    EXPECT_EQ(stub->m_deposits[0], (Deposit{kKeyPin, true}));
}

TEST(LmRawCrypto, AKeptPinTheCardRefusesForADecryptionIsErased)
{
    auto cert = rsaCert(0x9D, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    stub->m_decipherOutcome = DecipherResultOutcome::PinIncorrect;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");

    const std::vector<std::uint8_t> ciphertext(256, 0x42);
    EXPECT_EQ(decryptRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Decrypt, ciphertext, nullptr,
                         *session, LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::AuthFailed);
    ASSERT_EQ(stub->m_deposits.size(), 1u);
    EXPECT_EQ(stub->m_deposits[0], (Deposit{kKeyPin, true}));
}

TEST(LmRawCrypto, TheConsentRuleIsReadFromTheCardOnEveryCall)
{
    // Nothing remembered: the card in the reader decides each time.
    auto cert = rsaCert(0x9C, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const std::vector<std::uint8_t> input(51, 0x30);

    EXPECT_EQ(signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, input, nullptr, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::Ok);
    stub->setAlwaysAuthenticate(true);
    EXPECT_EQ(signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, input, nullptr, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::ConsentRequired);
}

TEST(LmRawCrypto, ErasingThePinNeverThrowsOutOfTheOperation)
{
    auto cert = rsaCert(0x9C, /*alwaysAuthenticate=*/true);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("pkcs15", cert);
    stub->m_throwOnErase = true;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};
    const std::vector<std::uint8_t> input(32, 0x11);

    RawCryptoResult result;
    EXPECT_NO_THROW(result = signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, input, &pin,
                                     *session, LibreSCRS::CancelToken{}));
    EXPECT_EQ(result.status, RawCryptoStatus::Ok);
}

TEST(LmRawCrypto, AMarkedKeySignsWithThePinInOneCall)
{
    // VERIFY and the PSO in one card transaction: no separate PIN step, the
    // PIN handed over for this operation and erased after it.
    auto cert = ecCert(0x9C);
    cert.alwaysAuthenticate = true;
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};

    const std::vector<std::uint8_t> digest(32, 0xCD);
    const auto result = signRaw(resolved(candidates, certId, *session), Mechanism::EcdsaSign, digest, &pin, *session,
                                LibreSCRS::CancelToken{});

    EXPECT_EQ(result.status, RawCryptoStatus::Ok);
    EXPECT_EQ(stub->m_signCalls, 1);
    ASSERT_EQ(stub->m_deposits.size(), 2u);
    EXPECT_EQ(stub->m_deposits[0], (Deposit{kKeyPin, false}));
    EXPECT_EQ(stub->m_deposits[1], (Deposit{kKeyPin, true}));
}

TEST(LmRawCrypto, AMarkedKeyDecryptsWithThePinInOneCall)
{
    auto cert = rsaCert(0x9D, /*alwaysAuthenticate=*/true);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};

    const std::vector<std::uint8_t> ciphertext(256, 0x42);
    const auto result = decryptRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Decrypt, ciphertext, &pin,
                                   *session, LibreSCRS::CancelToken{});

    EXPECT_EQ(result.status, RawCryptoStatus::Ok);
    EXPECT_TRUE(result.alwaysAuthenticate);
    EXPECT_EQ(stub->m_decipherCalls, 1);
    ASSERT_EQ(stub->m_deposits.size(), 2u) << "handed over, then erased";
    EXPECT_EQ(stub->m_deposits[0].first, kKeyPin);
    EXPECT_FALSE(stub->m_deposits[0].second);
    EXPECT_EQ(stub->m_deposits[1].first, kKeyPin);
    EXPECT_TRUE(stub->m_deposits[1].second);
}

TEST(LmRawCrypto, AWrongPinOnAMarkedKeyIsAnAuthFailure)
{
    // The plugin reports the PIN it verified itself; the host must hear the
    // same answer as for any other rejected PIN (it revokes the lease), not a
    // card fault. The PIN is erased on this exit too.
    auto cert = ecCert(0x9C);
    cert.alwaysAuthenticate = true;
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    stub->m_signOutcome = SignResultOutcome::PinIncorrect;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"000000"};

    const std::vector<std::uint8_t> digest(32, 0xCD);
    EXPECT_EQ(signRaw(resolved(candidates, certId, *session), Mechanism::EcdsaSign, digest, &pin, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::AuthFailed);
    ASSERT_EQ(stub->m_deposits.size(), 2u);
    EXPECT_TRUE(stub->m_deposits[1].second) << "erased on the failure path as well";
}

TEST(LmRawCrypto, ABlockedPinOnAMarkedKeyIsAnAuthFailure)
{
    auto cert = ecCert(0x9C);
    cert.alwaysAuthenticate = true;
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    stub->m_signOutcome = SignResultOutcome::PinBlocked;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"000000"};

    const std::vector<std::uint8_t> digest(32, 0xCD);
    EXPECT_EQ(signRaw(resolved(candidates, certId, *session), Mechanism::EcdsaSign, digest, &pin, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::AuthFailed);
}

TEST(LmRawCrypto, AWrongPinOnAMarkedKeysDecryptionIsAnAuthFailure)
{
    auto cert = rsaCert(0x9D, /*alwaysAuthenticate=*/true);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    stub->m_decipherOutcome = DecipherResultOutcome::PinIncorrect;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"000000"};

    const std::vector<std::uint8_t> ciphertext(256, 0x42);
    EXPECT_EQ(decryptRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Decrypt, ciphertext, &pin, *session,
                         LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::AuthFailed);
}

TEST(LmRawCrypto, TheRsaPkcsMechanismPresentsThePinThroughThePluginToo)
{
    // A DigestInfo card signs RSA_PKCS over the caller's block; the deposited
    // PIN is presented by the plugin inside the sign, with no separate VERIFY
    // in between.
    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    stub->m_signsHashOnCard = false;
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};

    const std::vector<std::uint8_t> digestInfo(51, 0x30);
    const auto result = signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, digestInfo, &pin,
                                *session, LibreSCRS::CancelToken{});

    EXPECT_EQ(result.status, RawCryptoStatus::Ok);
    ASSERT_TRUE(stub->m_lastSignMechanism.has_value());
    EXPECT_EQ(*stub->m_lastSignMechanism, SignMechanism::RSA_PKCS);
    EXPECT_EQ(stub->m_signCalls, 1);
    ASSERT_EQ(stub->m_deposits.size(), 1u) << "deposited once, kept for the lease";
    EXPECT_FALSE(stub->m_deposits[0].second);
}

TEST(LmRawCrypto, AnEmptyPinIsNeverHandedToThePlugin)
{
    // An empty value erases the plugin's deposit, so the card would run the
    // operation on whatever the held session is already verified for. Refused
    // as a failed PIN, before the key is used; a PIN kept from an earlier
    // operation is erased on the way out like on any other failure.
    auto cert = rsaCert(0x9C, /*alwaysAuthenticate=*/true);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const LibreSCRS::Secure::String empty;

    const std::vector<std::uint8_t> input(32, 0x11);
    EXPECT_EQ(signRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Sign, input, &empty, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::AuthFailed);
    const std::vector<std::uint8_t> ciphertext(256, 0x42);
    EXPECT_EQ(decryptRaw(resolved(candidates, certId, *session), Mechanism::RsaPkcs1Decrypt, ciphertext, &empty,
                         *session, LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::AuthFailed);
    EXPECT_EQ(stub->m_signCalls, 0);
    EXPECT_EQ(stub->m_decipherCalls, 0);
    for (const auto& write : stub->m_deposits) {
        EXPECT_EQ(write, (Deposit{kKeyPin, true})) << "only erasures, never a deposit";
    }
}

TEST(LmRawCrypto, AMarkedKeyThatMayNotDecryptAsksForNoConsent)
{
    // The certificate forbids decryption: answering ConsentRequired first
    // would cost the human a PIN prompt for an operation refused right after.
    KeyedCert cd;
    cd.derBytes = makeV3DerWithKeyUsage("digitalSignature,nonRepudiation");
    pairWithKey(cd, 0x9C);
    cd.alwaysAuthenticate = true;
    const std::string certId = sha256Hex(cd.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cd);
    const CandidateList candidates{stub};
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");

    const std::vector<std::uint8_t> ciphertext(256, 0x42);
    EXPECT_EQ(preflightOn(candidates, certId, Mechanism::RsaPkcs1Decrypt, ciphertext, *session).status,
              RawCryptoStatus::NotSupported);
    EXPECT_EQ(stub->m_decipherCalls, 0);
}

// The digest IS the ECDSA mechanism's input, so its length names the hash --
// exactly, no rounding: 20 (SHA-1) and 51 (a DigestInfo) are refused.
TEST(LmRawCrypto, EcdsaMechanismIsTheDigestsOwn)
{
    using M = LibreSCRS::Plugin::SignMechanism;
    EXPECT_EQ(ecdsaMechanismForDigest(32), M::ECDSA_SHA256);
    EXPECT_EQ(ecdsaMechanismForDigest(48), M::ECDSA_SHA384);
    EXPECT_EQ(ecdsaMechanismForDigest(64), M::ECDSA_SHA512);
    for (std::size_t bad : {std::size_t{0}, std::size_t{20}, std::size_t{49}, std::size_t{51}, std::size_t{65}}) {
        EXPECT_FALSE(ecdsaMechanismForDigest(bad).has_value()) << bad;
    }
}

// A mechanism of the wrong family for the key is refused before anything
// else: no PIN is deposited, the key is not used.
TEST(LmRawCrypto, PreflightRefusesAMechanismOfTheWrongFamily)
{
    namespace T = LibreSCRS::Agent::Test;
    KeyedCert ec;
    ec.derBytes = T::selfSignedCert(T::ecKey("P-384").get(), "LK", "critical,digitalSignature,keyEncipherment");
    pairWithKey(ec, std::uint16_t{0x47});
    auto ecStub = std::make_shared<RecordingStubPlugin>("pkcs15", ec);
    auto rsa = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    auto rsaStub = std::make_shared<RecordingStubPlugin>("opensc", rsa);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");

    const std::vector<std::uint8_t> digestInfo(51, 0x30);
    EXPECT_EQ(preflightOn({ecStub}, sha256Hex(ec.derBytes), Mechanism::RsaPkcs1Sign, digestInfo, *session).status,
              RawCryptoStatus::InvalidInput);
    EXPECT_EQ(preflightOn({ecStub}, sha256Hex(ec.derBytes), Mechanism::RsaPkcs1Decrypt,
                          std::vector<std::uint8_t>(96, 0x01), *session)
                  .status,
              RawCryptoStatus::InvalidInput)
        << "an EC key with keyEncipherment still does not decrypt";
    EXPECT_EQ(preflightOn({rsaStub}, sha256Hex(rsa.derBytes), Mechanism::EcdsaSign, std::vector<std::uint8_t>(32, 0x01),
                          *session)
                  .status,
              RawCryptoStatus::InvalidInput);
    EXPECT_EQ(ecStub->m_signCalls + ecStub->m_decipherCalls + rsaStub->m_signCalls, 0);
    EXPECT_TRUE(ecStub->m_deposits.empty());
    EXPECT_TRUE(rsaStub->m_deposits.empty());
}

// Lengths the card would refuse -- or worse, answer with a plain 6A80 that ends
// a PACE secure-messaging session -- are refused here instead.
TEST(LmRawCrypto, PreflightRefusesAnInputOfTheWrongLength)
{
    namespace T = LibreSCRS::Agent::Test;
    KeyedCert ec;
    ec.derBytes = T::selfSignedCert(T::ecKey("P-384").get(), "LK", "critical,digitalSignature");
    pairWithKey(ec, std::uint16_t{0x47});
    auto rsa = rsaCert(0x9A, /*alwaysAuthenticate=*/false); // 2048 bits: k = 256
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const CandidateList ecCand{std::make_shared<RecordingStubPlugin>("pkcs15", ec)};
    const CandidateList rsaCand{std::make_shared<RecordingStubPlugin>("opensc", rsa)};
    auto hashing = std::make_shared<RecordingStubPlugin>("pkcs15", rsa);
    hashing->m_preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
    const CandidateList paceCand{hashing};
    const auto ecId = sha256Hex(ec.derBytes);
    const auto rsaId = sha256Hex(rsa.derBytes);
    const auto status = [&](const CandidateList& c, const std::string& id, Mechanism m, std::size_t len) {
        return preflightOn(c, id, m, std::vector<std::uint8_t>(len, 0x01), *session).status;
    };
    EXPECT_EQ(status(ecCand, ecId, Mechanism::EcdsaSign, 20), RawCryptoStatus::InvalidInput);
    EXPECT_EQ(status(ecCand, ecId, Mechanism::EcdsaSign, 51), RawCryptoStatus::InvalidInput);
    EXPECT_EQ(status(ecCand, ecId, Mechanism::EcdsaSign, 48), RawCryptoStatus::Ok);
    EXPECT_EQ(status(rsaCand, rsaId, Mechanism::RsaPkcs1Sign, 0), RawCryptoStatus::InvalidInput);
    EXPECT_EQ(status(rsaCand, rsaId, Mechanism::RsaPkcs1Sign, 246), RawCryptoStatus::InvalidInput); // > k - 11
    EXPECT_EQ(status(rsaCand, rsaId, Mechanism::RsaPkcs1Sign, 245), RawCryptoStatus::Ok);
    EXPECT_EQ(status(paceCand, rsaId, Mechanism::Sha256RsaPkcs1Sign, 0), RawCryptoStatus::InvalidInput);
    EXPECT_EQ(status(paceCand, rsaId, Mechanism::Sha256RsaPkcs1Sign, 4096), RawCryptoStatus::Ok);
    EXPECT_EQ(status(rsaCand, rsaId, Mechanism::RsaPkcs1Decrypt, 255), RawCryptoStatus::InvalidInput);
    EXPECT_EQ(status(rsaCand, rsaId, Mechanism::RsaPkcs1Decrypt, 256), RawCryptoStatus::Ok);
}

// The preflight's read is the one the operation uses: one read of the card's
// certificates for the whole signature, and the resolved key is the one asked for.
TEST(LmRawCrypto, PreflightResolvesTheKeyTheOperationThenUses)
{
    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};
    const std::vector<std::uint8_t> digestInfo(51, 0x30);

    const auto checked = preflightOn({stub}, certId, Mechanism::RsaPkcs1Sign, digestInfo, *session);
    ASSERT_EQ(checked.status, RawCryptoStatus::Ok);
    ASSERT_TRUE(checked.key.has_value());
    EXPECT_EQ(sha256Hex(checked.key->certificate.derBytes), certId);
    EXPECT_EQ(
        signRaw(*checked.key, Mechanism::RsaPkcs1Sign, digestInfo, &pin, *session, LibreSCRS::CancelToken{}).status,
        RawCryptoStatus::Ok);
    EXPECT_EQ(stub->m_readCalls, 1) << "the card's certificates are read once per signature";
    EXPECT_EQ(stub->m_keysUsed, std::vector<LibreSCRS::Plugin::KeyId>{*cert.key})
        << "the plugin is told the key the certificate names";
}

// The PIN of an operation is deposited under the PIN the key's own record
// names, whichever PIN of the card that is.
TEST(LmRawCrypto, ThePinIsDepositedUnderTheKeysOwnPin)
{
    const LibreSCRS::Plugin::PinId inDirectory{0x81, LibreSCRS::Plugin::PinScope::Df, {0x0D, 0xF5}};
    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    cert.pin = inDirectory;
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};
    const std::vector<std::uint8_t> digestInfo(51, 0x30);

    const auto result = signRaw(resolved({stub}, certId, *session), Mechanism::RsaPkcs1Sign, digestInfo, &pin, *session,
                                LibreSCRS::CancelToken{});
    EXPECT_EQ(result.status, RawCryptoStatus::Ok);
    ASSERT_EQ(stub->m_deposits.size(), 1u);
    EXPECT_EQ(stub->m_deposits[0], (Deposit{inDirectory, false}));
}

// On a card with two PINs, each one protecting its own key, the PIN given for
// an operation is deposited under the PIN of the key that operation uses, and
// under no other: the card log shows one depositPin, and it names that PIN.
TEST(LmRawCrypto, DepositGoesToTheKeysPinNotAnother)
{
    namespace S = CardScenarios;
    auto s = S::userPinAndSignPinKeys();
    const CandidateList candidates = s.candidates();
    const std::vector<std::uint8_t> digest(32, 0xAB);
    const auto depositsInLog = [&] {
        std::vector<CardCall> out;
        for (auto& call : s.card->log.calls()) {
            if (call.entry == CardEntry::DepositPin) {
                out.push_back(std::move(call));
            }
        }
        return out;
    };

    // The authentication key, under the general PIN.
    const LibreSCRS::Secure::String userPin{std::string{S::kOtherPinValue}};
    auto key = resolved(candidates, sha256Hex(s.otherCertificate), *s.session);
    ASSERT_EQ(key.record.id, s.otherKey);
    ASSERT_EQ(key.record.pin, s.otherPin);
    s.card->log.clear();
    EXPECT_EQ(signRaw(key, Mechanism::EcdsaSign, digest, &userPin, *s.session, LibreSCRS::CancelToken{}).status,
              RawCryptoStatus::Ok);
    auto deposits = depositsInLog();
    ASSERT_EQ(deposits.size(), 1u) << describe(s.card->log.calls());
    EXPECT_EQ(deposits[0].pin, s.otherPin);
    EXPECT_EQ(deposits[0].valueLengths, std::vector<std::size_t>{S::kOtherPinValue.size()});
    EXPECT_TRUE(s.plugin().holdsDeposit(*s.session, s.otherPin));
    EXPECT_FALSE(s.plugin().holdsDeposit(*s.session, s.pin)) << "the signature PIN was not given";

    // The signature key, under the signature PIN: the general PIN deposited
    // above is not what it is used with.
    const LibreSCRS::Secure::String signPin{std::string{S::kPinValue}};
    key = resolved(candidates, sha256Hex(s.certificate), *s.session);
    ASSERT_EQ(key.record.id, s.key);
    s.card->log.clear();
    EXPECT_EQ(signRaw(key, Mechanism::EcdsaSign, digest, &signPin, *s.session, LibreSCRS::CancelToken{}).status,
              RawCryptoStatus::Ok);
    deposits = depositsInLog();
    ASSERT_EQ(deposits.size(), 1u) << describe(s.card->log.calls());
    EXPECT_EQ(deposits[0].pin, s.pin);
    EXPECT_EQ(s.card->pin(s.otherPin).retriesLeft, s.card->pin(s.otherPin).retriesMax)
        << "the general PIN was never presented for the signature key";
}

// A plugin that does not take the PIN never runs the operation: the key is
// not used on whatever the card happens to be verified for.
TEST(LmRawCrypto, APluginThatDoesNotTakeThePinRunsNoOperation)
{
    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    stub->m_keepsDeposits = false;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};
    const std::vector<std::uint8_t> digestInfo(51, 0x30);
    const std::vector<std::uint8_t> ciphertext(256, 0x42);

    EXPECT_EQ(signRaw(resolved({stub}, certId, *session), Mechanism::RsaPkcs1Sign, digestInfo, &pin, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::CardError);
    EXPECT_EQ(decryptRaw(resolved({stub}, certId, *session), Mechanism::RsaPkcs1Decrypt, ciphertext, &pin, *session,
                         LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::CardError);
    EXPECT_EQ(stub->m_signCalls, 0) << "the key was not used";
    EXPECT_EQ(stub->m_decipherCalls, 0);
    EXPECT_TRUE(stub->m_keysUsed.empty());
}

// A key whose protection the card does not tell, with no PIN named, is never
// used: not found, before a PIN or a consent is asked for and before the card
// is touched. It must not run on whatever the card is already verified for.
TEST(LmRawCrypto, AKeyWhosePinIsNotNamedIsNeverUsed)
{
    for (const bool marked : {false, true}) {
        auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/marked);
        cert.pin.reset();
        cert.protectionKnown = false;
        const std::string certId = sha256Hex(cert.derBytes);
        auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
        auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
        const LibreSCRS::Secure::String pin{"654321"};
        const std::vector<std::uint8_t> digestInfo(51, 0x30);
        const std::vector<std::uint8_t> ciphertext(256, 0x42);

        const auto checked = preflightOn({stub}, certId, Mechanism::RsaPkcs1Sign, digestInfo, *session);
        EXPECT_EQ(checked.status, RawCryptoStatus::KeyNotFound) << "refused before any prompt; marked=" << marked;
        EXPECT_FALSE(checked.key.has_value());

        // The card view does not offer such a key; an operation handed one
        // anyway refuses it on its own.
        ResolvedKey key;
        key.plugin = stub;
        key.certificate = cert;
        key.record.id = *cert.key;
        key.record.protection = LibreSCRS::Plugin::KeyProtection::Unknown;
        key.record.canSign = true;
        key.record.canDecipher = true;
        key.record.alwaysAuthenticate = marked;
        for (const LibreSCRS::Secure::String* given : {static_cast<const LibreSCRS::Secure::String*>(nullptr), &pin}) {
            EXPECT_EQ(
                signRaw(key, Mechanism::RsaPkcs1Sign, digestInfo, given, *session, LibreSCRS::CancelToken{}).status,
                RawCryptoStatus::KeyNotFound)
                << "marked=" << marked << " pin given=" << (given != nullptr);
            EXPECT_EQ(decryptRaw(key, Mechanism::RsaPkcs1Decrypt, ciphertext, given, *session, LibreSCRS::CancelToken{})
                          .status,
                      RawCryptoStatus::KeyNotFound)
                << "marked=" << marked << " pin given=" << (given != nullptr);
        }
        EXPECT_EQ(stub->m_signCalls, 0) << "the key was not used";
        EXPECT_EQ(stub->m_decipherCalls, 0);
        EXPECT_TRUE(stub->m_deposits.empty()) << "nothing deposited, nothing erased";
    }
}

// A key the card runs without a PIN has no PIN to deposit under: the
// operation runs, and nothing is deposited or erased, PIN given or not.
TEST(LmRawCrypto, AKeyWithoutAPinTakesNoDeposit)
{
    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    cert.pin.reset();
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};
    const std::vector<std::uint8_t> digestInfo(51, 0x30);

    EXPECT_EQ(signRaw(resolved({stub}, certId, *session), Mechanism::RsaPkcs1Sign, digestInfo, &pin, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::Ok);
    EXPECT_EQ(signRaw(resolved({stub}, certId, *session), Mechanism::RsaPkcs1Sign, digestInfo, nullptr, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::Ok);
    EXPECT_EQ(stub->m_signCalls, 2);
    EXPECT_TRUE(stub->m_deposits.empty());
}

// The operation runs exactly the mechanism the caller named. A plugin that
// lacks it answers NotSupported -- there is no second, different try.
TEST(LmRawCrypto, SignRawCallsExactlyTheRequestedPluginMechanism)
{
    auto cert = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    const std::string certId = sha256Hex(cert.derBytes);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};
    const std::vector<std::uint8_t> input(51, 0x30);

    auto hashOnCard = std::make_shared<RecordingStubPlugin>("pkcs15", cert);
    EXPECT_EQ(signRaw(resolved({hashOnCard}, certId, *session), Mechanism::Sha256RsaPkcs1Sign, input, &pin, *session,
                      LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::Ok);
    EXPECT_EQ(hashOnCard->m_lastSignMechanism, SignMechanism::RSA_SHA256);
    EXPECT_EQ(hashOnCard->m_signCalls, 1);

    auto digestInfoCard = std::make_shared<RecordingStubPlugin>("opensc", cert);
    digestInfoCard->m_signsHashOnCard = false;
    EXPECT_EQ(signRaw(resolved({digestInfoCard}, certId, *session), Mechanism::Sha256RsaPkcs1Sign, input, &pin,
                      *session, LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::NotSupported)
        << "a card without on-card hashing is told so, never handed the block as a DigestInfo";
    EXPECT_EQ(digestInfoCard->m_signCalls, 1) << "no fallback to another mechanism";
}

// A PACE card's RSA key hashes the message on the card, so a caller-built
// PKCS#1 block cannot be signed with it, and any other card's RSA key takes
// only such a block, never a message to hash: each is refused before any PIN
// prompt, for every client alike, rather than after the PIN in the plugin.
// The mechanism each key does take, and ECDSA with an EC key on a PACE card,
// still pass.
TEST(LmRawCrypto, PreflightGivesAnRsaKeyOnlyTheMechanismItsCardTakes)
{
    namespace T = LibreSCRS::Agent::Test;
    auto rsa = rsaCert(0x9A, /*alwaysAuthenticate=*/false);
    auto pace = std::make_shared<RecordingStubPlugin>("pkcs15", rsa);
    pace->m_preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
    auto plain = std::make_shared<RecordingStubPlugin>("opensc", rsa);
    KeyedCert ec;
    ec.derBytes = T::selfSignedCert(T::ecKey("P-384").get(), "LK", "critical,digitalSignature");
    pairWithKey(ec, std::uint16_t{0x47});
    auto paceEc = std::make_shared<RecordingStubPlugin>("pkcs15", ec);
    paceEc->m_preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const auto rsaId = sha256Hex(rsa.derBytes);
    const std::vector<std::uint8_t> digestInfo(51, 0x30);

    EXPECT_EQ(preflightOn({pace}, rsaId, Mechanism::RsaPkcs1Sign, digestInfo, *session).status,
              RawCryptoStatus::InvalidInput);
    EXPECT_EQ(preflightOn({pace}, rsaId, Mechanism::Sha256RsaPkcs1Sign, digestInfo, *session).status,
              RawCryptoStatus::Ok);
    EXPECT_EQ(preflightOn({plain}, rsaId, Mechanism::RsaPkcs1Sign, digestInfo, *session).status, RawCryptoStatus::Ok);
    EXPECT_EQ(preflightOn({plain}, rsaId, Mechanism::Sha256RsaPkcs1Sign, digestInfo, *session).status,
              RawCryptoStatus::InvalidInput)
        << "a card that does not hash is never handed a message to hash";
    EXPECT_EQ(preflightOn({paceEc}, sha256Hex(ec.derBytes), Mechanism::EcdsaSign, std::vector<std::uint8_t>(48, 0x01),
                          *session)
                  .status,
              RawCryptoStatus::Ok);
    EXPECT_EQ(pace->m_signCalls + plain->m_signCalls + paceEc->m_signCalls, 0);
    EXPECT_TRUE(pace->m_deposits.empty());
}

// --- RSA-PSS: the digest in, the mechanism of its hash out -------------------

namespace {

struct PssCase
{
    Mechanism mechanism;
    SignMechanism pluginMechanism;
    std::size_t digestLength;
};

const std::array<PssCase, 3> kPssCases{{
    {Mechanism::RsaPssSha256Sign, SignMechanism::RSA_PSS_SHA256, 32},
    {Mechanism::RsaPssSha384Sign, SignMechanism::RSA_PSS_SHA384, 48},
    {Mechanism::RsaPssSha512Sign, SignMechanism::RSA_PSS_SHA512, 64},
}};

// An RSA key of @p bits whose card's plugin says whether it signs RSA-PSS.
KeyedCert rsaPssCert(unsigned bits, bool canSignPss)
{
    namespace T = LibreSCRS::Agent::Test;
    KeyedCert cd;
    cd.derBytes = T::selfSignedCert(T::rsaKey(bits).get(), "Pss", "critical,digitalSignature");
    pairWithKey(cd, std::uint16_t{0x9A});
    cd.canSignPss = canSignPss;
    return cd;
}

} // namespace

// An RSA key the plugin signs RSA-PSS with takes each of the three mechanisms
// with the digest of that mechanism's hash, and with nothing else.
TEST(LmRawCrypto, PreflightGivesRsaPssTheDigestOfItsHashAndNothingElse)
{
    const auto cert = rsaPssCert(2048, /*canSignPss=*/true);
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    for (const PssCase& c : kPssCases) {
        const auto ok =
            preflightOn({stub}, certId, c.mechanism, std::vector<std::uint8_t>(c.digestLength, 0x01), *session);
        EXPECT_EQ(ok.status, RawCryptoStatus::Ok) << c.digestLength;
        EXPECT_TRUE(ok.key.has_value()) << c.digestLength;
        for (const std::size_t bad : {std::size_t{0}, std::size_t{20}, c.digestLength - 1, c.digestLength + 1}) {
            EXPECT_EQ(preflightOn({stub}, certId, c.mechanism, std::vector<std::uint8_t>(bad, 0x01), *session).status,
                      RawCryptoStatus::InvalidInput)
                << "a " << bad << "-byte input under a " << c.digestLength << "-byte hash";
        }
    }
    EXPECT_EQ(stub->m_signCalls, 0);
    EXPECT_TRUE(stub->m_deposits.empty()) << "a refusal asks for no PIN";
}

// The mechanism is refused, before any PIN, for a key the plugin does not sign
// RSA-PSS with, for an EC key whatever a transport said about it, and for a
// modulus too short to hold the block; it never runs as another mechanism.
TEST(LmRawCrypto, PreflightRefusesRsaPssForAKeyThatDoesNotSignIt)
{
    namespace T = LibreSCRS::Agent::Test;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const auto status = [&](const std::shared_ptr<RecordingStubPlugin>& stub, const KeyedCert& cert, const PssCase& c) {
        return preflightOn({stub}, sha256Hex(cert.derBytes), c.mechanism,
                           std::vector<std::uint8_t>(c.digestLength, 0x01), *session)
            .status;
    };

    const auto plain = rsaPssCert(2048, /*canSignPss=*/false);
    auto plainStub = std::make_shared<RecordingStubPlugin>("opensc", plain);
    // A PACE card's plugin never reports the capability for its RSA key.
    auto paceStub = std::make_shared<RecordingStubPlugin>("pkcs15", plain);
    paceStub->m_preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
    KeyedCert ec;
    ec.derBytes = T::selfSignedCert(T::ecKey("P-384").get(), "LK", "critical,digitalSignature");
    pairWithKey(ec, std::uint16_t{0x47});
    ec.canSignPss = true; // a plugin's mistake must not make an EC key sign RSA-PSS
    auto ecStub = std::make_shared<RecordingStubPlugin>("pkcs15", ec);
    for (const PssCase& c : kPssCases) {
        EXPECT_EQ(status(plainStub, plain, c), RawCryptoStatus::InvalidInput) << c.digestLength;
        EXPECT_EQ(status(paceStub, plain, c), RawCryptoStatus::InvalidInput) << c.digestLength;
        EXPECT_EQ(status(ecStub, ec, c), RawCryptoStatus::InvalidInput) << c.digestLength;
    }

    // 1024 bits hold a SHA-256 and a SHA-384 block (66 and 98 bytes of 128), not a SHA-512 one (130).
    const auto small = rsaPssCert(1024, /*canSignPss=*/true);
    auto smallStub = std::make_shared<RecordingStubPlugin>("opensc", small);
    EXPECT_EQ(status(smallStub, small, kPssCases[0]), RawCryptoStatus::Ok);
    EXPECT_EQ(status(smallStub, small, kPssCases[1]), RawCryptoStatus::Ok);
    EXPECT_EQ(status(smallStub, small, kPssCases[2]), RawCryptoStatus::InvalidInput);

    EXPECT_EQ(plainStub->m_signCalls + paceStub->m_signCalls + ecStub->m_signCalls + smallStub->m_signCalls, 0);
    EXPECT_TRUE(plainStub->m_deposits.empty());
    EXPECT_TRUE(smallStub->m_deposits.empty());
}

// The operation hands the plugin exactly the RSA-PSS mechanism of the hash the
// caller named. A plugin that lacks it answers NotSupported; the digest is
// never signed as a PKCS#1 v1.5 block instead.
TEST(LmRawCrypto, SignRawRunsEachRsaPssMechanismAsItself)
{
    const auto cert = rsaPssCert(2048, /*canSignPss=*/true);
    const std::string certId = sha256Hex(cert.derBytes);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};
    for (const PssCase& c : kPssCases) {
        const std::vector<std::uint8_t> digest(c.digestLength, 0x5A);
        auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
        EXPECT_EQ(
            signRaw(resolved({stub}, certId, *session), c.mechanism, digest, &pin, *session, LibreSCRS::CancelToken{})
                .status,
            RawCryptoStatus::Ok)
            << c.digestLength;
        EXPECT_EQ(stub->m_lastSignMechanism, c.pluginMechanism) << c.digestLength;
        EXPECT_EQ(stub->m_signCalls, 1);

        auto without = std::make_shared<RecordingStubPlugin>("opensc", cert);
        without->m_signsPss = false;
        EXPECT_EQ(signRaw(resolved({without}, certId, *session), c.mechanism, digest, &pin, *session,
                          LibreSCRS::CancelToken{})
                      .status,
                  RawCryptoStatus::NotSupported)
            << c.digestLength;
        EXPECT_EQ(without->m_lastSignMechanism, c.pluginMechanism) << "asked for itself";
        EXPECT_EQ(without->m_signCalls, 1) << "no second try with another mechanism";
    }
}

// The card's consent rule holds for RSA-PSS as for every other signature: a
// key marked for consent per operation is not used without this operation's PIN.
TEST(LmRawCrypto, AMarkedKeyAsksForConsentUnderRsaPssToo)
{
    auto cert = rsaPssCert(2048, /*canSignPss=*/true);
    cert.alwaysAuthenticate = true;
    const std::string certId = sha256Hex(cert.derBytes);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cert);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const std::vector<std::uint8_t> digest(48, 0x5A);
    const auto r = signRaw(resolved({stub}, certId, *session), Mechanism::RsaPssSha384Sign, digest, nullptr, *session,
                           LibreSCRS::CancelToken{});
    EXPECT_EQ(r.status, RawCryptoStatus::ConsentRequired);
    EXPECT_TRUE(r.alwaysAuthenticate);
    EXPECT_EQ(stub->m_signCalls, 0);
}

// --- deriveRaw: ECDH with the resolved key ---------------------------------

namespace {

KeyedCert lkDeriveCert(bool canDerive, LibreSCRS::Agent::Test::PkeyPtr& keyOut)
{
    namespace T = LibreSCRS::Agent::Test;
    keyOut = T::ecKey("P-384");
    KeyedCert cd;
    cd.derBytes = T::selfSignedCert(keyOut.get(), "LK", "critical,digitalSignature,keyAgreement");
    pairWithKey(cd, std::uint16_t{0x47});
    cd.canDerive = canDerive;
    return cd;
}

} // namespace

TEST(LmRawCrypto, DeriveRunsEcdhRawOnTheResolvedKey)
{
    namespace T = LibreSCRS::Agent::Test;
    T::PkeyPtr key{nullptr, &EVP_PKEY_free};
    auto cd = lkDeriveCert(/*canDerive=*/true, key);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cd);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};
    const auto peer = T::encodedPublicPoint(T::ecKey("P-384").get());

    const auto checked = preflightOn({stub}, sha256Hex(cd.derBytes), Mechanism::EcdhDerive, peer, *session);
    ASSERT_EQ(checked.status, RawCryptoStatus::Ok);
    ASSERT_TRUE(checked.key.has_value());
    const auto result = deriveRaw(*checked.key, Mechanism::EcdhDerive, peer, &pin, *session, LibreSCRS::CancelToken{});
    EXPECT_EQ(result.status, RawCryptoStatus::Ok);
    EXPECT_EQ(result.bytes, std::vector<std::uint8_t>(48, 0x5A));
    EXPECT_EQ(stub->m_lastDecipherMechanism, DecipherMechanism::ECDH_RAW);
    ASSERT_EQ(stub->m_deposits.size(), 1u) << "deposited once, kept for an ordinary key's lease";
}

// The secret is ceil(bits/8) bytes of the key's curve, as the wire promises
// its clients: a plugin answer of any other length is a card error, and
// none of it is handed on.
TEST(LmRawCrypto, ADeriveAnswerOfAnotherLengthIsACardError)
{
    namespace T = LibreSCRS::Agent::Test;
    T::PkeyPtr key{nullptr, &EVP_PKEY_free};
    auto cd = lkDeriveCert(/*canDerive=*/true, key);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};
    const auto peer = T::encodedPublicPoint(T::ecKey("P-384").get());
    for (const std::size_t length : {std::size_t{47}, std::size_t{49}, std::size_t{0}}) {
        auto stub = std::make_shared<RecordingStubPlugin>("opensc", cd);
        stub->m_ecdhSecretLength = length;
        const auto r = deriveRaw(resolved({stub}, sha256Hex(cd.derBytes), *session), Mechanism::EcdhDerive, peer, &pin,
                                 *session, LibreSCRS::CancelToken{});
        EXPECT_EQ(r.status, RawCryptoStatus::CardError) << length;
        EXPECT_TRUE(r.bytes.empty()) << length;
    }
}

TEST(LmRawCrypto, ADeriveWithoutAPinOnAMarkedKeyAsksForConsent)
{
    namespace T = LibreSCRS::Agent::Test;
    T::PkeyPtr key{nullptr, &EVP_PKEY_free};
    auto cd = lkDeriveCert(/*canDerive=*/true, key);
    cd.alwaysAuthenticate = true;
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cd);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const auto peer = T::encodedPublicPoint(T::ecKey("P-384").get());
    const auto r = deriveRaw(resolved({stub}, sha256Hex(cd.derBytes), *session), Mechanism::EcdhDerive, peer, nullptr,
                             *session, LibreSCRS::CancelToken{});
    EXPECT_EQ(r.status, RawCryptoStatus::ConsentRequired);
    EXPECT_EQ(stub->m_decipherCalls, 0);
}

// The peer point is checked against the card key's curve before any prompt:
// a wrong length, a compressed or infinity point, a point off the curve, a
// point of another curve -- all refused, none reaches the card (a plain 6A80
// under PACE secure messaging would end the session).
TEST(LmRawCrypto, PreflightRefusesAPointTheKeysCurveDoesNotHold)
{
    namespace T = LibreSCRS::Agent::Test;
    T::PkeyPtr key{nullptr, &EVP_PKEY_free};
    auto cd = lkDeriveCert(/*canDerive=*/true, key);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cd);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const auto id = sha256Hex(cd.derBytes);
    const auto good = T::encodedPublicPoint(T::ecKey("P-384").get());
    EXPECT_EQ(preflightOn({stub}, id, Mechanism::EcdhDerive, good, *session).status, RawCryptoStatus::Ok);
    auto offCurve = good;
    offCurve.back() ^= 0x01;
    auto compressed = good;
    compressed[0] = 0x02;
    const std::vector<std::vector<std::uint8_t>> bad{offCurve, compressed, std::vector<std::uint8_t>{0x00},
                                                     std::vector<std::uint8_t>(good.begin(), good.end() - 1),
                                                     T::encodedPublicPoint(T::ecKey("P-256").get())};
    for (const auto& point : bad) {
        EXPECT_EQ(preflightOn({stub}, id, Mechanism::EcdhDerive, point, *session).status, RawCryptoStatus::InvalidInput)
            << point.size();
    }
    EXPECT_EQ(stub->m_decipherCalls, 0);
    EXPECT_TRUE(stub->m_deposits.empty());
}

TEST(LmRawCrypto, PreflightRefusesDeriveOnAKeyThePluginCannotDriveWith)
{
    namespace T = LibreSCRS::Agent::Test;
    T::PkeyPtr key{nullptr, &EVP_PKEY_free};
    auto cd = lkDeriveCert(/*canDerive=*/false, key);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const auto peer = T::encodedPublicPoint(T::ecKey("P-384").get());
    auto stub = std::make_shared<RecordingStubPlugin>("pkcs15", cd);
    EXPECT_EQ(preflightOn({stub}, sha256Hex(cd.derBytes), Mechanism::EcdhDerive, peer, *session).status,
              RawCryptoStatus::InvalidInput);
    auto rsa = rsaCert(0x9A, false);
    rsa.canDerive = true;
    auto rsaStub = std::make_shared<RecordingStubPlugin>("opensc", rsa);
    EXPECT_EQ(preflightOn({rsaStub}, sha256Hex(rsa.derBytes), Mechanism::EcdhDerive, peer, *session).status,
              RawCryptoStatus::InvalidInput);
}

// The PIN guards signRaw keeps, held for a derive too: an empty PIN never
// reaches the plugin and leaves only erasures behind -- otherwise the card
// would run ECDH on whatever the held session is already verified for.
TEST(LmRawCrypto, ADeriveWithAnEmptyPinNeverReachesThePlugin)
{
    namespace T = LibreSCRS::Agent::Test;
    T::PkeyPtr key{nullptr, &EVP_PKEY_free};
    auto cd = lkDeriveCert(/*canDerive=*/true, key);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cd);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    const LibreSCRS::Secure::String empty;
    const auto peer = T::encodedPublicPoint(T::ecKey("P-384").get());
    EXPECT_EQ(deriveRaw(resolved({stub}, sha256Hex(cd.derBytes), *session), Mechanism::EcdhDerive, peer, &empty,
                        *session, LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::AuthFailed);
    EXPECT_EQ(stub->m_decipherCalls, 0);
    for (const auto& write : stub->m_deposits) {
        EXPECT_EQ(write, (Deposit{kKeyPin, true})) << "only erasures, never a deposit";
    }
}

// A key the card marks for consent per operation keeps no PIN past its derive.
TEST(LmRawCrypto, AMarkedKeysPinIsErasedAfterADerive)
{
    namespace T = LibreSCRS::Agent::Test;
    T::PkeyPtr key{nullptr, &EVP_PKEY_free};
    auto cd = lkDeriveCert(/*canDerive=*/true, key);
    cd.alwaysAuthenticate = true;
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cd);
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"654321"};
    const auto peer = T::encodedPublicPoint(T::ecKey("P-384").get());
    const auto r = deriveRaw(resolved({stub}, sha256Hex(cd.derBytes), *session), Mechanism::EcdhDerive, peer, &pin,
                             *session, LibreSCRS::CancelToken{});
    EXPECT_EQ(r.status, RawCryptoStatus::Ok);
    EXPECT_TRUE(r.alwaysAuthenticate);
    ASSERT_EQ(stub->m_deposits.size(), 2u);
    EXPECT_EQ(stub->m_deposits[0], (Deposit{kKeyPin, false})) << "the PIN is handed to the plugin for this derive";
    EXPECT_EQ(stub->m_deposits[1], (Deposit{kKeyPin, true})) << "and erased once the derive is done";
}

// The card refused the PIN: it must not stay behind for the plugin to present again.
TEST(LmRawCrypto, ARefusedPinOnADeriveIsErased)
{
    namespace T = LibreSCRS::Agent::Test;
    T::PkeyPtr key{nullptr, &EVP_PKEY_free};
    auto cd = lkDeriveCert(/*canDerive=*/true, key);
    auto stub = std::make_shared<RecordingStubPlugin>("opensc", cd);
    stub->m_decipherOutcome = DecipherResultOutcome::PinIncorrect;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("FakeReader");
    LibreSCRS::Secure::String pin{"000000"};
    const auto peer = T::encodedPublicPoint(T::ecKey("P-384").get());
    EXPECT_EQ(deriveRaw(resolved({stub}, sha256Hex(cd.derBytes), *session), Mechanism::EcdhDerive, peer, &pin, *session,
                        LibreSCRS::CancelToken{})
                  .status,
              RawCryptoStatus::AuthFailed);
    ASSERT_EQ(stub->m_deposits.size(), 2u);
    EXPECT_EQ(stub->m_deposits[1], (Deposit{kKeyPin, true}));
}
