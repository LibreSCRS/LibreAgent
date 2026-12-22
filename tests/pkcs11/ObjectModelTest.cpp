// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Pure mapping tests: an agent snapshot (readers/cards/certs + per-cert
// capability flags) -> PKCS#11 slots/tokens/objects/mechanisms. No D-Bus.
//
// The mechanism table is CAPABILITY-ADVERTISED, never card-type-hardcoded:
//  - a PKS-style token (certs with signingCapable + canDecrypt) advertises
//    ONLY raw CKM_RSA_PKCS (covering both sign and decrypt) — the combined
//    CKM_SHAxxx_RSA_PKCS mechanisms are NOT advertised because the
//    libcrypto-free module cannot compute the digest they require;
//  - a NAM-style hash-on-card token (canSign + signsHashOnCard, decrypt off)
//    advertises ONLY the combined CKM_SHA256_RSA_PKCS sign mechanism (the card
//    computes the digest from the raw message) and its key carries CKA_SIGN but
//    not CKA_DECRYPT;
//  - a fully capability-gated token (canSign == canDecrypt == false) advertises
//    NO mechanisms and its key carries neither CKA_SIGN nor CKA_DECRYPT.
// PSS is never advertised. CKM_ECDSA is advertised for an EC key only, and the
// hash-on-card choice is an RSA family's alone.

#include <LibreSCRS/Agent/pkcs11/ObjectModel.h>
#include <LibreSCRS/Agent/pkcs11/pkcs11.h>

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>
#include <gtest/gtest.h>

using namespace LibreSCRS::Pkcs11Agent;

namespace {

LibreSCRS::Agent::KeyIdentityBytes identityFilledWith(std::uint8_t b)
{
    LibreSCRS::Agent::KeyIdentityBytes id{};
    id.fill(b);
    return id;
}

AgentSnapshot oneCardOneCert()
{
    ReaderState r;
    r.readerPath = "/org/librescrs/Agent/reader/0";
    r.hasCard = true;
    r.tokenLabel = "LibreSCRS PKS";
    CertEntry c;
    c.certId = "abc123";
    c.label = "Sign";
    c.ckaId = {0x01};
    c.keyIdentity = identityFilledWith(0x01);
    c.signingCapable = true;
    c.canSign = true;    // PKS: CardPlugin::sign works
    c.canDecrypt = true; // PKS: CardPlugin::decipher works (keyUsage permits)
    c.keyType = LibreSCRS::Agent::KeyType::Rsa;
    c.keyBits = 2048;
    r.certs.push_back(c);
    return AgentSnapshot{.readers = {r}};
}

// NAM-style hash-on-card SSCD (IAS-ECC): the agent drives on-card SHA-256 RSA
// signing (canSign + signsHashOnCard) but decrypt is not supported (no on-card
// MSE-CT/PSO-DECIPHER). The card computes the digest, so the proxy advertises
// CKM_SHA256_RSA_PKCS (sign-only), not the DigestInfo CKM_RSA_PKCS.
AgentSnapshot namCard()
{
    ReaderState r;
    r.readerPath = "/org/librescrs/Agent/reader/1";
    r.hasCard = true;
    r.tokenLabel = "LibreSCRS NAM";
    CertEntry c;
    c.certId = "nam999";
    c.label = "Qualified Signature";
    c.ckaId = {0x02};
    c.keyIdentity = identityFilledWith(0x02);
    c.signingCapable = true;
    c.canSign = true;         // the agent supplies the eSign PIN + drives on-card sign
    c.signsHashOnCard = true; // IAS-ECC hashes the raw message on-card
    c.canDecrypt = false;     // decrypt is not supported on this card
    c.keyType = LibreSCRS::Agent::KeyType::Rsa;
    c.keyBits = 3072;
    r.certs.push_back(c);
    return AgentSnapshot{.readers = {r}};
}

// A capability-gated card: a signing cert is present, but the agent can drive
// NEITHER on-card sign nor decrypt (canSign == canDecrypt == false). Fail-closed:
// no mechanisms, and a key with neither CKA_SIGN nor CKA_DECRYPT.
AgentSnapshot gatedCard()
{
    AgentSnapshot s = namCard();
    s.readers[0].certs[0].canSign = false;
    s.readers[0].certs[0].signsHashOnCard = false;
    s.readers[0].certs[0].canDecrypt = false;
    return s;
}

bool hasMech(const std::vector<CK_MECHANISM_TYPE>& mechs, CK_MECHANISM_TYPE t)
{
    return std::find(mechs.begin(), mechs.end(), t) != mechs.end();
}

} // namespace

TEST(ObjectModel, SlotPerReaderTokenPresentWhenCard)
{
    auto m = ObjectModel::build(oneCardOneCert());
    ASSERT_EQ(m.slots.size(), 1u);
    EXPECT_TRUE(m.slots[0].tokenPresent);
    EXPECT_TRUE(m.slots[0].protectedAuthPath); // CKF_PROTECTED_AUTHENTICATION_PATH
    EXPECT_EQ(m.slots[0].readerPath, "/org/librescrs/Agent/reader/0");
}

TEST(ObjectModel, ThreeObjectsPerSigningCert)
{
    auto m = ObjectModel::build(oneCardOneCert());
    ASSERT_EQ(m.slots.size(), 1u);
    const auto& objs = m.slots[0].objects;
    int cert = 0, pub = 0, priv = 0;
    for (const auto& o : objs) {
        if (o.cls == CKO_CERTIFICATE) {
            ++cert;
            EXPECT_EQ(o.ckaId, std::vector<std::uint8_t>{0x01});
        }
        if (o.cls == CKO_PUBLIC_KEY)
            ++pub;
        if (o.cls == CKO_PRIVATE_KEY) {
            ++priv;
            EXPECT_TRUE(o.sign);
            EXPECT_TRUE(o.decrypt);
            EXPECT_EQ(o.ckaId, std::vector<std::uint8_t>{0x01});
            EXPECT_EQ(o.certId, "abc123");
        }
    }
    EXPECT_EQ(cert, 1);
    EXPECT_EQ(pub, 1);
    EXPECT_EQ(priv, 1);
}

TEST(ObjectModel, MechanismsAreRawRsaPkcsOnly_NoHashCombosNoPssNoEcdsa)
{
    auto m = ObjectModel::build(oneCardOneCert());
    const auto& mechs = m.slots[0].mechanisms;
    EXPECT_TRUE(hasMech(mechs, CKM_RSA_PKCS));
    // The combined hash-RSA mechanisms are NOT advertised: the libcrypto-free
    // module cannot hash, so it would sign a never-hashed message no verifier
    // accepts. Callers supply a complete DigestInfo to CKM_RSA_PKCS instead.
    EXPECT_FALSE(hasMech(mechs, CKM_SHA256_RSA_PKCS));
    EXPECT_FALSE(hasMech(mechs, CKM_SHA384_RSA_PKCS));
    EXPECT_FALSE(hasMech(mechs, CKM_SHA512_RSA_PKCS));
    EXPECT_FALSE(hasMech(mechs, CKM_RSA_PKCS_PSS)); // SR cards do not advertise PSS
    EXPECT_FALSE(hasMech(mechs, CKM_ECDSA));        // an RSA-only card
    // Exactly one advertised mechanism.
    EXPECT_EQ(mechs.size(), 1u);
}

TEST(ObjectModel, NoTokenWhenNoCard)
{
    AgentSnapshot s = oneCardOneCert();
    s.readers[0].hasCard = false;
    s.readers[0].certs.clear();
    auto m = ObjectModel::build(s);
    ASSERT_EQ(m.slots.size(), 1u);
    EXPECT_FALSE(m.slots[0].tokenPresent);
    EXPECT_TRUE(m.slots[0].objects.empty());
    EXPECT_TRUE(m.slots[0].mechanisms.empty());
}

// ---- NAM: hash-on-card sign-only (decrypt gated) ---------------------------

TEST(ObjectModel, NamHashOnCardTokenAdvertisesSha256RsaPkcsSignOnly)
{
    auto m = ObjectModel::build(namCard());
    ASSERT_EQ(m.slots.size(), 1u);
    EXPECT_TRUE(m.slots[0].tokenPresent);
    const auto& mechs = m.slots[0].mechanisms;
    // The card hashes on-card, so the proxy offers the combined
    // CKM_SHA256_RSA_PKCS (sign-only) and NOT the DigestInfo CKM_RSA_PKCS.
    EXPECT_EQ(mechs.size(), 1u);
    EXPECT_TRUE(hasMech(mechs, CKM_SHA256_RSA_PKCS));
    EXPECT_FALSE(hasMech(mechs, CKM_RSA_PKCS));
}

TEST(ObjectModel, NamPrivateKeyObjectSignsButDoesNotDecrypt)
{
    auto m = ObjectModel::build(namCard());
    ASSERT_EQ(m.slots.size(), 1u);
    bool sawPriv = false;
    for (const auto& o : m.slots[0].objects) {
        if (o.cls == CKO_PRIVATE_KEY) {
            sawPriv = true;
            EXPECT_TRUE(o.sign) << "NAM key signs on-card";
            EXPECT_FALSE(o.decrypt) << "NAM key does not decrypt";
        }
    }
    EXPECT_TRUE(sawPriv);
}

TEST(ObjectModel, FullyGatedTokenAdvertisesNoMechanismsNorKeyFlags)
{
    auto m = ObjectModel::build(gatedCard());
    ASSERT_EQ(m.slots.size(), 1u);
    EXPECT_TRUE(m.slots[0].tokenPresent);
    EXPECT_TRUE(m.slots[0].mechanisms.empty()) << "a card the agent cannot drive advertises nothing";
    bool sawPriv = false;
    for (const auto& o : m.slots[0].objects) {
        if (o.cls == CKO_PRIVATE_KEY) {
            sawPriv = true;
            EXPECT_FALSE(o.sign);
            EXPECT_FALSE(o.decrypt);
        }
    }
    // The cert + public key + a capability-less private key are still present.
    EXPECT_TRUE(sawPriv);
}

TEST(ObjectModel, SignOnlyCardOmitsDecryptMechanism)
{
    // A card whose key signs but cannot decrypt (keyUsage without
    // dataEncipherment) advertises CKM_RSA_PKCS sign but the key has no
    // CKA_DECRYPT. The mechanism CKM_RSA_PKCS still appears (it covers sign);
    // CKA_DECRYPT on the key is what gates decrypt per-object.
    AgentSnapshot s = oneCardOneCert();
    s.readers[0].certs[0].canDecrypt = false;
    auto m = ObjectModel::build(s);
    const auto& mechs = m.slots[0].mechanisms;
    EXPECT_TRUE(hasMech(mechs, CKM_RSA_PKCS));
    for (const auto& o : m.slots[0].objects) {
        if (o.cls == CKO_PRIVATE_KEY) {
            EXPECT_TRUE(o.sign);
            EXPECT_FALSE(o.decrypt);
        }
    }
}

TEST(ObjectModel, NonSigningCertProducesNoKeyObjects)
{
    // A cert without a usable signing key (signingCapable=false) yields only
    // its certificate: the proxy only surfaces keys that sign.
    AgentSnapshot s = oneCardOneCert();
    s.readers[0].certs[0].signingCapable = false;
    auto m = ObjectModel::build(s);
    ASSERT_EQ(m.slots[0].objects.size(), 1u);
    EXPECT_EQ(m.slots[0].objects[0].cls, CKO_CERTIFICATE);
    EXPECT_EQ(m.slots[0].objects[0].ckaId, std::vector<std::uint8_t>{0x01});
    EXPECT_TRUE(m.slots[0].mechanisms.empty());
}

// A loader shows the user the token label, so it names the holder the card's
// signing certificate names, and the reader the card sits in when there is no
// such certificate. A certificate that cannot sign does not name the token.
TEST(ObjectModel, TokenLabelIsTheSigningCertHolderElseTheReaderName)
{
    CertEntry auth;
    auth.label = auth.holderName = "Auth Only";
    auth.signingCapable = false;
    CertEntry holder;
    holder.label = holder.holderName = "Petar Petrović";
    holder.signingCapable = true;
    CertEntry second;
    second.label = second.holderName = "Second Holder";
    second.signingCapable = true;
    // A signing cert whose subject has no CN: its CKA_LABEL falls back to the
    // hex cert id, which must never become the token's name.
    CertEntry noCn;
    noCn.label = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    noCn.signingCapable = true;

    EXPECT_EQ(tokenLabelFor({auth, holder, second}, "ACS ACR39U ICC Reader"), "Petar Petrović");
    EXPECT_EQ(tokenLabelFor({noCn, holder}, "ACS ACR39U ICC Reader"), "Petar Petrović");
    EXPECT_EQ(tokenLabelFor({noCn}, "ACS ACR39U ICC Reader"), "ACS ACR39U ICC Reader");
    EXPECT_EQ(tokenLabelFor({auth}, "ACS ACR39U ICC Reader"), "ACS ACR39U ICC Reader");
    EXPECT_EQ(tokenLabelFor({}, "ACS ACR39U ICC Reader"), "ACS ACR39U ICC Reader");
    EXPECT_EQ(tokenLabelFor({}, ""), "");
}

// The serial is what tells two seated cards apart. It is the counter at the end
// of the agent's handle, on either transport, and when it has to be shortened
// to the field's 16 bytes it keeps the END, where two counters differ.
TEST(ObjectModel, TokenSerialIsTheHandleTailAndFitsTheField)
{
    EXPECT_EQ(tokenSerialFor("/org/librescrs/Agent/card/7"), "7");
    EXPECT_EQ(tokenSerialFor("obj/12"), "12");
    EXPECT_EQ(tokenSerialFor("c1"), "c1");

    const std::string a = tokenSerialFor("obj/1234567890123456781");
    const std::string b = tokenSerialFor("obj/1234567890123456782");
    EXPECT_EQ(a.size(), kTokenSerialMaxBytes);
    EXPECT_EQ(a, "4567890123456781");
    EXPECT_NE(a, b) << "two cards whose counters differ at the end collided";
}

// The serial the transport filled reaches the slot unchanged, and two readers'
// cards reach two different slots with two different serials.
TEST(ObjectModel, EachSlotCarriesItsOwnTokenSerial)
{
    AgentSnapshot s = oneCardOneCert();
    s.readers[0].tokenSerial = "3";
    ReaderState second = namCard().readers[0];
    second.tokenSerial = "5";
    s.readers.push_back(second);

    const auto m = ObjectModel::build(s);
    ASSERT_EQ(m.slots.size(), 2u);
    EXPECT_EQ(m.slots[0].tokenSerial, "3");
    EXPECT_EQ(m.slots[1].tokenSerial, "5");
    EXPECT_EQ(m.slots[0].tokenLabel, "LibreSCRS PKS");
    EXPECT_EQ(m.slots[1].tokenLabel, "LibreSCRS NAM");
}

// The reader's name rides to the slot for display; the handle stays the key.
TEST(ObjectModel, EachSlotCarriesItsReaderName)
{
    AgentSnapshot s = oneCardOneCert();
    s.readers[0].readerName = "ACS ACR39U ICC Reader";
    const auto m = ObjectModel::build(s);
    ASSERT_EQ(m.slots.size(), 1u);
    EXPECT_EQ(m.slots[0].readerName, "ACS ACR39U ICC Reader");
    EXPECT_EQ(m.slots[0].readerPath, "/org/librescrs/Agent/reader/0");
}

// The card's per-operation consent rule for a key lands on that key's private
// object, and only where the card set it.
TEST(ObjectModel, PrivateKeyCarriesTheCardsConsentRule)
{
    auto snap = oneCardOneCert();
    snap.readers[0].certs[0].alwaysAuthenticate = true;
    const auto m = ObjectModel::build(snap);
    ASSERT_EQ(m.slots.size(), 1u);
    int seen = 0;
    for (const auto& o : m.slots[0].objects) {
        if (o.cls == CKO_PRIVATE_KEY) {
            EXPECT_TRUE(o.alwaysAuthenticate);
            ++seen;
        }
    }
    EXPECT_EQ(seen, 1);

    const auto plain = ObjectModel::build(oneCardOneCert());
    ASSERT_EQ(plain.slots.size(), 1u);
    for (const auto& o : plain.slots[0].objects) {
        if (o.cls == CKO_PRIVATE_KEY)
            EXPECT_FALSE(o.alwaysAuthenticate) << "an unmarked key's private object stays unmarked";
    }
}

namespace {

// The new Serbian ID card: one EC P-384 key, the card's own 16-byte iD, a PACE
// card (the agent reports it as hash-on-card for RSA keys, which must not
// matter for an EC key).
CertEntry lkEntry()
{
    CertEntry c;
    c.certId = "lk";
    c.label = "LK";
    c.ckaId = {0xF7, 0x13, 0x4B, 0x02, 0x7C, 0xD6, 0x45, 0x57, 0x86, 0x0A, 0xF5, 0x4E, 0xB9, 0xCD, 0x1D, 0x41};
    c.keyIdentity = identityFilledWith(0x03);
    c.signingCapable = true;
    c.canSign = true;
    c.canDecrypt = false;
    c.signsHashOnCard = true;
    c.keyType = LibreSCRS::Agent::KeyType::Ec;
    c.keyBits = 384;
    return c;
}

AgentSnapshot cardWith(std::vector<CertEntry> certs)
{
    ReaderState r;
    r.readerPath = "/org/librescrs/Agent/reader/9";
    r.hasCard = true;
    r.certs = std::move(certs);
    return AgentSnapshot{.readers = {r}};
}

} // namespace

TEST(ObjectModel, AnEcKeyAdvertisesEcdsaNotTheRsaMechanisms)
{
    const auto m = ObjectModel::build(cardWith({lkEntry()}));
    const auto& mechs = m.slots[0].mechanisms;
    EXPECT_TRUE(hasMech(mechs, CKM_ECDSA));
    EXPECT_FALSE(hasMech(mechs, CKM_SHA256_RSA_PKCS)) << "hash-on-card is an RSA family choice";
    EXPECT_FALSE(hasMech(mechs, CKM_RSA_PKCS));
    EXPECT_FALSE(hasMech(mechs, CKM_ECDH1_DERIVE)) << "a key the agent does not derive with";
}

TEST(ObjectModel, AMixedCardAdvertisesTheUnion)
{
    auto rsa = oneCardOneCert().readers[0].certs[0];
    const auto m = ObjectModel::build(cardWith({rsa, lkEntry()}));
    EXPECT_TRUE(hasMech(m.slots[0].mechanisms, CKM_RSA_PKCS));
    EXPECT_TRUE(hasMech(m.slots[0].mechanisms, CKM_ECDSA));
}

TEST(ObjectModel, KeyObjectsCarryTheirTypeSizeAndTheCardsId)
{
    const auto m = ObjectModel::build(cardWith({lkEntry()}));
    for (const auto& o : m.slots[0].objects) {
        EXPECT_EQ(o.ckaId, lkEntry().ckaId) << "CKA_ID is the card's own iD on every object";
        if (o.cls == CKO_PUBLIC_KEY || o.cls == CKO_PRIVATE_KEY) {
            EXPECT_EQ(o.keyType, LibreSCRS::Agent::KeyType::Ec);
            EXPECT_EQ(o.keyBits, 384u);
        }
    }
}

TEST(ObjectModel, AnEcPrivateKeyNeverDecrypts)
{
    auto lk = lkEntry();
    lk.canDecrypt = true; // a transport bug must not turn into CKA_DECRYPT on an EC key
    const auto m = ObjectModel::build(cardWith({lk}));
    for (const auto& o : m.slots[0].objects) {
        if (o.cls == CKO_PRIVATE_KEY) {
            EXPECT_FALSE(o.decrypt);
            EXPECT_TRUE(o.sign);
        }
    }
}

TEST(ObjectModel, AnOtherKeyIsACertificateOnly)
{
    auto other = lkEntry();
    other.keyType = LibreSCRS::Agent::KeyType::Other;
    other.keyBits = 0;
    const auto m = ObjectModel::build(cardWith({other}));
    ASSERT_EQ(m.slots[0].objects.size(), 1u);
    EXPECT_EQ(m.slots[0].objects[0].cls, CKO_CERTIFICATE);
    EXPECT_EQ(m.slots[0].objects[0].ckaId, lkEntry().ckaId);
    EXPECT_TRUE(m.slots[0].mechanisms.empty());
}

TEST(ObjectModel, ADeriveOnlyKeyIsAKeyThatDerives)
{
    auto deriveOnly = lkEntry();
    deriveOnly.signingCapable = false;
    deriveOnly.canSign = false;
    deriveOnly.canDerive = true;
    const auto m = ObjectModel::build(cardWith({deriveOnly}));
    ASSERT_EQ(m.slots[0].objects.size(), 3u);
    for (const auto& o : m.slots[0].objects) {
        if (o.cls == CKO_PRIVATE_KEY) {
            EXPECT_TRUE(o.derive);
            EXPECT_FALSE(o.sign);
        }
    }
    EXPECT_TRUE(hasMech(m.slots[0].mechanisms, CKM_ECDH1_DERIVE));
    EXPECT_FALSE(hasMech(m.slots[0].mechanisms, CKM_ECDSA));
}

TEST(ObjectModel, AnRsaKeyNeverDerives)
{
    auto rsa = oneCardOneCert().readers[0].certs[0];
    rsa.canDerive = true; // a transport bug must not turn into CKA_DERIVE on an RSA key
    const auto m = ObjectModel::build(cardWith({rsa}));
    for (const auto& o : m.slots[0].objects) {
        EXPECT_FALSE(o.derive);
    }
    EXPECT_FALSE(hasMech(m.slots[0].mechanisms, CKM_ECDH1_DERIVE));

    // Nor does it make a non-signing RSA key a key object.
    rsa.signingCapable = false;
    const auto none = ObjectModel::build(cardWith({rsa}));
    ASSERT_EQ(none.slots[0].objects.size(), 1u);
    EXPECT_EQ(none.slots[0].objects[0].cls, CKO_CERTIFICATE);
    for (const auto& o : none.slots[0].objects) {
        EXPECT_FALSE(o.derive);
    }
    EXPECT_FALSE(hasMech(none.slots[0].mechanisms, CKM_ECDH1_DERIVE));
}

// CKA_SIGN is the agent's signingCapable AND the transport's canSign: a key
// the certificate does not sign with (a key-agreement key) never signs, even
// if a transport sets canSign for it.
TEST(ObjectModel, AKeyItsCertificateDoesNotSignWithNeverSigns)
{
    auto deriveOnly = lkEntry();
    deriveOnly.signingCapable = false;
    deriveOnly.canSign = true; // a transport that did not AND signingCapable in
    deriveOnly.canDerive = true;
    const auto m = ObjectModel::build(cardWith({deriveOnly}));
    for (const auto& o : m.slots[0].objects) {
        EXPECT_FALSE(o.sign);
    }
    EXPECT_FALSE(hasMech(m.slots[0].mechanisms, CKM_ECDSA));
    EXPECT_TRUE(hasMech(m.slots[0].mechanisms, CKM_ECDH1_DERIVE));
}

// A key whose size names no curve (EC) or no modulus (RSA) cannot be served:
// it would have no CKA_EC_PARAMS, and every length question about it would go
// to the card. Only its certificate is exposed, as for an Other key.
TEST(ObjectModel, AKeyOfNoKnownSizeIsACertificateOnly)
{
    for (const std::uint32_t bits : {0U, 255U, 192U}) {
        auto ec = lkEntry();
        ec.keyBits = bits;
        const auto m = ObjectModel::build(cardWith({ec}));
        ASSERT_EQ(m.slots[0].objects.size(), 1u) << "EC " << bits;
        EXPECT_EQ(m.slots[0].objects[0].cls, CKO_CERTIFICATE) << "EC " << bits;
        EXPECT_EQ(m.slots[0].objects[0].ckaId, ec.ckaId) << "EC " << bits;
        EXPECT_TRUE(m.slots[0].mechanisms.empty()) << "EC " << bits;
    }
    auto rsa = oneCardOneCert().readers[0].certs[0];
    rsa.keyBits = 0;
    const auto m = ObjectModel::build(cardWith({rsa}));
    ASSERT_EQ(m.slots[0].objects.size(), 1u);
    EXPECT_EQ(m.slots[0].objects[0].cls, CKO_CERTIFICATE);
    EXPECT_EQ(m.slots[0].objects[0].ckaId, rsa.ckaId);
    EXPECT_TRUE(m.slots[0].mechanisms.empty());
}

// ---- certEntryFrom: the key policy every transport applies ------------------

namespace {

using LibreSCRS::Agent::KeyType;
using LibreSCRS::Agent::Wire::PreReadAuth;
using LibreSCRS::Pkcs11Agent::certEntryFrom;
using LibreSCRS::Pkcs11Agent::NeutralCert;
using LibreSCRS::Pkcs11Agent::NeutralKey;

// The record of a key the certificate offers: usable, no RSA-PSS.
NeutralKey offeredKey(std::uint8_t b = 0x42)
{
    NeutralKey k;
    k.identity = identityFilledWith(b);
    return k;
}

NeutralCert rsaCert(std::uint32_t keyUsage)
{
    NeutralCert c;
    c.certId = "abc";
    c.key = offeredKey();
    c.keyType = KeyType::Rsa;
    c.keyBits = 2048;
    c.signingCapable = true;
    c.keyUsageBits = keyUsage;
    c.subjectCn = "Jane Doe";
    return c;
}

} // namespace

TEST(CertEntryFrom, RsaDecryptsOnlyWhenKeyUsagePermitsAndTheCardDeciphers)
{
    constexpr std::uint32_t kDigitalSignature = 1U << 0;
    constexpr std::uint32_t kKeyEncipherment = 1U << 2;
    constexpr std::uint32_t kDataEncipherment = 1U << 3;
    EXPECT_TRUE(certEntryFrom(rsaCert(kKeyEncipherment), PreReadAuth::None)->canDecrypt);
    EXPECT_TRUE(certEntryFrom(rsaCert(kDataEncipherment), PreReadAuth::None)->canDecrypt);
    EXPECT_FALSE(certEntryFrom(rsaCert(kDigitalSignature), PreReadAuth::None)->canDecrypt);
    EXPECT_FALSE(certEntryFrom(rsaCert(kKeyEncipherment), PreReadAuth::Can)->canDecrypt);
    EXPECT_FALSE(certEntryFrom(rsaCert(kKeyEncipherment), PreReadAuth::Mrz)->canDecrypt);
}

TEST(CertEntryFrom, TheCardFamilyDecidesSigningAndWhereTheHashIsMade)
{
    const auto none = certEntryFrom(rsaCert(0), PreReadAuth::None);
    const auto can = certEntryFrom(rsaCert(0), PreReadAuth::Can);
    const auto mrz = certEntryFrom(rsaCert(0), PreReadAuth::Mrz);
    ASSERT_TRUE(none && can && mrz);
    EXPECT_TRUE(none->canSign);
    EXPECT_FALSE(none->signsHashOnCard);
    EXPECT_TRUE(can->canSign);
    EXPECT_TRUE(can->signsHashOnCard);
    EXPECT_FALSE(mrz->canSign);
}

TEST(CertEntryFrom, EcKeysDeriveSignAndNeverDecryptOrHashOnCard)
{
    NeutralCert ec;
    ec.certId = "ec";
    ec.key = offeredKey();
    ec.key->canDerive = true;
    ec.keyType = KeyType::Ec;
    ec.keyBits = 384;
    ec.keyUsageBits = 1U << 2;
    const auto deriveOnly = certEntryFrom(ec, PreReadAuth::Can);
    ASSERT_TRUE(deriveOnly);
    EXPECT_TRUE(deriveOnly->canDerive);
    EXPECT_FALSE(deriveOnly->canSign);
    EXPECT_FALSE(deriveOnly->canDecrypt);
    EXPECT_FALSE(deriveOnly->signsHashOnCard);
    EXPECT_EQ(deriveOnly->label, "ec") << "no CN: the certificate id";

    NeutralCert rsaDerive = rsaCert(0);
    rsaDerive.signingCapable = false;
    rsaDerive.key->canDerive = true;
    EXPECT_FALSE(certEntryFrom(rsaDerive, PreReadAuth::None)) << "only an EC key derives";
}

TEST(CertEntryFrom, TheFactsPassThrough)
{
    NeutralCert c = rsaCert(0);
    c.keyId = {1, 2, 3};
    c.key->alwaysAuthenticate = true;
    const auto e = certEntryFrom(c, PreReadAuth::None);
    ASSERT_TRUE(e);
    EXPECT_EQ(e->ckaId, (std::vector<std::uint8_t>{1, 2, 3}));
    EXPECT_EQ(e->label, "Jane Doe");
    EXPECT_EQ(e->holderName, "Jane Doe");
    EXPECT_TRUE(e->alwaysAuthenticate);
    EXPECT_EQ(e->keyBits, 2048u);
}

// --- RSA-PSS ----------------------------------------------------------------

namespace {

const Object* privateKeyOf(const Slot& slot, const std::string& certId)
{
    for (const auto& o : slot.objects) {
        if (o.cls == CKO_PRIVATE_KEY && o.certId == certId) {
            return &o;
        }
    }
    return nullptr;
}

} // namespace

// A slot offers CKM_RSA_PKCS_PSS exactly when one of its RSA keys signs it,
// next to CKM_RSA_PKCS and never in place of it; the key that signs it is the
// only one marked. The module never hashes, so no hash-and-sign PSS mechanism
// is ever offered.
TEST(ObjectModel, ASlotOffersRsaPssExactlyWhenAKeySignsIt)
{
    auto plain = oneCardOneCert().readers[0].certs[0];
    const auto without = ObjectModel::build(cardWith({plain}));
    EXPECT_TRUE(hasMech(without.slots[0].mechanisms, CKM_RSA_PKCS));
    EXPECT_FALSE(hasMech(without.slots[0].mechanisms, CKM_RSA_PKCS_PSS));
    ASSERT_NE(privateKeyOf(without.slots[0], plain.certId), nullptr);
    EXPECT_FALSE(privateKeyOf(without.slots[0], plain.certId)->signPss);

    auto pss = plain;
    pss.certId = "pss";
    pss.ckaId = {0x09};
    pss.keyIdentity = identityFilledWith(0x09); // another key
    pss.canSignPss = true;
    const auto with = ObjectModel::build(cardWith({plain, pss}));
    EXPECT_TRUE(hasMech(with.slots[0].mechanisms, CKM_RSA_PKCS)) << "RSA-PSS comes with PKCS#1 v1.5, not instead of it";
    EXPECT_TRUE(hasMech(with.slots[0].mechanisms, CKM_RSA_PKCS_PSS));
    ASSERT_NE(privateKeyOf(with.slots[0], "pss"), nullptr);
    EXPECT_TRUE(privateKeyOf(with.slots[0], "pss")->signPss);
    EXPECT_TRUE(privateKeyOf(with.slots[0], "pss")->sign);
    EXPECT_FALSE(privateKeyOf(with.slots[0], plain.certId)->signPss) << "only the key that signs it";
    for (const auto& o : with.slots[0].objects) {
        if (o.cls != CKO_PRIVATE_KEY) {
            EXPECT_FALSE(o.signPss);
        }
    }
    for (const CK_MECHANISM_TYPE hashing :
         {CKM_SHA1_RSA_PKCS_PSS, CKM_SHA256_RSA_PKCS_PSS, CKM_SHA384_RSA_PKCS_PSS, CKM_SHA512_RSA_PKCS_PSS}) {
        EXPECT_FALSE(hasMech(with.slots[0].mechanisms, hashing));
    }
}

// The model decides for itself, whatever a transport reported: a key on a card
// that hashes the message, a key the agent cannot sign with, and an EC key
// never sign RSA-PSS.
TEST(ObjectModel, AKeyThatCannotSignACallersBlockNeverSignsRsaPss)
{
    auto hashing = namCard().readers[0].certs[0];
    hashing.canSignPss = true; // a transport that did not apply the rule
    const auto nam = ObjectModel::build(cardWith({hashing}));
    EXPECT_TRUE(hasMech(nam.slots[0].mechanisms, CKM_SHA256_RSA_PKCS));
    EXPECT_FALSE(hasMech(nam.slots[0].mechanisms, CKM_RSA_PKCS_PSS)) << "a hash-on-card slot has no RSA-PSS";
    EXPECT_FALSE(privateKeyOf(nam.slots[0], hashing.certId)->signPss);

    auto gated = gatedCard().readers[0].certs[0];
    gated.canSignPss = true;
    const auto g = ObjectModel::build(cardWith({gated}));
    EXPECT_FALSE(hasMech(g.slots[0].mechanisms, CKM_RSA_PKCS_PSS));
    EXPECT_FALSE(privateKeyOf(g.slots[0], gated.certId)->signPss);

    auto ec = lkEntry();
    ec.canSignPss = true;
    const auto e = ObjectModel::build(cardWith({ec}));
    EXPECT_FALSE(hasMech(e.slots[0].mechanisms, CKM_RSA_PKCS_PSS));
    EXPECT_FALSE(privateKeyOf(e.slots[0], ec.certId)->signPss);
}

// The one policy every transport applies: RSA-PSS is for an RSA key the agent
// reports the capability for, on a card where the agent signs a caller-built
// block -- which a card that hashes the message is not.
TEST(CertEntryFrom, RsaPssNeedsTheAgentsWordAnRsaKeyAndACardThatDoesNotHash)
{
    NeutralCert pss = rsaCert(0);
    pss.key->canSignPss = true;
    const auto none = certEntryFrom(pss, PreReadAuth::None);
    ASSERT_TRUE(none);
    EXPECT_TRUE(none->canSignPss);

    const auto can = certEntryFrom(pss, PreReadAuth::Can);
    ASSERT_TRUE(can);
    EXPECT_TRUE(can->canSign) << "control: the key still signs, by hashing on the card";
    EXPECT_TRUE(can->signsHashOnCard);
    EXPECT_FALSE(can->canSignPss);

    const auto mrz = certEntryFrom(pss, PreReadAuth::Mrz);
    ASSERT_TRUE(mrz);
    EXPECT_FALSE(mrz->canSignPss) << "a key the agent cannot sign with";

    EXPECT_FALSE(certEntryFrom(rsaCert(0), PreReadAuth::None)->canSignPss) << "an RSA key alone is not the capability";

    NeutralCert ec;
    ec.certId = "ec";
    ec.key = offeredKey();
    ec.key->canSignPss = true;
    ec.keyType = KeyType::Ec;
    ec.keyBits = 384;
    ec.signingCapable = true;
    const auto ecEntry = certEntryFrom(ec, PreReadAuth::None);
    ASSERT_TRUE(ecEntry);
    EXPECT_FALSE(ecEntry->canSignPss) << "an EC key never signs RSA-PSS";
}

// --- The key a certificate offers --------------------------------------------

// A certificate that names no key -- no pairing that offers one, or no record
// of the key in the listing -- has nothing a raw call could address: it is not
// modelled as a pair, however it signs or derives. It is its certificate only,
// under the CKA_ID the agent gave it, and that object is what a pair's
// certificate is. The control: the same certificate with its key is an entry
// that carries the key's identity, and so does every key object built from it.
TEST(ObjectModel, ACertificateWithoutAKeyIsACertificateOnly)
{
    NeutralCert signing = rsaCert(0);
    signing.key.reset();
    EXPECT_FALSE(certEntryFrom(signing, PreReadAuth::None)) << "a signing certificate without a key";

    // A mismatched or key-less certificate carries the SHA-1 the agent made;
    // one whose offered key has no record carries the card's own iD.
    NeutralCert mismatched = signing;
    mismatched.certId = "mismatched";
    mismatched.keyId = std::vector<std::uint8_t>(20, 0x5E);
    NeutralCert unrecorded = signing;
    unrecorded.certId = "unrecorded";
    unrecorded.keyId = {0x07};
    unrecorded.subjectCn.clear();
    ReaderState r = cardWith({}).readers[0];
    r.certsWithoutKey = {certObjectFrom(mismatched), certObjectFrom(unrecorded)};
    const auto only = ObjectModel::build(AgentSnapshot{.readers = {r}});
    ASSERT_EQ(only.slots[0].objects.size(), 2u);
    EXPECT_TRUE(only.slots[0].mechanisms.empty());
    const auto pairModel = ObjectModel::build(cardWith({*certEntryFrom(rsaCert(0), PreReadAuth::None)}));
    const auto pairCert = std::ranges::find(pairModel.slots[0].objects, CKO_CERTIFICATE, &Object::cls);
    ASSERT_NE(pairCert, pairModel.slots[0].objects.end());
    for (const auto& [o, from] :
         {std::pair{only.slots[0].objects[0], mismatched}, std::pair{only.slots[0].objects[1], unrecorded}}) {
        SCOPED_TRACE(from.certId);
        EXPECT_EQ(o.cls, CKO_CERTIFICATE);
        EXPECT_EQ(o.ckaId, from.keyId);
        EXPECT_EQ(o.certId, from.certId);
        EXPECT_EQ(o.label, from.subjectCn.empty() ? from.certId : from.subjectCn);
        // What a pair's certificate carries beyond its names, and nothing more.
        EXPECT_EQ(o.keyType, pairCert->keyType);
        EXPECT_EQ(o.keyBits, pairCert->keyBits);
        EXPECT_EQ(o.keyIdentity, LibreSCRS::Agent::KeyIdentityBytes{}) << "a certificate without a key names none";
        EXPECT_FALSE(o.sign || o.signPss || o.decrypt || o.derive || o.alwaysAuthenticate);
        EXPECT_FALSE(pairCert->sign || pairCert->signPss || pairCert->decrypt || pairCert->derive ||
                     pairCert->alwaysAuthenticate);
    }

    NeutralCert deriving;
    deriving.certId = "ec";
    deriving.keyType = KeyType::Ec;
    deriving.keyBits = 384;
    EXPECT_FALSE(certEntryFrom(deriving, PreReadAuth::None)) << "an EC certificate without a key";

    const auto paired = certEntryFrom(rsaCert(0), PreReadAuth::None);
    ASSERT_TRUE(paired);
    EXPECT_EQ(paired->keyIdentity, identityFilledWith(0x42));
    const auto model = ObjectModel::build(cardWith({*paired}));
    ASSERT_EQ(model.slots[0].objects.size(), 3u);
    for (const auto& o : model.slots[0].objects) {
        EXPECT_EQ(o.keyIdentity, identityFilledWith(0x42)) << "class " << o.cls;
    }
}

// A key the card reports as not yet usable signs only when the agent can make
// it usable: pending and not activatable is a key with no CKA_SIGN, while the
// pair, its CKA_ID and the rest of what it may do stay as they were.
TEST(ObjectModel, InactiveKeyWithoutProvenActivationCannotSign)
{
    constexpr std::uint32_t kKeyEncipherment = 1U << 2;
    NeutralCert inactive = rsaCert(kKeyEncipherment);
    inactive.keyId = {0x07};
    inactive.key->activationPending = true;
    inactive.key->activatable = false;
    inactive.key->canSignPss = true;
    const auto e = certEntryFrom(inactive, PreReadAuth::None);
    ASSERT_TRUE(e) << "the pair is still modelled";
    EXPECT_FALSE(e->canSign);
    EXPECT_FALSE(e->canSignPss) << "RSA-PSS is a signature too";
    EXPECT_TRUE(e->canDecrypt) << "only signing waits for the activation";
    EXPECT_EQ(e->ckaId, (std::vector<std::uint8_t>{0x07}));

    const auto model = ObjectModel::build(cardWith({*e}));
    const Object* priv = privateKeyOf(model.slots[0], inactive.certId);
    ASSERT_NE(priv, nullptr);
    EXPECT_FALSE(priv->sign);
    EXPECT_FALSE(priv->signPss);
    EXPECT_EQ(model.slots[0].objects.size(), 3u);

    NeutralCert activatable = inactive;
    activatable.key->activatable = true;
    EXPECT_TRUE(certEntryFrom(activatable, PreReadAuth::None)->canSign) << "the agent can activate it first";

    NeutralCert active = inactive;
    active.key->activationPending = false;
    EXPECT_TRUE(certEntryFrom(active, PreReadAuth::None)->canSign) << "a key that is not pending";
}

// Whether the agent signs RSA-PSS with a key is a fact of the key, read from
// its record in the listing.
TEST(ObjectModel, CanSignPssComesFromTheKeyRecord)
{
    NeutralCert c = rsaCert(0);
    c.key->canSignPss = true;
    EXPECT_TRUE(certEntryFrom(c, PreReadAuth::None)->canSignPss);
    c.key->canSignPss = false;
    EXPECT_FALSE(certEntryFrom(c, PreReadAuth::None)->canSignPss);
}

// The parameter sets the module accepts for CKM_RSA_PKCS_PSS are exactly the
// three the agent runs: one hash for the digest and for MGF1, a salt as long
// as the digest. Anything else names no mechanism -- it is never rounded to one.
TEST(PssParameterSets, OnlyTheThreeTheAgentRunsNameAMechanism)
{
    using LibreSCRS::Agent::Mechanism;
    const auto find = [](CK_MECHANISM_TYPE hash, CK_RSA_PKCS_MGF_TYPE mgf, CK_ULONG salt) {
        return pssParameterSetFor(CK_RSA_PKCS_PSS_PARAMS{hash, mgf, salt});
    };
    ASSERT_NE(find(CKM_SHA256, CKG_MGF1_SHA256, 32), nullptr);
    EXPECT_EQ(find(CKM_SHA256, CKG_MGF1_SHA256, 32)->mechanism, Mechanism::RsaPssSha256Sign);
    ASSERT_NE(find(CKM_SHA384, CKG_MGF1_SHA384, 48), nullptr);
    EXPECT_EQ(find(CKM_SHA384, CKG_MGF1_SHA384, 48)->mechanism, Mechanism::RsaPssSha384Sign);
    ASSERT_NE(find(CKM_SHA512, CKG_MGF1_SHA512, 64), nullptr);
    EXPECT_EQ(find(CKM_SHA512, CKG_MGF1_SHA512, 64)->mechanism, Mechanism::RsaPssSha512Sign);
    for (const auto& set : kPssParameterSets) {
        EXPECT_EQ(LibreSCRS::Agent::rsaPssDigestLength(set.mechanism), std::optional<std::size_t>{set.saltLength})
            << "the salt is as long as the digest the agent takes";
    }

    EXPECT_EQ(find(CKM_SHA_1, CKG_MGF1_SHA1, 20), nullptr);
    EXPECT_EQ(find(CKM_SHA224, CKG_MGF1_SHA224, 28), nullptr);
    EXPECT_EQ(find(CKM_SHA256, CKG_MGF1_SHA384, 32), nullptr) << "MGF1 over another hash";
    EXPECT_EQ(find(CKM_SHA384, CKG_MGF1_SHA256, 48), nullptr);
    for (const CK_ULONG salt : {CK_ULONG{0}, CK_ULONG{20}, CK_ULONG{48}, CK_ULONG{222}}) {
        EXPECT_EQ(find(CKM_SHA256, CKG_MGF1_SHA256, salt), nullptr) << salt;
    }
}

// --- One pair per key, one CKA_ID per key ------------------------------------

namespace {

std::size_t countOf(const Slot& slot, CK_OBJECT_CLASS cls)
{
    return static_cast<std::size_t>(std::ranges::count(slot.objects, cls, &Object::cls));
}

// A second RSA certificate of oneCardOneCert()'s key, or of another key.
CertEntry rsaEntry(std::string certId, std::string label, std::uint8_t key, std::vector<std::uint8_t> ckaId)
{
    CertEntry c = oneCardOneCert().readers[0].certs[0];
    c.certId = std::move(certId);
    c.label = c.holderName = std::move(label);
    c.keyIdentity = identityFilledWith(key);
    c.ckaId = std::move(ckaId);
    return c;
}

AgentSnapshot cardWith(std::vector<CertEntry> certs, std::vector<CertObject> without)
{
    AgentSnapshot s = cardWith(std::move(certs));
    s.readers[0].certsWithoutKey = std::move(without);
    return s;
}

bool hasCertificate(const Slot& slot, const std::string& certId)
{
    return std::ranges::any_of(slot.objects,
                               [&](const Object& o) { return o.cls == CKO_CERTIFICATE && o.certId == certId; });
}

} // namespace

// Two certificates of one key are two certificates and one key pair: the key
// may do what either certificate lets it, and is named after the first.
TEST(ObjectModel, TwoCertificatesOfOneKeyGiveOneKeyPair)
{
    CertEntry first = rsaEntry("first", "First", 0x01, {0x01});
    first.canSign = false;
    first.canDecrypt = true;
    CertEntry second = rsaEntry("second", "Second", 0x01, {0x01});
    second.canSign = true;
    second.canDecrypt = false;
    const auto m = ObjectModel::build(cardWith({first, second}));
    const Slot& slot = m.slots[0];
    EXPECT_EQ(countOf(slot, CKO_CERTIFICATE), 2u);
    EXPECT_EQ(countOf(slot, CKO_PUBLIC_KEY), 1u);
    ASSERT_EQ(countOf(slot, CKO_PRIVATE_KEY), 1u);
    EXPECT_TRUE(hasCertificate(slot, "first"));
    EXPECT_TRUE(hasCertificate(slot, "second"));
    for (const auto& o : slot.objects) {
        if (o.cls == CKO_CERTIFICATE)
            continue;
        EXPECT_EQ(o.label, "First") << "class " << o.cls;
        if (o.cls == CKO_PRIVATE_KEY) {
            EXPECT_TRUE(o.sign) << "the union of what its certificates let it do";
            EXPECT_TRUE(o.decrypt);
        }
    }
    EXPECT_TRUE(hasMech(slot.mechanisms, CKM_RSA_PKCS));
}

// A certificate exposed without a key whose CKA_ID is an exposed key's would be
// paired with that key by a loader that pairs by CKA_ID: it is not exposed.
TEST(ObjectModel, ACertificateOnlySharingAnExposedKeysIdIsDropped)
{
    const CertObject stranger{.certId = "stranger", .label = "Stranger", .ckaId = {0x01}};
    const CertObject apart{.certId = "apart", .label = "Apart", .ckaId = {0x77}};
    const auto m = ObjectModel::build(cardWith({rsaEntry("own", "Own", 0x01, {0x01})}, {stranger, apart}));
    const Slot& slot = m.slots[0];
    EXPECT_FALSE(hasCertificate(slot, "stranger"));
    EXPECT_TRUE(hasCertificate(slot, "apart")) << "a CKA_ID no key has stays";
    EXPECT_TRUE(hasCertificate(slot, "own"));
    EXPECT_EQ(countOf(slot, CKO_PUBLIC_KEY), 1u);
    EXPECT_EQ(countOf(slot, CKO_PRIVATE_KEY), 1u);
}

// Two keys under one CKA_ID cannot be told apart by a loader: neither is
// exposed, and their certificates are certificates only.
TEST(ObjectModel, TwoKeysWithOneIdAreNeitherExposed)
{
    const auto m =
        ObjectModel::build(cardWith({rsaEntry("a", "A", 0x01, {0x01}), rsaEntry("b", "B", 0x02, {0x01}), lkEntry()}));
    const Slot& slot = m.slots[0];
    EXPECT_TRUE(hasCertificate(slot, "a"));
    EXPECT_TRUE(hasCertificate(slot, "b"));
    for (const auto& o : slot.objects) {
        if (o.cls != CKO_CERTIFICATE)
            EXPECT_EQ(o.keyIdentity, lkEntry().keyIdentity) << "only the key of its own CKA_ID";
    }
    EXPECT_EQ(countOf(slot, CKO_PRIVATE_KEY), 1u);
    EXPECT_FALSE(hasMech(slot.mechanisms, CKM_RSA_PKCS)) << "no exposed key gives the mechanism";
}

// Two certificates of one key that name it by two CKA_IDs leave a loader two
// answers for one key: the key is not exposed.
TEST(ObjectModel, TwoCertificatesOfOneKeyWithDifferentIdsExposeNoKey)
{
    const auto m = ObjectModel::build(cardWith({rsaEntry("a", "A", 0x01, {0x01}), rsaEntry("b", "B", 0x01, {0x02})}));
    const Slot& slot = m.slots[0];
    EXPECT_EQ(countOf(slot, CKO_CERTIFICATE), 2u);
    EXPECT_EQ(countOf(slot, CKO_PUBLIC_KEY), 0u);
    EXPECT_EQ(countOf(slot, CKO_PRIVATE_KEY), 0u);
    EXPECT_TRUE(slot.mechanisms.empty());
}

TEST(ObjectModel, ThePairsThreeObjectsShareTheKeysId)
{
    const auto m = ObjectModel::build(cardWith({rsaEntry("own", "Own", 0x01, {0x01, 0x02}), lkEntry()}));
    const Slot& slot = m.slots[0];
    ASSERT_EQ(slot.objects.size(), 6u);
    for (const auto& o : slot.objects) {
        const auto& expected =
            o.keyIdentity == lkEntry().keyIdentity ? lkEntry().ckaId : std::vector<std::uint8_t>{0x01, 0x02};
        EXPECT_EQ(o.ckaId, expected) << "class " << o.cls;
    }
}

// The token's label is the pair's holder: a certificate without a key listed
// ahead of the pair changes nothing, as a transport fills the label.
TEST(ObjectModel, ACertificateWithoutAKeyBeforeThePairLeavesTheTokenLabel)
{
    NeutralCert mismatched = rsaCert(0);
    mismatched.certId = "mismatched";
    mismatched.subjectCn = "Somebody Else";
    mismatched.key.reset();
    NeutralCert noKey = mismatched;
    noKey.certId = "ca";
    noKey.subjectCn = "Issuing CA";
    const NeutralCert pair = rsaCert(0);

    const auto labelOf = [](const std::vector<NeutralCert>& listing) {
        std::vector<CertEntry> certs;
        for (const auto& c : listing) {
            if (auto e = certEntryFrom(c, PreReadAuth::None))
                certs.push_back(*e);
        }
        return tokenLabelFor(certs, "ACS ACR39U ICC Reader");
    };
    EXPECT_EQ(labelOf({mismatched, noKey, pair}), "Jane Doe");
    EXPECT_EQ(labelOf({mismatched, noKey, pair}), labelOf({pair}));
}

// A certificate the model cannot serve a key for is its certificate only --
// unless it shares the CKA_ID of another key that is exposed.
TEST(ObjectModel, ACertificateTheModelCannotServeSharingAnExposedKeysIdIsDropped)
{
    CertEntry other = rsaEntry("other", "Other", 0x02, {0x01});
    other.keyType = LibreSCRS::Agent::KeyType::Other;
    other.keyBits = 0;
    const auto m = ObjectModel::build(cardWith({other, rsaEntry("own", "Own", 0x01, {0x01})}));
    const Slot& slot = m.slots[0];
    EXPECT_FALSE(hasCertificate(slot, "other"));
    EXPECT_TRUE(hasCertificate(slot, "own"));
    EXPECT_EQ(countOf(slot, CKO_PUBLIC_KEY), 1u);
    EXPECT_EQ(countOf(slot, CKO_PRIVATE_KEY), 1u);
    EXPECT_EQ(slot.objects.size(), 3u);
}

// One key under an RSA-PSS certificate and an ordinary one: the PSS entry is
// set aside before the two are joined, so the pair is the ordinary one's alone
// -- its label, its capabilities, its mechanisms -- and the PSS certificate,
// which shares the pair's CKA_ID, is not exposed.
TEST(ObjectModel, TheFilterRunsBeforeTheCertificatesOfOneKeyAreJoined)
{
    CertEntry pss = rsaEntry("pss", "B", 0x01, {0x01});
    pss.keyType = LibreSCRS::Agent::KeyType::Other;
    pss.canSign = true;
    pss.canDecrypt = true;
    pss.canSignPss = true;
    CertEntry rsa = rsaEntry("rsa", "A", 0x01, {0x01});
    rsa.canSign = true;
    rsa.canDecrypt = false;
    const auto m = ObjectModel::build(cardWith({pss, rsa}));
    const Slot& slot = m.slots[0];
    EXPECT_FALSE(hasCertificate(slot, "pss"));
    EXPECT_TRUE(hasCertificate(slot, "rsa"));
    ASSERT_EQ(slot.objects.size(), 3u);
    for (const auto& o : slot.objects) {
        EXPECT_EQ(o.label, "A") << "class " << o.cls;
        if (o.cls == CKO_PRIVATE_KEY) {
            EXPECT_EQ(o.keyType, LibreSCRS::Agent::KeyType::Rsa);
            EXPECT_TRUE(o.sign);
            EXPECT_FALSE(o.decrypt);
            EXPECT_FALSE(o.signPss);
        }
    }
    EXPECT_EQ(slot.mechanisms, std::vector<CK_MECHANISM_TYPE>{CKM_RSA_PKCS});
}

// Whether the agent derives with a key and whether the card asks the PIN before
// every use are facts of the key, read from its record; the family and size are
// the certificate's.
TEST(ObjectModel, DeriveAndAlwaysAuthenticateComeFromTheKeyRecord)
{
    NeutralCert ec;
    ec.certId = "ec";
    ec.keyId = {0x0E};
    ec.key = offeredKey();
    ec.key->canDerive = true;
    ec.key->alwaysAuthenticate = true;
    ec.keyType = KeyType::Ec;
    ec.keyBits = 384;
    ec.signingCapable = true;
    const auto e = certEntryFrom(ec, PreReadAuth::None);
    ASSERT_TRUE(e);
    const auto m = ObjectModel::build(cardWith({*e}));
    const Object* priv = privateKeyOf(m.slots[0], "ec");
    ASSERT_NE(priv, nullptr);
    EXPECT_TRUE(priv->derive);
    EXPECT_TRUE(priv->alwaysAuthenticate);
    EXPECT_EQ(priv->keyType, KeyType::Ec);
    EXPECT_EQ(priv->keyBits, 384u);
    EXPECT_TRUE(hasMech(m.slots[0].mechanisms, CKM_ECDH1_DERIVE));

    ec.key->canDerive = false;
    ec.key->alwaysAuthenticate = false;
    const auto off = ObjectModel::build(cardWith({*certEntryFrom(ec, PreReadAuth::None)}));
    const Object* plain = privateKeyOf(off.slots[0], "ec");
    ASSERT_NE(plain, nullptr);
    EXPECT_FALSE(plain->derive);
    EXPECT_FALSE(plain->alwaysAuthenticate);
    EXPECT_FALSE(hasMech(off.slots[0].mechanisms, CKM_ECDH1_DERIVE));
}

// Two certificates without a key under one CKA_ID are both exposed: there is no
// key a loader could pair either of them with.
TEST(ObjectModel, TwoCertificatesWithoutAKeyUnderOneIdAreBothExposed)
{
    const CertObject first{.certId = "first", .label = "First", .ckaId = {0x77}};
    const CertObject second{.certId = "second", .label = "Second", .ckaId = {0x77}};
    const auto m = ObjectModel::build(cardWith({rsaEntry("own", "Own", 0x01, {0x01})}, {first, second}));
    const Slot& slot = m.slots[0];
    EXPECT_TRUE(hasCertificate(slot, "first"));
    EXPECT_TRUE(hasCertificate(slot, "second"));
    EXPECT_EQ(countOf(slot, CKO_CERTIFICATE), 3u);
}
