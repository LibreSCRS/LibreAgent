// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Pure mapping: an agent snapshot (readers/cards/signing certs + per-cert
// capability flags) -> PKCS#11 slots / tokens / objects / mechanisms. No D-Bus,
// no card I/O, no crypto — fully unit-testable.
//
// One slot per reader. CKF_TOKEN_PRESENT iff the reader has a card. On a
// present card every certificate of the listing is a CKO_CERTIFICATE, and each
// key a certificate offers -- an RSA or EC key the agent signs or (EC) derives
// with, of a known size -- is one CKO_PUBLIC_KEY and one non-extractable
// CKO_PRIVATE_KEY, however many certificates offer it. A pair shares one
// CKA_ID; the key may do what any of its certificates lets it, and is named
// after the first. Any other certificate is its CKO_CERTIFICATE alone.
//
// A loader such as NSS pairs a certificate with a key by CKA_ID, so no CKA_ID
// may name two things it would pair: a key whose certificates disagree on its
// CKA_ID, family or size, and two keys under one CKA_ID, are not exposed (their
// certificates stay, alone), and a certificate without a key under an exposed
// key's CKA_ID is not exposed at all. The private key's CKA_SIGN /
// CKA_DECRYPT / CKA_DERIVE and the token's mechanism set are derived ENTIRELY
// from the agent-reported capabilities (canSign / canDecrypt / canDerive /
// signsHashOnCard / canSignPss), never from the card type: a
// hash-on-card token (canSign + signsHashOnCard) advertises CKM_SHA256_RSA_PKCS
// sign-only, a DigestInfo token advertises CKM_RSA_PKCS, and a card the agent
// cannot drive (canSign == canDecrypt == false) advertises no mechanisms and a
// key with neither CKA_SIGN nor CKA_DECRYPT.
//
// The key's family decides its attributes and mechanisms: RSA keys as
// described, EC keys CKM_ECDSA (and CKM_ECDH1_DERIVE where the agent derives);
// the hash-on-card choice applies to RSA keys only. A DigestInfo token one of
// whose RSA keys the agent signs RSA-PSS with (canSignPss) advertises
// CKM_RSA_PKCS_PSS next to CKM_RSA_PKCS: the caller's digest in, the padding
// made for the card by the agent.

#pragma once

#include <LibreSCRS/Agent/KeyIdentity.h>
#include <LibreSCRS/Agent/KeyType.h>
#include <LibreSCRS/Agent/crypto/Mechanism.h>
#include <LibreSCRS/Agent/pkcs11/pkcs11.h>
#include <LibreSCRS/Agent/wire/PreReadAuth.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace LibreSCRS::Pkcs11Agent {

/// @brief One certificate reported by the agent for a card, with the key it
///        offers: what certEntryFrom() makes a pair of.
struct CertEntry
{
    std::string certId;              ///< Opaque stable id (== sha256hex of DER).
    std::string label;               ///< Display label (CKA_LABEL): the subject CN, else certId.
    std::string holderName;          ///< The subject CN alone; empty when the cert has none.
    std::vector<std::uint8_t> ckaId; ///< CKA_ID shared by the cert + key pair: the agent's
                                     ///< keyId (the card's own PKCS#15 iD).
    /// The identity of the key the certificate offers: what every raw call names.
    LibreSCRS::Agent::KeyIdentityBytes keyIdentity{};
    bool signingCapable = false;     ///< Paired on-card key + signing-suitable keyUsage.
    bool canSign = false;            ///< Agent can drive an on-card signature with this key.
    bool canDecrypt = false;         ///< Agent can drive on-card RSA decryption with this key.
    bool signsHashOnCard = false;    ///< Card hashes on-card (NAM/IAS-ECC): advertise
                                     ///< CKM_SHA256_RSA_PKCS (raw message in), not
                                     ///< CKM_RSA_PKCS (caller-built DigestInfo).
    bool alwaysAuthenticate = false; ///< The card's per-operation PIN rule for this key
                                     ///< (PKCS#15 userConsent, PIV PIN-always).
    bool canDerive = false;          ///< Agent can drive ECDH with this key (EC keys only).
    bool canSignPss = false;         ///< Agent signs RSA-PSS over a caller's digest with this key
                                     ///< (RSA keys only, never one that hashes on the card):
                                     ///< advertise CKM_RSA_PKCS_PSS.
    /// The key's family, from the agent; an Other key is its certificate only.
    LibreSCRS::Agent::KeyType keyType = LibreSCRS::Agent::KeyType::Other;
    std::uint32_t keyBits = 0; ///< RSA modulus bits, or 256/384/521.
};

/// @brief One certificate of the card that is exposed without a key: only its
///        CKO_CERTIFICATE object.
struct CertObject
{
    std::string certId;              ///< Opaque stable id (== sha256hex of DER).
    std::string label;               ///< Display label (CKA_LABEL): the subject CN, else certId.
    std::vector<std::uint8_t> ckaId; ///< CKA_ID: the agent's keyId for the certificate.
};

/// @brief One reader (+ optional card) reported by the agent.
struct ReaderState
{
    std::string readerPath; ///< The agent's handle for the reader (bus object path or socket handle).
    /// @brief The reader's PC/SC name, as the agent reports it.
    ///
    /// Display only: CK_SLOT_INFO.slotDescription and the token label's
    /// fallback. readerPath stays the key every call is addressed by. Empty
    /// when the agent reported none; the module then describes the slot by
    /// readerPath.
    std::string readerName;
    bool hasCard = false; ///< A card is seated.
    /// @brief CK_TOKEN_INFO.label: what a loader shows the user for this token.
    ///
    /// Filled by the transport with tokenLabelFor(): the display label of the
    /// card's first signing certificate -- the holder's name, as other PKCS#11
    /// modules label a personal token -- otherwise the reader's name. Empty
    /// only when the agent reported neither; the module then falls back to a
    /// fixed label.
    std::string tokenLabel;
    /// @brief CK_TOKEN_INFO.serialNumber: tells two seated cards apart.
    ///
    /// Filled by the transport with tokenSerialFor() over the agent's handle
    /// for the seated card. That handle is minted per insertion and never
    /// reused while the agent runs, so the serial is stable for as long as the
    /// card stays in the reader and differs between any two cards seated at
    /// the same time -- which is what a loader such as NSS keys a token on when
    /// two tokens carry the same label. It is not a card fingerprint: the same
    /// card re-inserted, or seen by a restarted agent, gets a new one. Empty
    /// when no card is seated.
    std::string tokenSerial;
    std::vector<CertEntry> certs; ///< The card's certificates that offer a key, in the order of the listing.
    /// @brief The card's other certificates, in the order of the listing: each
    ///        one certEntryFrom() makes no pair of.
    std::vector<CertObject> certsWithoutKey;
};

/// @brief The token label a transport reports for a seated card.
///
/// The agent's card type is deliberately not used: it is a plugin identifier
/// ("opensc"), which names a driver rather than anything a user recognises.
/// The reader's name alone does not work either: two slots of one reader share
/// a name that differs only past the label field's 32 bytes.
///
/// @param certs      The card's certificates, as the transport filled them.
/// @param readerName The reader's display name.
/// @return The holder name (subject CN) of the first signing-capable
///         certificate in @p certs that has one, otherwise @p readerName.
///         Never CertEntry::label, which falls back to the certificate's hex
///         id. Not truncated here: the module fits it into the 32-byte field
///         on a UTF-8 character boundary.
[[nodiscard]] inline std::string tokenLabelFor(const std::vector<CertEntry>& certs, std::string_view readerName)
{
    for (const auto& cert : certs) {
        if (cert.signingCapable && !cert.holderName.empty()) {
            return cert.holderName;
        }
    }
    return std::string{readerName};
}

/// @brief The key a certificate offers, as the listing's record of that key
///        describes it.
struct NeutralKey
{
    LibreSCRS::Agent::KeyIdentityBytes identity{};
    bool activationPending = false;  ///< The card reports the key is not yet usable.
    bool activatable = false;        ///< The agent can make it usable, and it is on offer.
    bool canSignPss = false;         ///< The agent signs RSA-PSS with the key (meaningful for RSA only).
    bool canDerive = false;          ///< From the key record: the agent derives with the key (EC only).
    bool alwaysAuthenticate = false; ///< From the key record: the card asks the PIN before every use.
};

/// @brief One certificate as a transport decodes it from its wire, before any
///        PKCS#11 decision is made about it.
struct NeutralCert
{
    std::string certId;
    std::vector<std::uint8_t> keyId; ///< The key's CKA_ID as the card (or the agent) names it.
    /// The key the certificate offers. Empty when its pairing offers none, or
    /// when the listing has no record of the key it names.
    std::optional<NeutralKey> key;
    /// The key's family and size as the certificate's SPKI names them: what the
    /// agent judges a call by. Everything else about the key is its record's.
    LibreSCRS::Agent::KeyType keyType = LibreSCRS::Agent::KeyType::Other;
    std::uint32_t keyBits = 0;
    bool signingCapable = false;    ///< Paired on-card key + signing-suitable keyUsage.
    std::uint32_t keyUsageBits = 0; ///< RFC 5280 KeyUsage, bit n = ordinal n.
    std::string subjectCn;          ///< Empty when the subject carries no CN.
};

/// RFC 5280 4.2.1.3 KeyUsage ordinals that permit decryption.
inline constexpr std::uint32_t kKeyEnciphermentBit = 1U << 2;
inline constexpr std::uint32_t kDataEnciphermentBit = 1U << 3;

/// @brief What the module may do with a certificate's key: the one policy
///        every transport applies, so a card offers the same mechanisms on
///        every platform.
///
/// - Only a certificate that offers a key is a pair, and only when that key
///   signs or is an EC key the agent derives with (nullopt otherwise, and the
///   transport keeps it with certObjectFrom()): a raw call names the key, so a
///   certificate without one is no pair.
/// - Signing is driveable for a card that needs no secret before reading or
///   asks for its CAN (@p preAuth None or Can), and for a key the card reports
///   as not yet usable only when the agent can activate it.
/// - Decryption: an RSA key, on a card needing no pre-read secret (the family
///   whose plugins decipher), whose KeyUsage permits key or data encipherment.
/// - A card that asks for its CAN hashes on the card: its RSA key signs the
///   message, not a caller-built DigestInfo.
/// - Derivation: an EC key whose record says the agent derives with it.
/// - The card's per-operation PIN rule: the key record's.
/// - RSA-PSS: an RSA key whose record reports the capability, that signs here
///   and whose card does not hash the message itself -- the agent pads a block
///   only for a card that signs a caller-built one.
/// - The label is the subject CN, the certificate id when there is none.
[[nodiscard]] inline std::optional<CertEntry> certEntryFrom(const NeutralCert& cert,
                                                            LibreSCRS::Agent::Wire::PreReadAuth preAuth)
{
    using LibreSCRS::Agent::KeyType;
    using LibreSCRS::Agent::Wire::PreReadAuth;
    const bool derives = cert.key && cert.key->canDerive && cert.keyType == KeyType::Ec;
    if (!cert.key || (!cert.signingCapable && !derives)) {
        return std::nullopt;
    }
    const NeutralKey& key = *cert.key;
    // A key that is not usable yet signs only if the agent can activate it
    // first; otherwise C_SignInit refuses it before any PIN is asked for.
    const bool usable = !key.activationPending || key.activatable;
    const bool canDriveSigning = (preAuth == PreReadAuth::None || preAuth == PreReadAuth::Can) && usable;
    const bool canDriveDecrypt = preAuth == PreReadAuth::None;
    const bool isRsa = cert.keyType == KeyType::Rsa;
    const bool keyUsagePermitsDecrypt = (cert.keyUsageBits & (kKeyEnciphermentBit | kDataEnciphermentBit)) != 0;

    CertEntry entry;
    entry.certId = cert.certId;
    entry.signingCapable = cert.signingCapable;
    entry.ckaId = cert.keyId;
    entry.keyIdentity = key.identity;
    entry.keyType = cert.keyType;
    entry.keyBits = cert.keyBits;
    entry.holderName = cert.subjectCn;
    entry.label = cert.subjectCn.empty() ? cert.certId : cert.subjectCn;
    entry.canSign = cert.signingCapable && canDriveSigning;
    entry.canDecrypt = isRsa && canDriveDecrypt && keyUsagePermitsDecrypt;
    entry.canDerive = derives;
    entry.signsHashOnCard = isRsa && preAuth == PreReadAuth::Can;
    // canSign also holds for a card that hashes the message itself, which
    // signs no caller-built block: without the last term such a key would
    // offer RSA-PSS on the agent's word alone.
    entry.canSignPss = isRsa && key.canSignPss && entry.canSign && !entry.signsHashOnCard;
    entry.alwaysAuthenticate = key.alwaysAuthenticate;
    return entry;
}

/// @brief The certificate-only object for @p cert: the one a certificate gets
///        when certEntryFrom() makes no pair of it. The label is the subject
///        CN, the certificate id when there is none, as for a pair.
[[nodiscard]] inline CertObject certObjectFrom(const NeutralCert& cert)
{
    return CertObject{
        .certId = cert.certId,
        .label = cert.subjectCn.empty() ? cert.certId : cert.subjectCn,
        .ckaId = cert.keyId,
    };
}

/// @brief One CK_RSA_PKCS_PSS_PARAMS combination the module accepts for
///        CKM_RSA_PKCS_PSS, and the agent mechanism that runs it.
struct PssParameterSet
{
    CK_MECHANISM_TYPE hashAlg;             ///< The hash the caller's digest was made with.
    CK_RSA_PKCS_MGF_TYPE mgf;              ///< MGF1 over that same hash.
    CK_ULONG saltLength;                   ///< The digest's length, in bytes; also the input's.
    LibreSCRS::Agent::Mechanism mechanism; ///< What the agent is asked to run.
};

/// @brief The only parameter sets the agent has a mechanism for: one hash for
///        the digest and for MGF1, a salt as long as the digest.
inline constexpr std::array<PssParameterSet, 3> kPssParameterSets{{
    {CKM_SHA256, CKG_MGF1_SHA256, 32, LibreSCRS::Agent::Mechanism::RsaPssSha256Sign},
    {CKM_SHA384, CKG_MGF1_SHA384, 48, LibreSCRS::Agent::Mechanism::RsaPssSha384Sign},
    {CKM_SHA512, CKG_MGF1_SHA512, 64, LibreSCRS::Agent::Mechanism::RsaPssSha512Sign},
}};

/// @brief The parameter set @p params names exactly; nullptr for any other
///        combination. Nothing is matched approximately: a different hash,
///        MGF1 over another hash or another salt length would sign something
///        the caller did not ask for.
[[nodiscard]] constexpr const PssParameterSet* pssParameterSetFor(const CK_RSA_PKCS_PSS_PARAMS& params) noexcept
{
    for (const auto& set : kPssParameterSets) {
        if (set.hashAlg == params.hashAlg && set.mgf == params.mgf && set.saltLength == params.sLen) {
            return &set;
        }
    }
    return nullptr;
}

/// @brief Maximum length of CK_TOKEN_INFO.serialNumber, in bytes.
inline constexpr std::size_t kTokenSerialMaxBytes = 16;

/// @brief The token serial a transport reports for a seated card.
///
/// @param cardHandle The agent's handle for the seated card: a bus object path
///        ("/org/librescrs/Agent/card/7") or a socket handle ("obj/7").
/// @return The handle's last '/'-separated segment, which is where both
///         transports put the counter they mint per object; the fixed prefix
///         in front of it would only spend the field's 16 bytes. If that
///         segment is still longer than kTokenSerialMaxBytes, its LAST
///         kTokenSerialMaxBytes bytes: a counter differs in its trailing
///         digits, and keeping the head instead would make two cards collide.
[[nodiscard]] inline std::string tokenSerialFor(std::string_view cardHandle)
{
    if (const auto slash = cardHandle.rfind('/'); slash != std::string_view::npos) {
        cardHandle.remove_prefix(slash + 1);
    }
    if (cardHandle.size() > kTokenSerialMaxBytes) {
        cardHandle.remove_prefix(cardHandle.size() - kTokenSerialMaxBytes);
    }
    return std::string{cardHandle};
}

/// @brief A full agent enumeration snapshot.
struct AgentSnapshot
{
    std::vector<ReaderState> readers;
};

/// @brief A PKCS#11 object (cert or key) derived from a CertEntry.
struct Object
{
    CK_OBJECT_CLASS cls = CKO_DATA;
    std::vector<std::uint8_t> ckaId;
    std::string label;
    std::string certId; ///< Owning cert id (for the lazy CKA_VALUE).
    /// The key of the pair: what the raw calls and the public key are asked by.
    LibreSCRS::Agent::KeyIdentityBytes keyIdentity{};
    /// Key objects: RSA or EC.
    LibreSCRS::Agent::KeyType keyType = LibreSCRS::Agent::KeyType::Other;
    std::uint32_t keyBits = 0;       ///< Key objects: RSA modulus bits, or 256/384/521.
    bool derive = false;             ///< CKA_DERIVE (private key).
    bool sign = false;               ///< CKA_SIGN (private key).
    bool signPss = false;            ///< The key signs CKM_RSA_PKCS_PSS (private RSA key).
    bool decrypt = false;            ///< CKA_DECRYPT (private key).
    bool alwaysAuthenticate = false; ///< CKA_ALWAYS_AUTHENTICATE (private key): the card's rule.
};

/// @brief A PKCS#11 slot (one per reader) + its token state.
struct Slot
{
    std::string readerPath;
    std::string readerName; ///< See ReaderState::readerName.
    bool tokenPresent = false;
    bool protectedAuthPath = true; ///< Always true — the agent prompter collects the PIN.
    std::string tokenLabel;
    std::string tokenSerial;
    std::vector<Object> objects;               ///< Empty when no token present.
    std::vector<CK_MECHANISM_TYPE> mechanisms; ///< Capability-advertised; empty for gated tokens.
};

/// @brief The complete slot/token/object/mechanism model.
struct ObjectModel
{
    std::vector<Slot> slots;

    /// @brief Build the model from an agent snapshot (pure).
    [[nodiscard]] static ObjectModel build(const AgentSnapshot& snapshot);
};

} // namespace LibreSCRS::Pkcs11Agent
