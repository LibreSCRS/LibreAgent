// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/KeyIdentity.h>
#include <LibreSCRS/Agent/KeyType.h>
#include <LibreSCRS/Agent/value/CardReadSnapshot.h> // GroupSnapshot / FieldSnapshot (composed, not re-rolled)
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace LibreSCRS::Agent {

// Agent-owned wire enum for the certificate chain/trust verdict.
// Decoupled from LM's Trust::ChainStatus numbering via an explicit switch in
// the consumer; Unknown sits at a non-colliding 255 so an append-only LM
// ChainStatus addition can never silently alias it. The first 5 values (0-4)
// mirror LM's Trust::TrustStore::ChainStatus by name and ordinal (pinned by a
// static_assert at the mapping site); Revoked/OfflineUnverified are
// agent-only additions LM's ChainStatus does not itself carry (no revocation
// checking is wired -- Revoked is reserved vocabulary for a future
// OCSP/CRL-aware TrustVerifier; OfflineUnverified is emitted whenever the
// TrustVerifier could not reach a real verdict at all, e.g. no TSL sources
// configured or the trust store failed to build). Existing values 0-4/255 are
// FROZEN; 5/6 are this task's append -- never renumber or reuse either range.
enum class CertTrustStatus : std::uint32_t {
    Trusted = 0,
    UntrustedRoot = 1,
    BrokenChain = 2,
    InvalidCertificate = 3,
    Expired = 4,
    Revoked = 5,
    OfflineUnverified = 6,
    Unknown = 255,
};

// One certificate, fully parsed agent-side into client-renderable form. No DER
// crosses the wire: the agent does ALL X.509 parsing and ships
// field-groups + stable codes, so clients (LibreCelik et al.) link neither LM
// nor OpenSSL. `fields` reuses the identity GroupSnapshot/FieldSnapshot value
// type (all Text fields for certs: DN strings, ISO-8601 dates, hex serial, hex
// extension values); the Certificates1 marshaller emits the (ssv) wire shape
// (labelKey, labelFallback, value) — NOT the Identity1 (sssv) shape.
struct CertSnapshot
{
    std::string certId;            // lowercase-hex SHA-256(DER); opaque, stable, unique
    bool signingCapable{false};    // offered with an on-card key AND a signing-suitable keyUsage
    std::uint32_t keyUsageBits{0}; // bit i (1u<<i) set per KeyUsageBit ordinal; client localizes names
    std::vector<std::string> ekuOids;
    std::vector<std::string> chainSubjectCns{}; // leaf..root subject CNs (display); currently just [leaf CN]
    std::uint32_t trustStatus{static_cast<std::uint32_t>(CertTrustStatus::Unknown)};
    // The card asks for the PIN before EVERY operation with this key (PKCS#15
    // userConsent; PKCS#11 CKA_ALWAYS_AUTHENTICATE), as LM read it off the
    // card. Display and the PKCS#11 attribute only: the raw sign/decrypt path
    // re-reads it from the card it operates on, never from this snapshot.
    bool alwaysAuthenticate{false};
    // The key's PKCS#11 CKA_ID: the card's own PKCS#15 iD when it names one,
    // else one the agent computes from the public key the way OpenSC does.
    // Never empty.
    std::vector<std::uint8_t> keyId;
    // RSA, EC (NIST P-256/P-384/P-521 only) or Other, from the certificate.
    // An Other key never derives and is never published by the PKCS#11 module
    // or the token extension; document signing (Card1.Sign) is unaffected.
    KeyType keyType{KeyType::Other};
    // RSA modulus bits, or the curve size (256/384/521); 0 for Other.
    std::uint32_t keyBits{0};
    // The card's plugin runs ECDH with this key (LM KeyData::canDerive) and
    // the key is EC.
    bool canDerive{false};
    /// @brief The agent signs RSA-PSS (`rsa-pss-sha256/384/512`) with this
    ///        key: the card's plugin pads the block for it (LM
    ///        KeyData::canSignPss) and the key is RSA. False for every other
    ///        key, whatever a plugin reported.
    bool canSignPss{false};
    /// @brief How the certificate is tied to a key of the card.
    CertPairing pairing{CertPairing::NoKey};
    /// @brief The key the certificate offers: engaged only when the pairing
    ///        offers a key and exactly one agreeing key of the card was found.
    std::optional<KeyIdentityBytes> keyIdentity;
    // Closed-vocabulary tokens mirroring trustStatus (see the CertTrustStatus
    // comment above for the pairing): "trusted", "untrusted-root",
    // "broken-chain", "invalid", "expired", "revoked", "offline-unverified".
    // Populated by CertReadFlow from the injected TrustVerifier, alongside
    // trustStatus -- never set independently. NOT its own wire member: it
    // rides a "security" group appended to `fields` below (dict-key growth,
    // the lawful append route on both wires), so this member and that group
    // are always written together from the same call site.
    std::vector<std::string> securityStatus;
    // Group vocabulary (and the "diagnostic" failure channel emitted instead
    // of it) is defined by the wire contract: see cert-info's `fields` map in
    // wire/librescrs-agent.cddl -- the single source of truth, not repeated here.
    std::vector<GroupSnapshot> fields;
};

} // namespace LibreSCRS::Agent
