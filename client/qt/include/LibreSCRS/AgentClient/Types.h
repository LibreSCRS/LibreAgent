// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <QByteArray>
#include <QDateTime>
#include <QList>
#include <QString>
#include <QStringList>
#include <QVariant>

#include <cstdint>
#include <optional>

/// @file
/// @brief Transport-neutral Qt value types the `AgentClient` API hands back
///        to the GUI hosts consuming this library.
///
/// Header-only aggregates — no vtable, no exported symbols, nothing to
/// implement in a .cpp — mirroring the agent-side GroupSnapshot/FieldSnapshot
/// (identity fields) and CertSnapshot (certificates) value types these are
/// the Qt-facing shape of, without depending on either agent-side header
/// (this library never links `LibreAgent::Core`; it only speaks the socket
/// wire).
namespace LibreSCRS::AgentClient {

/// @brief Client-facing, DEDUCED trust verdict for a certificate.
///
/// Distinct from the agent's own wire-numeric `LibreSCRS::Agent::CertTrustStatus`
/// (Trusted/UntrustedRoot/BrokenChain/InvalidCertificate/Expired/Unknown=255):
/// that enum is the agent's internal chain-verdict taxonomy carried as a raw
/// uint on `cert-info.trustStatus`; this simpler, display-oriented set is
/// what `CertificateInfo::trust` carries after the agent maps its verdict
/// down to it.
enum class TrustStatus : std::uint8_t {
    Unknown,   ///< No verdict available.
    Trusted,   ///< Chain validated to a trusted anchor.
    Untrusted, ///< Chain builds but does not validate to a trusted anchor.
    Revoked,   ///< The certificate (or a chain member) is revoked.
    Expired,   ///< The certificate is outside its validity window.
};

/// @brief One labeled value out of a card-read result (an identity field, a
///        certificate subject/issuer/validity field, ...).
struct Field
{
    QString key;       ///< Frozen wire field key (e.g. "given_name", "subject").
    QString value;     ///< Display-ready stringified value.
    QVariant detail;   ///< Richer, field-specific payload alongside `value` (e.g. raw bytes for a
                       ///< photo-adjacent field) when the agent supplies one; empty/invalid when it does not.
    QVariantMap extra; ///< Forward-compatible pass-through, as on every result struct.
};

/// @brief A named collection of `Field` values (e.g. "personal", "address",
///        "subject", "validity") — the Qt-facing mirror of the agent's
///        GroupSnapshot grouping.
struct FieldGroup
{
    QString key;         ///< Frozen wire group key (e.g. "personal", "subject").
    QList<Field> fields; ///< The group's fields, in agent-supplied order.
    QVariantMap extra;   ///< Forward-compatible pass-through, as on every result struct.
};

/// @brief How a certificate is tied to a key of its card (wire `cert-pairing`).
///
/// Only `Proven` and `CardDeclared` offer a key; `CertificateInfo::keyIdentity`
/// is the one sign that a certificate offers one. A pairing this build does
/// not know reads as `NoKey`, never as a key on offer.
enum class CertificatePairing : std::uint8_t {
    NoKey,        ///< No key of the card is tied to the certificate.
    Proven,       ///< A public key the card gives independently equals the certificate's.
    CardDeclared, ///< The card has no independent public key; the pair is the one the card declares.
    KeyMismatch,  ///< The card's own public key differs from the certificate's: for display only, no key on offer.
};

/// @brief The family of a card key (wire `key-type`). A token this build does
///        not know reads as `Other`.
enum class KeyAlgorithm : std::uint8_t {
    Other, ///< Neither of the two below.
    Rsa,   ///< RSA.
    Ec,    ///< EC on NIST P-256, P-384 or P-521.
};

/// @brief What guards a card key (wire `key-protection`). A token this build
///        does not know reads as `Unknown`.
enum class KeyProtection : std::uint8_t {
    Unknown, ///< The agent cannot say.
    None,    ///< The key is used without a PIN.
    Pin,     ///< A PIN guards the key; `KeyInfo::pinId` names it.
};

/// @brief One key the card describes (wire `key-info`), whether or not a
///        certificate offers it — `AgentOperation::keysResult()` of a
///        certificate read.
///
/// A key is named by its identity everywhere the API takes one
/// (`AgentCard::activateSigningKey()`, `ManagePinOptions::activateKey`), and a
/// PIN record lists the identities it protects (`CredentialRecord::protects`).
struct KeyInfo
{
    /// The key's identity: the SHA-256 of its canonical SubjectPublicKeyInfo,
    /// 32 bytes. Stable across reads and across the order the card's
    /// descriptions are read in.
    QByteArray keyIdentity;
    QString label;                                     ///< Display label the card gives the key.
    KeyAlgorithm keyType = KeyAlgorithm::Other;        ///< The key's family.
    quint32 keyBits = 0;                               ///< RSA modulus bits, or 256/384/521; 0 for `Other`.
    bool canSign = false;                              ///< The key signs.
    bool canDecipher = false;                          ///< The key deciphers.
    bool canDerive = false;                            ///< The agent runs key agreement with the key.
    bool canSignPss = false;                           ///< The agent signs RSA-PSS with the key.
    bool alwaysAuthenticate = false;                   ///< The card asks for the PIN before every use of the key.
    KeyProtection protection = KeyProtection::Unknown; ///< What guards the key.
    /// The PIN that guards the key, as a `CredentialRecord::id`; present if
    /// and only if `protection` is `Pin`.
    std::optional<QString> pinId;
    /// The card reports the key is not yet usable. True is what the card
    /// said; false is not proof that it is.
    bool activationPending = false;
    /// The agent can activate the key (`AgentCard::activateSigningKey()`),
    /// and some certificate of the same read names it. A key no certificate
    /// names is still described, with this false.
    bool activatable = false;
    /// What the holder must do to activate a key the agent cannot: an i18n
    /// key and its English fallback, when the agent supplies them.
    std::optional<QString> activationGuidanceKey;
    std::optional<QString> activationGuidanceFallback; ///< English fallback for `activationGuidanceKey`.
    /// The card's own id of the key, for display. Never an identity: two
    /// cards, or two objects of one card, may share it.
    QByteArray cardId;
    QVariantMap extra; ///< Forward-compatible pass-through, as on every result struct.
};

/// @brief One signing certificate, parsed agent-side and shipped as
///        field-groups plus the stable identifiers a client needs to pick a
///        signer and render a trust decision.
///
/// No DER crosses the wire — see `cert-info` in wire/librescrs-agent.cddl —
/// so this type carries none either; fetch the raw bytes separately via
/// `AgentClient::certificateDer()`.
struct CertificateInfo
{
    QString id; ///< Opaque certificate id — pass back as-is to `AgentClient::certificateDer()` / `AgentCard::sign()`.
    QString subject;                          ///< Display-ready subject DN.
    QString issuer;                           ///< Display-ready issuer DN.
    QDateTime notBefore;                      ///< Validity window start.
    QDateTime notAfter;                       ///< Validity window end.
    bool signingCapable = false;              ///< Whether this certificate's key can be used for `AgentCard::sign()`.
    TrustStatus trust = TrustStatus::Unknown; ///< Deduced trust verdict; see `TrustStatus`.
    /// @brief Wire token vocabulary, forwarded as-is (not re-validated or
    ///        re-interpreted here) — e.g. EKU/keyUsage-derived status
    ///        strings the agent already resolved. The closed set, if any, is
    ///        agent-defined; this library does not constrain it.
    QStringList securityStatus;
    /// @brief X.509 KeyUsage bitmask: bit i (`1u << i`) is set for KeyUsage
    ///        ordinal i in RFC 5280 §4.2.1.3 order (digitalSignature = 0,
    ///        nonRepudiation = 1, ...). Zero when the certificate carries no
    ///        KeyUsage extension.
    ///
    /// Carried as a TYPED member rather than an `extra` entry on purpose: a
    /// consumer may derive a STABLE, persisted identifier from these bits
    /// (a folder/URL name, a cache key), and a string-keyed lookup would let
    /// a producer-side rename break that consumer silently — no compile
    /// error, no link error, just an empty value at run time. The name is
    /// part of the API; renaming it is a source break the compiler reports.
    /// The bits themselves are forwarded verbatim: this library neither
    /// localizes nor interprets them.
    quint32 keyUsageBits = 0;
    /// @brief ExtendedKeyUsage OIDs in dotted-decimal form, in the order the
    ///        agent supplied them; empty when the certificate carries no EKU
    ///        extension. Display-oriented, forwarded verbatim — see
    ///        `keyUsageBits` for why this is typed rather than an `extra`
    ///        entry.
    QStringList extendedKeyUsageOids;
    /// @brief Certification-path subject common names, ordered leaf..root,
    ///        display only — never a trust decision (that is `trust` /
    ///        `securityStatus`). Empty when the agent resolved no path. See
    ///        `keyUsageBits` for why this is typed rather than an `extra`
    ///        entry.
    QStringList chainSubjectCns;
    /// @brief How the certificate is tied to a key of its card. See
    ///        `CertificatePairing`.
    CertificatePairing pairing = CertificatePairing::NoKey;
    /// @brief The key the certificate offers, by identity (32 bytes; see
    ///        `KeyInfo::keyIdentity`): set only when the pairing offers a key
    ///        and the agent found exactly one that agrees, empty otherwise. A
    ///        caller names the certificate's key only when this is set.
    QByteArray keyIdentity;
    /// @brief Whether the certificate is qualified for electronic signatures,
    ///        as the agent read it from the certificate alone (its QCStatements
    ///        and key usage). `std::nullopt` means NOT KNOWN: the agent
    ///        predates the answer, or could not parse the certificate. Never
    ///        render that as "not qualified".
    ///
    /// Not a trust verdict (that is `trust`): the issuer is not looked up on
    /// any trusted list. See `keyUsageBits` for why this is typed.
    std::optional<bool> qualifiedESignature;
    /// @brief Forward-compatible pass-through, as on every result struct, plus
    ///        one entry this type always carries.
    ///
    /// `extra["fields"]` (`QVariantMap`) is the agent's grouped certificate
    /// field dict, whole and in the agent's own grouping:
    ///
    ///     group key -> QVariantMap( field key -> QVariantList{ labelKey,
    ///                                                          labelFallback,
    ///                                                          value } )
    ///
    /// all three cell elements being `QString`. The group keys the agent emits
    /// today are `subject`, `issuer`, `validity`, `publicKey`, `cert`, `ext`,
    /// `basicConstraints`, `san`, `ian`, `crlDp`, `aia`,
    /// `certificatePolicies`, `eku` and `security` — see
    /// `librescrs-agent.cddl` (`cert-info`'s `fields` map) for the
    /// authoritative vocabulary — but that vocabulary is APPEND-ONLY on the
    /// wire and is forwarded verbatim, so a consumer must render the groups it
    /// recognises and ignore the rest rather than assume the list is closed.
    /// The enumeration above documents MEMBERSHIP, not sequence: on the wire
    /// the `fields` map's entries arrive in the map's key order, not in the
    /// order listed here.
    /// One further group, `diagnostic`, is emitted INSTEAD of all of the above
    /// (and alone) when the agent cannot parse a certificate's DER at all — it
    /// carries a single `parseError` field with the parser's own message, and
    /// is a failure channel rather than part of the certificate vocabulary,
    /// though a client decodes it through this same generic path. `labelKey`
    /// is the agent's i18n key for the field's label and `labelFallback` its
    /// English text; a consumer that has no catalogue entry for the key
    /// renders the fallback.
    ///
    /// The key is ABSENT — not an empty map — when the certificate carried no
    /// field dict at all. The typed members above are extracted FROM this dict
    /// and remain the supported way to read what they name; the dict is
    /// additional, for a consumer (a certificate viewer) that renders detail
    /// no typed member carries.
    QVariantMap extra;
};

/// @brief The card-independent, synchronous visible-signature layout preview
///        result — `AgentClient::layoutVisualSignature()`'s return value.
///
/// Mirrors the agent's `LibreSCRS::Signing::VisualSignatureLayout` /
/// wire `layout` reply arm field-for-field. `clipped` is PIXEL-PARITY
/// load-bearing: `true` means even the floor font size does not fit the
/// requested box, so a renderer MUST install the same clip path the agent's
/// PAdES emitter installs when it actually stamps the signature — the
/// preview-parity rule a GUI client's preview renderer depends on (see
/// `AgentClient::layoutVisualSignature()`'s doc comment).
struct LayoutResult
{
    double fontSize = 0.0;   ///< PDF user units.
    double lineHeight = 0.0; ///< PDF user units.
    QStringList lines;       ///< Word-wrapped text, one entry per rendered line.
    bool clipped = false;    ///< See the struct doc comment.
    QVariantMap extra;       ///< Forward-compatible pass-through, as on every result struct.
};

/// @brief What the agent believes about its country-signing (CSCA) trust
///        anchors after an `AgentClient::importCscaMasterList()` — the reply
///        the agent's `Config1.ImportCscaMasterList` answers with, and the
///        same shape its `CscaAnchorState` property carries.
///
/// Every member is a REPORT, never an instruction: this library neither
/// verifies nor re-derives any of it. What a surface must not do with it is
/// worth naming, because two of the members are easy to render into a claim
/// the agent did not make:
///
///   - `signerPinned == false` means the publisher's identity was ESTABLISHED
///     by nothing but this list itself (a trust-on-first-import). Rendering
///     "authenticity verified" over that claims more than was measured; what
///     was measured is "the list is self-consistent and here is its
///     fingerprint, recognise it".
///   - `replayRefusalActive == false` means the accepted list carried no
///     signing time, so a later list cannot be checked for rolling the anchors
///     BACK. Its false is the value worth surfacing: staying silent leaves a
///     person unable to tell "this is safe" from "this cannot be checked".
struct CscaAnchorState
{
    /// Anchors now held. INCLUDES CSCA link certificates, which are anchors
    /// like any other — not a count of self-signed roots.
    quint32 anchors = 0;
    /// Distinct issuing countries among those anchors.
    quint32 issuers = 0;
    /// Whether a later import can be refused for rolling the anchors back.
    /// See the struct doc comment for why its FALSE must reach a person.
    bool replayRefusalActive = false;
    /// Lowercase hex SHA-256 over the publisher's SubjectPublicKeyInfo — the
    /// fingerprint to show, and the value the next import is pinned to.
    QString signer;
    /// Whether this import ESTABLISHED the publisher's identity (matched the
    /// pinned fingerprint, or built a path to an anchor already held) rather
    /// than merely observing it. See the struct doc comment.
    bool signerPinned = false;
    /// When the AGENT accepted the list — under no publisher's control, and
    /// not a claim about the list itself. Invalid when the agent said nothing.
    QDateTime acceptedAt;
    /// When the list says it was SIGNED (its CMS signingTime attribute).
    /// INVALID when the list carried none, which CMS permits — never an
    /// epoch-valued stand-in, so an undated list and one signed on 1970-01-01
    /// never read alike.
    QDateTime signedAt;
    /// Forward-compatible pass-through, as on every result struct: any key the
    /// agent's state dict carried that no member above names.
    QVariantMap extra;
};

} // namespace LibreSCRS::AgentClient
