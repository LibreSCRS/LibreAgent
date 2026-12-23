// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
//
// INTERNAL — never installed. The ONE reading of a key record and of a
// certificate's pairing, shared by both transports.
//
// The bus hands a key record over as an `a{sv}` with snake_case keys; the
// socket transport respells its typed `key-info` into the same map first, so
// both reach `KeyInfo` through `keyInfoFromRecord()` below — the same pattern
// `CredentialRecord::fromVariantMap()` follows for PIN records. The pairing
// rule is shared the same way: what a decode may report as a key on offer is
// decided here, once.
//
// Every rule that makes an entry MALFORMED here is one the socket codec
// (src/wire/ClientCodec.cpp) already refuses a frame for: a result that one
// transport refuses, the other refuses too, whole.
#include <LibreSCRS/AgentClient/Types.h>

#include <QByteArray>
#include <QList>
#include <QMetaType>
#include <QString>
#include <QVariant>
#include <QVariantList>
#include <QVariantMap>

#include <algorithm>
#include <iterator>
#include <optional>

namespace LibreSCRS::AgentClient {

/// The size of a key identity, in bytes (SHA-256).
inline constexpr qsizetype kKeyIdentityBytes = 32;

/// @brief The pairing a known `cert-pairing` token names; nothing for a token
///        this build does not know.
[[nodiscard]] inline std::optional<CertificatePairing> knownCertificatePairing(const QString& token)
{
    if (token == QLatin1String("noKey")) {
        return CertificatePairing::NoKey;
    }
    if (token == QLatin1String("proven")) {
        return CertificatePairing::Proven;
    }
    if (token == QLatin1String("cardDeclared")) {
        return CertificatePairing::CardDeclared;
    }
    if (token == QLatin1String("keyMismatch")) {
        return CertificatePairing::KeyMismatch;
    }
    return std::nullopt;
}

/// @brief A certificate entry's pairing and the key it offers.
struct CertificateKey
{
    CertificatePairing pairing = CertificatePairing::NoKey;
    QByteArray keyIdentity; ///< empty: no key on offer
};

/// @brief The pairing and offered key of one certificate entry, by the rule
///        the socket codec applies to the same entry; nothing when the entry
///        is malformed, which refuses the whole result it rides in.
///
/// Malformed: a named key that is not 32 bytes, or a key named beside a
/// known pairing that offers none. A pairing token this build does not know
/// is not malformed: it reads as `NoKey` and the key it named is dropped
/// (a newer agent's addition offers nothing here).
[[nodiscard]] inline std::optional<CertificateKey> certificateKeyOf(const QString& pairingToken,
                                                                    const QByteArray& identity)
{
    if (!identity.isEmpty() && identity.size() != kKeyIdentityBytes) {
        return std::nullopt;
    }
    const std::optional<CertificatePairing> pairing = knownCertificatePairing(pairingToken);
    if (!pairing) {
        return CertificateKey{};
    }
    const bool offers = *pairing == CertificatePairing::Proven || *pairing == CertificatePairing::CardDeclared;
    if (!identity.isEmpty() && !offers) {
        return std::nullopt;
    }
    return CertificateKey{*pairing, identity};
}

/// @brief A list of byte strings, as the transports hand it over: a
///        `QList<QByteArray>`, or a `QVariantList` of byte arrays. Nothing
///        for any other value.
[[nodiscard]] inline std::optional<QList<QByteArray>> byteArrayList(const QVariant& v)
{
    if (v.metaType() == QMetaType::fromType<QList<QByteArray>>()) {
        return v.value<QList<QByteArray>>();
    }
    if (v.metaType() != QMetaType::fromType<QVariantList>()) {
        return std::nullopt;
    }
    QList<QByteArray> out;
    for (const QVariant& item : v.toList()) {
        if (item.metaType() != QMetaType::fromType<QByteArray>()) {
            return std::nullopt;
        }
        out.append(item.toByteArray());
    }
    return out;
}

/// @brief Whether a PIN record in its snake_case map form keeps the rules the
///        socket codec holds the same record to. A record that does not
///        refuses the whole listing it rides in.
///
/// Malformed: an entry of another type than its wire type (`s` a QString,
/// `i` an int, `b` a bool, as the bus demarshals them), a `protects` that is
/// not a list of 32-byte identities, or an `unblocked_by` that is present
/// when the record is not `unblockable` or absent when it is. An absent
/// `protects` reads as protecting nothing. Keys this build does not know are
/// tolerated, whatever their type.
[[nodiscard]] inline bool credentialRecordIsWellFormed(const QVariantMap& m)
{
    // The wire type of every entry a PIN record may carry but `protects`
    // (read below), as the key record table below holds its own.
    struct EntryType
    {
        QLatin1String key;
        QMetaType type;
    };
    static const EntryType kPinRecordTypes[] = {
        {QLatin1String("id"), QMetaType::fromType<QString>()},
        {QLatin1String("label"), QMetaType::fromType<QString>()},
        {QLatin1String("kind"), QMetaType::fromType<QString>()},
        {QLatin1String("state"), QMetaType::fromType<QString>()},
        {QLatin1String("retries_left"), QMetaType::fromType<int>()},
        {QLatin1String("retries_max"), QMetaType::fromType<int>()},
        {QLatin1String("uses_left"), QMetaType::fromType<int>()},
        {QLatin1String("uses_max"), QMetaType::fromType<int>()},
        {QLatin1String("unblocks_left"), QMetaType::fromType<int>()},
        {QLatin1String("can_change"), QMetaType::fromType<bool>()},
        {QLatin1String("unblockable"), QMetaType::fromType<bool>()},
        {QLatin1String("activatable"), QMetaType::fromType<bool>()},
        {QLatin1String("recovery"), QMetaType::fromType<QString>()},
        {QLatin1String("unblocked_by"), QMetaType::fromType<QString>()},
        {QLatin1String("blocked_guidance_key"), QMetaType::fromType<QString>()},
        {QLatin1String("blocked_guidance_fallback"), QMetaType::fromType<QString>()},
    };
    for (const EntryType& entry : kPinRecordTypes) {
        const auto it = m.constFind(entry.key);
        if (it != m.constEnd() && it->metaType() != entry.type) {
            return false;
        }
    }
    const auto protects = m.constFind(QStringLiteral("protects"));
    if (protects != m.constEnd()) {
        const std::optional<QList<QByteArray>> keys = byteArrayList(*protects);
        if (!keys) {
            return false;
        }
        for (const QByteArray& key : *keys) {
            if (key.size() != kKeyIdentityBytes) {
                return false;
            }
        }
    }
    const bool unblockable = m.value(QStringLiteral("unblockable")).toBool();
    return unblockable == m.contains(QStringLiteral("unblocked_by"));
}

/// @brief One key record in its snake_case map form -> `KeyInfo`; nothing
///        when the record is malformed, which refuses the whole result it
///        rides in, as the socket codec refuses the frame.
///
/// Malformed: an entry of another type than its wire type (`ay` a
/// QByteArray, `s` a QString, `u` a uint, `b` a bool, as the bus demarshals
/// them), an identity that is not 32 bytes, or a `pin_id` that is not
/// present exactly when the protection is "pin" ("none" or "unknown" with a
/// PIN named included). A protection token this build does not know reads as
/// `Unknown`, and the PIN it named is dropped with it. Keys this build does
/// not know land in `extra`, whatever their type.
[[nodiscard]] inline std::optional<KeyInfo> keyInfoFromRecord(const QVariantMap& m)
{
    // The wire type of every entry a key record may carry; a value of another
    // type is never coerced into the field, as the socket codec reads every
    // field by its type.
    struct EntryType
    {
        QLatin1String key;
        QMetaType type;
    };
    static const EntryType kKeyRecordTypes[] = {
        {QLatin1String("key_identity"), QMetaType::fromType<QByteArray>()},
        {QLatin1String("label"), QMetaType::fromType<QString>()},
        {QLatin1String("key_type"), QMetaType::fromType<QString>()},
        {QLatin1String("key_bits"), QMetaType::fromType<uint>()},
        {QLatin1String("can_sign"), QMetaType::fromType<bool>()},
        {QLatin1String("can_decipher"), QMetaType::fromType<bool>()},
        {QLatin1String("can_derive"), QMetaType::fromType<bool>()},
        {QLatin1String("can_sign_pss"), QMetaType::fromType<bool>()},
        {QLatin1String("always_authenticate"), QMetaType::fromType<bool>()},
        {QLatin1String("protection"), QMetaType::fromType<QString>()},
        {QLatin1String("pin_id"), QMetaType::fromType<QString>()},
        {QLatin1String("activation_pending"), QMetaType::fromType<bool>()},
        {QLatin1String("activatable"), QMetaType::fromType<bool>()},
        {QLatin1String("activation_guidance_key"), QMetaType::fromType<QString>()},
        {QLatin1String("activation_guidance_fallback"), QMetaType::fromType<QString>()},
        {QLatin1String("card_id"), QMetaType::fromType<QByteArray>()},
    };
    const auto known = [](const QString& key) {
        return std::any_of(std::begin(kKeyRecordTypes), std::end(kKeyRecordTypes),
                           [&key](const EntryType& entry) { return key == entry.key; });
    };
    // By value rather than through the iterator: GCC 13 cannot see that a
    // found iterator is non-null and fails -Wnull-dereference on it.
    for (const EntryType& entry : kKeyRecordTypes) {
        if (m.contains(entry.key) && m.value(entry.key).metaType() != entry.type) {
            return std::nullopt;
        }
    }
    const auto optStr = [&m](const char* key) -> std::optional<QString> {
        const auto it = m.constFind(QLatin1String(key));
        return it == m.constEnd() ? std::nullopt : std::optional<QString>(it->toString());
    };

    KeyInfo k;
    k.keyIdentity = m.value(QStringLiteral("key_identity")).toByteArray();
    if (k.keyIdentity.size() != kKeyIdentityBytes) {
        return std::nullopt;
    }
    k.label = m.value(QStringLiteral("label")).toString();
    const QString keyType = m.value(QStringLiteral("key_type")).toString();
    k.keyType = keyType == QLatin1String("RSA")  ? KeyAlgorithm::Rsa
                : keyType == QLatin1String("EC") ? KeyAlgorithm::Ec
                                                 : KeyAlgorithm::Other;
    k.keyBits = m.value(QStringLiteral("key_bits")).toUInt();
    k.canSign = m.value(QStringLiteral("can_sign")).toBool();
    k.canDecipher = m.value(QStringLiteral("can_decipher")).toBool();
    k.canDerive = m.value(QStringLiteral("can_derive")).toBool();
    k.canSignPss = m.value(QStringLiteral("can_sign_pss")).toBool();
    k.alwaysAuthenticate = m.value(QStringLiteral("always_authenticate")).toBool();
    const QString protection = m.value(QStringLiteral("protection")).toString();
    k.protection = protection == QLatin1String("pin")    ? KeyProtection::Pin
                   : protection == QLatin1String("none") ? KeyProtection::None
                                                         : KeyProtection::Unknown;
    const bool knownProtection = k.protection != KeyProtection::Unknown || protection == QLatin1String("unknown");
    if (knownProtection) {
        k.pinId = optStr("pin_id");
        if ((k.protection == KeyProtection::Pin) != k.pinId.has_value()) {
            return std::nullopt;
        }
    }
    k.activationPending = m.value(QStringLiteral("activation_pending")).toBool();
    k.activatable = m.value(QStringLiteral("activatable")).toBool();
    k.activationGuidanceKey = optStr("activation_guidance_key");
    k.activationGuidanceFallback = optStr("activation_guidance_fallback");
    k.cardId = m.value(QStringLiteral("card_id")).toByteArray();
    for (auto it = m.constBegin(); it != m.constEnd(); ++it) {
        if (!known(it.key())) {
            k.extra.insert(it.key(), it.value());
        }
    }
    return k;
}

} // namespace LibreSCRS::AgentClient
