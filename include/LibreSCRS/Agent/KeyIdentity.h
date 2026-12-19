// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

/// @file
/// @brief How the agent names a key on both wires, how a certificate pairs
///        with it and how the key is protected.
///
/// Std-only, like KeyType.h: reachable from the core, the wire library, the
/// facade and the platform backends. The middleware's own types
/// (`Plugin::KeyId`, `Plugin::Pairing`, `Plugin::KeyProtection`) stay behind
/// the core; these are their wire-side mirrors.

namespace LibreSCRS::Agent {

/// @brief The length of a key identity: SHA-256 of the key's canonical
///        SubjectPublicKeyInfo.
/// @since 5.0
inline constexpr std::size_t kKeyIdentitySize = 32;

/// @brief A key identity, as the wire carries it.
/// @since 5.0
using KeyIdentityBytes = std::array<std::uint8_t, kKeyIdentitySize>;

/// @brief @p bytes as a key identity; nullopt when they are not exactly
///        @ref kKeyIdentitySize long.
[[nodiscard]] constexpr std::optional<KeyIdentityBytes> keyIdentityFrom(std::span<const std::uint8_t> bytes) noexcept
{
    if (bytes.size() != kKeyIdentitySize) {
        return std::nullopt;
    }
    KeyIdentityBytes out{};
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

/// @brief How a certificate is tied to a key of the card. Append-only.
///
/// Only `Proven` and `CardDeclared` offer a key (@ref offersKey).
/// @since 5.0
enum class CertPairing : std::uint8_t { NoKey, Proven, CardDeclared, KeyMismatch };

/// @brief Whether a certificate of @p pairing offers a key for use.
[[nodiscard]] constexpr bool offersKey(CertPairing pairing) noexcept
{
    return pairing == CertPairing::Proven || pairing == CertPairing::CardDeclared;
}

/// @brief The wire token for @p pairing.
[[nodiscard]] constexpr std::string_view certPairingToken(CertPairing pairing) noexcept
{
    switch (pairing) {
    case CertPairing::NoKey:
        return "noKey";
    case CertPairing::Proven:
        return "proven";
    case CertPairing::CardDeclared:
        return "cardDeclared";
    case CertPairing::KeyMismatch:
        return "keyMismatch";
    }
    return "noKey";
}

/// @brief The pairing a wire token names; nullopt for a token this build does
///        not know. A decoder reads that as `NoKey`, never as an offer.
[[nodiscard]] constexpr std::optional<CertPairing> certPairingFromToken(std::string_view token) noexcept
{
    for (const auto p :
         {CertPairing::NoKey, CertPairing::Proven, CertPairing::CardDeclared, CertPairing::KeyMismatch}) {
        if (certPairingToken(p) == token) {
            return p;
        }
    }
    return std::nullopt;
}

/// @brief How a key is protected. Append-only.
///
/// `Unknown` is the conservative default: such a key is described and never
/// used.
/// @since 5.0
enum class KeyProtectionKind : std::uint8_t { Unknown, None, Pin };

/// @brief The wire token for @p protection.
[[nodiscard]] constexpr std::string_view keyProtectionToken(KeyProtectionKind protection) noexcept
{
    switch (protection) {
    case KeyProtectionKind::Unknown:
        return "unknown";
    case KeyProtectionKind::None:
        return "none";
    case KeyProtectionKind::Pin:
        return "pin";
    }
    return "unknown";
}

/// @brief The protection a wire token names; nullopt for a token this build
///        does not know. A decoder reads that as `Unknown`.
[[nodiscard]] constexpr std::optional<KeyProtectionKind> keyProtectionFromToken(std::string_view token) noexcept
{
    for (const auto p : {KeyProtectionKind::Unknown, KeyProtectionKind::None, KeyProtectionKind::Pin}) {
        if (keyProtectionToken(p) == token) {
            return p;
        }
    }
    return std::nullopt;
}

} // namespace LibreSCRS::Agent
