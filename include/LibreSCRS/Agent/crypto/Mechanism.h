// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <variant>
#include <vector>

namespace LibreSCRS::Agent {

// The crypto mechanism a private-key op requests: a new primitive is a new
// enumerator plus, where it needs one, a parameter arm -- never a
// seam-signature widening. RsaPkcs1Sign, Sha256RsaPkcs1Sign, EcdsaSign,
// RsaPkcs1Decrypt and the three RsaPss*Sign take MechParamsEmpty; EcdhDerive
// takes MechParamsEcdh (kdf == kEcdhKdfNull only). The agent runs exactly the mechanism a request
// names and checks it against the key before any PIN prompt.
enum class Mechanism : std::uint8_t {
    // All lease-gated (PIN-as-consent).
    RsaPkcs1Sign,    ///< CKM_RSA_PKCS: the caller's complete block.
    EcdsaSign,       ///< CKM_ECDSA: the digest, 32/48/64 bytes.
    RsaPkcs1Decrypt, ///< CKM_RSA_PKCS decrypt.
    EcdhDerive,      ///< CKM_ECDH1_DERIVE, CKD_NULL.
    /// @brief The RAW message, signed over its SHA-256 hash, which the plugin
    ///        or the card makes (CKM_SHA256_RSA_PKCS).
    Sha256RsaPkcs1Sign,
    /// @brief RSASSA-PSS over a SHA-256 digest the caller computed: the input
    ///        is that digest, exactly 32 bytes; MGF1 with SHA-256 and a salt
    ///        as long as the digest (CKM_RSA_PKCS_PSS with those parameters).
    RsaPssSha256Sign,
    /// @brief RSASSA-PSS over a SHA-384 digest the caller computed: the input
    ///        is that digest, exactly 48 bytes; MGF1 with SHA-384 and a salt
    ///        as long as the digest (CKM_RSA_PKCS_PSS with those parameters).
    RsaPssSha384Sign,
    /// @brief RSASSA-PSS over a SHA-512 digest the caller computed: the input
    ///        is that digest, exactly 64 bytes; MGF1 with SHA-512 and a salt
    ///        as long as the digest (CKM_RSA_PKCS_PSS with those parameters).
    RsaPssSha512Sign,
};

/// @brief The digest length, in bytes, an RSA-PSS signing mechanism takes as
///        its input and uses as its salt length; nullopt for any other
///        mechanism.
[[nodiscard]] constexpr std::optional<std::size_t> rsaPssDigestLength(Mechanism m) noexcept
{
    // Every mechanism is named and there is no default case: one appended to
    // the enum has to be placed here.
    switch (m) {
    case Mechanism::RsaPssSha256Sign:
        return 32;
    case Mechanism::RsaPssSha384Sign:
        return 48;
    case Mechanism::RsaPssSha512Sign:
        return 64;
    case Mechanism::RsaPkcs1Sign:
    case Mechanism::EcdsaSign:
    case Mechanism::RsaPkcs1Decrypt:
    case Mechanism::EcdhDerive:
    case Mechanism::Sha256RsaPkcs1Sign:
        return std::nullopt;
    }
    return std::nullopt;
}

struct MechParamsEmpty
{}; // RSA-PKCS sign/decrypt, SHA256-RSA-PKCS sign, ECDSA, RSA-PSS sign

/// @brief CKD_NULL: the raw shared secret Z, no key-derivation function. The
///        only MechParamsEcdh::kdf the agent runs.
inline constexpr std::uint32_t kEcdhKdfNull = 1;

struct MechParamsEcdh
{                                              // CKM_ECDH1_DERIVE
    std::vector<std::uint8_t> peerPublicPoint; // peer EC point, uncompressed 04||X||Y
    std::uint32_t kdf{0};                      // CKD_* selector; only kEcdhKdfNull is run
    std::vector<std::uint8_t> sharedData;      // KDF shared data; must be empty with CKD_NULL
};

// Closed-but-extensible: adding an arm is a reviewed API-version event, never a
// signature change.
using MechanismParams = std::variant<MechParamsEmpty, MechParamsEcdh>;

/// @brief A mechanism's spelling on the wires (socket `mech`, D-Bus `s mech`).
struct MechanismToken
{
    std::string_view token;
    Mechanism mechanism;
};

/// @brief `pk-sign-mech`, in the contract's order.
inline constexpr std::array<MechanismToken, 6> kSignMechanismTokens{{
    {"rsa-pkcs", Mechanism::RsaPkcs1Sign},
    {"sha256-rsa-pkcs", Mechanism::Sha256RsaPkcs1Sign},
    {"ecdsa", Mechanism::EcdsaSign},
    {"rsa-pss-sha256", Mechanism::RsaPssSha256Sign},
    {"rsa-pss-sha384", Mechanism::RsaPssSha384Sign},
    {"rsa-pss-sha512", Mechanism::RsaPssSha512Sign},
}};

/// @brief `pk-decrypt-mech`, in the contract's order.
inline constexpr std::array<MechanismToken, 1> kDecryptMechanismTokens{{
    {"rsa-pkcs", Mechanism::RsaPkcs1Decrypt},
}};

/// @brief The signing mechanism a wire token names; nullopt for any other token.
[[nodiscard]] constexpr std::optional<Mechanism> signMechanismFromToken(std::string_view token) noexcept
{
    for (const auto& t : kSignMechanismTokens) {
        if (t.token == token) {
            return t.mechanism;
        }
    }
    return std::nullopt;
}

/// @brief The decryption mechanism a wire token names; nullopt for any other token.
[[nodiscard]] constexpr std::optional<Mechanism> decryptMechanismFromToken(std::string_view token) noexcept
{
    for (const auto& t : kDecryptMechanismTokens) {
        if (t.token == token) {
            return t.mechanism;
        }
    }
    return std::nullopt;
}

/// @brief The wire token for @p m; empty for a mechanism that has none.
[[nodiscard]] constexpr std::string_view mechanismToken(Mechanism m) noexcept
{
    for (const auto& t : kSignMechanismTokens) {
        if (t.mechanism == m) {
            return t.token;
        }
    }
    for (const auto& t : kDecryptMechanismTokens) {
        if (t.mechanism == m) {
            return t.token;
        }
    }
    return {};
}

} // namespace LibreSCRS::Agent
