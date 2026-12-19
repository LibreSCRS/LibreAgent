// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/KeyIdentity.h>
#include <LibreSCRS/Agent/KeyType.h>
#include <LibreSCRS/Agent/value/CertSnapshot.h>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace LibreSCRS::Agent {

/// @brief One key the card describes, as the agent lists it next to the
///        certificates -- whether or not a certificate offers it.
///
/// LM-free, like CertSnapshot: the hosts marshal it onto both wires
/// (cert-list `keys`, Certificates1). Field for field the wire's key-info;
/// src/wire/WireParityChecks.cpp holds the two in lockstep.
/// @since 5.0
struct KeyRecord
{
    /// SHA-256 of the key's canonical SubjectPublicKeyInfo.
    KeyIdentityBytes keyIdentity{};
    /// The card's label; display only.
    std::string label;
    KeyType keyType{KeyType::Other};
    std::uint32_t keyBits{0};
    bool canSign{false};
    bool canDecipher{false};
    bool canDerive{false};
    bool canSignPss{false};
    bool alwaysAuthenticate{false};
    KeyProtectionKind protection{KeyProtectionKind::Unknown};
    /// The id of the PIN that protects the key; engaged iff protection is Pin.
    std::optional<std::string> pinId;
    /// The card reports the key is not yet usable (false is not proof).
    bool activationPending{false};
    /// The agent can activate the key and it is on offer.
    bool activatable{false};
    std::optional<std::string> activationGuidanceKey;
    std::optional<std::string> activationGuidanceFallback;
    /// The card's own iD of the key; never an identity.
    std::vector<std::uint8_t> cardId;
    [[nodiscard]] bool operator==(const KeyRecord&) const = default;
};

/// @brief What a certificate read lists: the certificates and the keys of the
///        card, each in the card's order.
/// @since 5.0
struct CertificateListing
{
    std::vector<CertSnapshot> certs;
    std::vector<KeyRecord> keys;
};

} // namespace LibreSCRS::Agent
