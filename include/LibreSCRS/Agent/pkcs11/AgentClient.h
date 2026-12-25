// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// AgentClient — the interface the PKCS#11 module talks to the per-user agent
// over, with no transport in it. It enumerates readers/cards, drives the
// per-card certificate read to learn the certificates + their keys' capabilities,
// and brokers the low-level primitives (CertDer / PublicKey / Login / Logout /
// SignRaw / Decrypt / Derive). A certificate is named by its certId; every
// call about a key names the key by its identity (CertEntry::keyIdentity), the
// one name a key has on every transport.
//
// Every type here is a value type — strings, spans, vectors, an outcome enum —
// so an implementation over a bus and one over a socket answer the same
// questions in the same words. Sign/decrypt I/O passes straight through and
// is NEVER logged; a decrypted block or a derived secret a call returns is the
// caller's to wipe. No crypto here, no Qt.

#pragma once

#include <LibreSCRS/Agent/KeyIdentity.h>
#include <LibreSCRS/Agent/KeyType.h>
#include <LibreSCRS/Agent/crypto/Mechanism.h>
#include <LibreSCRS/Agent/operations/PromptPolicy.h> // std-only: the agent's own prompt budget
#include <LibreSCRS/Agent/operations/RsaPublicKey.h> // std-only: the key value types
#include <LibreSCRS/Agent/pkcs11/ObjectModel.h>

#include <chrono>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace LibreSCRS::Pkcs11Agent {

/// @brief Outcome of an AgentClient call, in the module's own vocabulary.
///
/// Each transport owns the table that maps its refusals onto these; the names
/// on the wire are that transport's business and appear nowhere in this header.
/// What is fixed here is the other half: which CKR_* the C_* layer answers with.
/// @brief How long a module waits on the agent, in seconds -- the same on
///        every transport.
///
/// A human-paced call is a chain of PIN prompts plus the on-card operation
/// behind them, so the wait covers the agent's own budget for that chain
/// (kMaxSequentialPromptBudget) with room for the card; asserted below so a
/// longer chain in the agent cannot outrun the module that waits for it.
inline constexpr int kInteractiveTimeoutSecs = 900;
/// @brief What the agent is given for public data nobody has to be asked about.
inline constexpr int kPublicDataTimeoutSecs = 60;
/// @brief What it is given to say whether a login still holds: a loader asks
///        that before it signs, about once a second, and must not be held long
///        by an agent that does not answer.
inline constexpr int kLoginStateTimeoutSecs = 2;
static_assert(std::chrono::seconds{kInteractiveTimeoutSecs} >= LibreSCRS::Agent::Operations::kMaxSequentialPromptBudget,
              "the module must wait at least as long as the agent's longest prompt chain");

enum class Status : std::uint8_t {
    Ok,
    UserNotLoggedIn, ///< -> CKR_USER_NOT_LOGGED_IN
    NotAuthorized,   ///< the authority refused the caller -> CKR_FUNCTION_FAILED
    AuthFailed,      ///< the card rejected the PIN      -> CKR_PIN_INCORRECT
    Cancelled,       ///< the user cancelled the prompt  -> CKR_FUNCTION_CANCELED
    KeyNotFound,     ///< -> CKR_KEY_HANDLE_INVALID
    UnknownCard,     ///< no card on that reader         -> CKR_TOKEN_NOT_PRESENT
    NotSupported,    ///< -> CKR_FUNCTION_NOT_SUPPORTED
    RateLimited,     ///< -> CKR_FUNCTION_REJECTED
    Communication,   ///< -> CKR_DEVICE_ERROR
    DeviceRemoved,   ///< connection lost / no agent     -> CKR_DEVICE_REMOVED
    GeneralError,    ///< anything else                  -> CKR_GENERAL_ERROR
    InvalidInput,    ///< the input was refused before any PIN prompt (a wrong length, longer than
                     ///< the transport carries, a point off the key's curve) -> per call: CKR_DATA_LEN_RANGE (sign),
                     ///< CKR_ENCRYPTED_DATA_LEN_RANGE (decrypt), CKR_MECHANISM_PARAM_INVALID (derive)
};

/// @brief A login lease handle returned by login().
struct LoginResult
{
    Status status = Status::GeneralError;
    std::uint32_t idleTimeoutSecs = 0;
};

/// @brief A bytes-or-status result for sign / decrypt / derive / certDer.
struct BytesResult
{
    Status status = Status::GeneralError;
    std::vector<std::uint8_t> bytes;
};

/// @brief A certificate's public key, or why there is none: an RSA modulus +
///        exponent (unpadded big-endian, the CKA_* convention) or an EC point
///        on a NIST curve -- the same value the agent's broker serves -- from
///        which the module answers CKA_MODULUS / CKA_PUBLIC_EXPONENT or
///        CKA_EC_POINT without any crypto of its own. Never an error of
///        Status::Ok.
using PublicKeyResult = std::expected<LibreSCRS::Agent::Operations::CertPublicKey, Status>;

/// @brief What the module needs from the agent, independent of how it asks.
///
/// A transport supplies exactly one implementation of this and the host links
/// exactly one factory that produces it (see AgentClientFactory.h). There is no
/// registry and no global: the choice is made at link time, which is the only
/// place a loadable module can make it once and be unable to change it later.
class AgentClient
{
public:
    AgentClient() = default;
    virtual ~AgentClient() = default;

    AgentClient(const AgentClient&) = delete;
    AgentClient& operator=(const AgentClient&) = delete;
    AgentClient(AgentClient&&) = delete;
    AgentClient& operator=(AgentClient&&) = delete;

    /// @brief True once a transport connection exists (the agent may still be
    ///        off). A false answer is not fatal: every call below then returns
    ///        Status::DeviceRemoved.
    [[nodiscard]] virtual bool connected() const noexcept = 0;

    /// @brief Enumerate readers/cards + each card's certificates into a snapshot.
    ///        Presence changes must surface on the next C_GetSlotList, so an
    ///        implementation either watches for them or re-reads here.
    [[nodiscard]] virtual AgentSnapshot snapshot() = 0;

    /// @brief Public cert DER for (reader, certId). No consent, no lease.
    [[nodiscard]] virtual BytesResult certDer(const std::string& reader, const std::string& certId) = 0;

    /// @brief The public key of @p key on the card in @p reader, of the family
    ///        the snapshot reported for it. Public data (no consent, no lease).
    ///        A key of another family than @p keyType answers NotSupported.
    [[nodiscard]] virtual PublicKeyResult publicKey(const std::string& reader,
                                                    const LibreSCRS::Agent::KeyIdentityBytes& key,
                                                    LibreSCRS::Agent::KeyType keyType) = 0;

    /// @brief Establish/refresh the login lease (raises the agent prompter).
    ///        The lease is (caller, card)-scoped (C_Login is per-token), so no
    ///        key is passed.
    [[nodiscard]] virtual LoginResult login(const std::string& reader) = 0;

    /// @brief Drop the lease for (caller, card). Idempotent.
    virtual Status logout(const std::string& reader) = 0;

    /// @brief Whether the lease for (caller, card in @p reader) still holds,
    ///        asked without extending it.
    /// @return Empty when the agent cannot be asked without waiting (another
    ///         call owns the transport), does not offer the question, or did
    ///         not answer: the caller keeps what it knew.
    [[nodiscard]] virtual std::optional<bool> loginActive(const std::string& reader) = 0;

    /// @brief Raw signature with exactly @p mechanism: RsaPkcs1Sign (a complete
    ///        PKCS#1 v1.5 block), Sha256RsaPkcs1Sign (the raw message, hashed by
    ///        the agent or the card), EcdsaSign (the digest; answered r||s) or
    ///        one of the three RsaPss*Sign (the digest of that mechanism's hash).
    [[nodiscard]] virtual BytesResult signRaw(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                              LibreSCRS::Agent::Mechanism mechanism,
                                              std::span<const std::uint8_t> input) = 0;

    /// @brief Raw RSA PKCS#1 v1.5 decrypt of @p ciphertext with @p key.
    [[nodiscard]] virtual BytesResult decrypt(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                              std::span<const std::uint8_t> ciphertext) = 0;

    /// @brief ECDH with the card's key against @p peerPoint (uncompressed
    ///        04||X||Y), CKD_NULL: the raw secret Z. Lease-gated like a
    ///        signature. Z is a secret -- the caller wipes BytesResult::bytes.
    [[nodiscard]] virtual BytesResult derive(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                             std::span<const std::uint8_t> peerPoint) = 0;

    /// @brief Let go of this process's copy of the transport descriptor the
    ///        object was forked with.
    ///
    /// Called only in a forked child, once, before anything else touches the
    /// module there. The object belongs to the parent and is never used or
    /// destroyed in the child; left alone, its descriptor would keep the
    /// parent's connection open at the agent for as long as the child lives,
    /// and with it the parent's login after the parent itself has let go.
    ///
    /// It closes the descriptor and does nothing else: no lock (a thread that
    /// exists only in the parent may hold any of them), no free, no I/O on the
    /// connection. It must be async-signal-safe. A transport without a
    /// connection of its own implements it empty.
    virtual void closeInheritedTransport() noexcept = 0;
};

} // namespace LibreSCRS::Pkcs11Agent
