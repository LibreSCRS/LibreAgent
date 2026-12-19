// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "operations/LmRawCrypto.h"

#include <LibreSCRS/Agent/SecureZero.h>
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Agent/operations/LmSeams.h> // classifyCertKey
#include "operations/RawCryptoFlow.h"           // RawCryptoFlowDeps
#include "util/KeyIdentityPrefix.h"
#include <LibreSCRS/Agent/operations/RsaPublicKey.h> // ecPeerPointOnCertCurve

#include <LibreSCRS/Auth/AuthRequirement.h> // PreReadAuthMethod
#include <LibreSCRS/Certificate/ParsedCertificate.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>    // CanonicalPublicKey
#include <LibreSCRS/Plugin/PinDeposit.h> // ScopedPinDeposit
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/SignatureCheck.h>
#include <LibreSCRS/Secure/Buffer.h>
#include <LibreSCRS/Secure/String.h>

#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>

namespace LibreSCRS::Agent::Operations {

namespace {

RawCryptoResult err(RawCryptoStatus s)
{
    return RawCryptoResult{.status = s, .bytes = {}};
}

// LM raw-sign outcome -> hermetic status. PinIncorrect / PinBlocked come from
// the plugin presenting the PIN handed over for this operation (VERIFY and the
// key operation in one card transaction): AuthFailed, on which the host revokes the lease and the next operation
// asks again. Any other failure (PluginError) stays CardError. NotImplemented
// (the family that does not override doSign) maps to NotSupported so the host
// returns CKR_FUNCTION_NOT_SUPPORTED.
RawCryptoStatus mapSignOutcome(LibreSCRS::Plugin::SignResultOutcome o) noexcept
{
    using O = LibreSCRS::Plugin::SignResultOutcome;
    switch (o) {
    case O::Ok:
        return RawCryptoStatus::Ok;
    case O::NotImplemented:
        return RawCryptoStatus::NotSupported;
    case O::PinIncorrect:
    case O::PinBlocked:
        return RawCryptoStatus::AuthFailed;
    case O::KeyMismatch:
        // The plugin withheld a signature that does not verify with the key
        // it was asked for: a fault of the card or the plugin, not of the PIN,
        // and not a channel to recover.
        return RawCryptoStatus::KeyMismatch;
    case O::Cancelled:
    case O::PluginError:
    case O::Unspecified:
        return RawCryptoStatus::CardError;
    }
    return RawCryptoStatus::CardError;
}

RawCryptoStatus mapDecipherOutcome(LibreSCRS::Plugin::DecipherResultOutcome o) noexcept
{
    using O = LibreSCRS::Plugin::DecipherResultOutcome;
    switch (o) {
    case O::Ok:
        return RawCryptoStatus::Ok;
    case O::NotImplemented:
        return RawCryptoStatus::NotSupported;
    case O::PinIncorrect:
    case O::PinBlocked:
        // Same answer as the sign path: the card refused this operation's PIN.
        return RawCryptoStatus::AuthFailed;
    case O::Cancelled:
    case O::PluginError:
    case O::Unspecified:
        return RawCryptoStatus::CardError;
    }
    return RawCryptoStatus::CardError;
}

// Erases the value deposited with @p plugin for the PIN @p pin on @p session.
// An empty value erases that one deposit and nothing else, so deposits for
// other PINs and the channel's credentials (the CAN that re-opens secure
// messaging) stay. depositPin contains what its implementation throws and
// answers false; this must not throw either, and losing the erase is logged,
// never fatal.
void erasePinFrom(LibreSCRS::Plugin::CardPlugin& plugin, LibreSCRS::SmartCard::CardSession& session,
                  const LibreSCRS::Plugin::PinId& pin) noexcept
{
    bool erased = false;
    try {
        erased = plugin.depositPin(session, pin, LibreSCRS::Secure::String{});
    } catch (...) {
        erased = false;
    }
    if (!erased) {
        try {
            log::warn("rawcrypto: could not erase the deposited PIN from the plugin");
        } catch (...) {
            // Nothing left to report through; the session is torn down with the card.
        }
    }
}

// A key the card protects, or may protect, with a PIN its record does not
// name. There is no PIN to ask for or to present, so the key is not used at
// all: run without one, it would work on whatever the held session happens to
// be verified for.
[[nodiscard]] bool pinIsNotNamed(const LibreSCRS::Plugin::KeyData& key) noexcept
{
    return key.protection != LibreSCRS::Plugin::KeyProtection::None && !key.pin;
}

// One raw operation under the PIN rule of a raw operation. A @p pin given for
// it is deposited under @p keyPin -- the PIN the key's record names -- for the
// operation's one card transaction (ScopedPinDeposit, erased unless kept for
// the lease); without one, the plugin presents the PIN an earlier operation
// left for the lease. Either way that PIN stays only after an ordinary key's
// success: any other outcome erases it, so a card that refused it never sees
// it again. A plugin that does not take the deposit ends the operation as a
// device error before the key is used: it never runs without the PIN it was
// given. A key the card runs without a PIN has nothing deposited and nothing
// erased. A key whose PIN is not named (pinIsNotNamed) is refused as not
// found, before a PIN is taken or the plugin is called. A plugin's own throw already arrives
// as a failed outcome (CardPlugin contains it); what can still throw out of
// @p operation is this side's work around the call -- the result copy, a log
// line -- and that erases the PIN too before it propagates. An empty @p pin
// would itself erase the deposit and let the card run the operation on
// whatever the held session is already verified for: refused as a failed PIN,
// before the key is used.
template <typename Operation>
RawCryptoResult underTheOperationsPin(LibreSCRS::Plugin::CardPlugin& plugin, LibreSCRS::SmartCard::CardSession& session,
                                      const LibreSCRS::Plugin::KeyData& key, const LibreSCRS::Secure::String* pin,
                                      bool perOperation, Operation&& operation)
{
    if (pinIsNotNamed(key)) {
        return err(RawCryptoStatus::KeyNotFound);
    }
    const std::optional<LibreSCRS::Plugin::PinId>& keyPin = key.pin;
    const auto eraseKept = [&]() noexcept {
        if (keyPin) {
            erasePinFrom(plugin, session, *keyPin);
        }
    };
    if (pin != nullptr && pin->empty()) {
        eraseKept();
        return err(RawCryptoStatus::AuthFailed);
    }
    std::optional<LibreSCRS::Plugin::ScopedPinDeposit> deposit;
    if (pin != nullptr && keyPin) {
        try {
            deposit.emplace(plugin, session, *keyPin, *pin); // erases itself when the plugin does not take it
        } catch (const std::runtime_error&) {
            log::warn("rawcrypto: the plugin did not take the PIN deposit; the key was not used");
            return err(RawCryptoStatus::CardError);
        }
    }
    try {
        RawCryptoResult out = std::forward<Operation>(operation)();
        if (!perOperation && out.status == RawCryptoStatus::Ok) {
            if (deposit) {
                deposit->keepForLease();
            }
        } else if (!deposit) {
            eraseKept();
        }
        return out;
    } catch (...) {
        if (!deposit) {
            eraseKept();
        }
        throw;
    }
}

// Whether @p signature is the signature of the key the request named
// (@p named), over @p input by @p mechanism -- the same mechanism and input the
// plugin was given. Two checks, in this order: the key record's public key has
// the identity the request named, so the check is tied to what the caller
// asked for and not to the plugin's or the certificate's bookkeeping; then the
// signature verifies under that public key.
[[nodiscard]] bool isTheNamedKeysSignature(const LibreSCRS::Plugin::KeyId& named, const ResolvedKey& key,
                                           LibreSCRS::Plugin::SignMechanism mechanism,
                                           std::span<const std::uint8_t> input, std::span<const std::uint8_t> signature)
{
    const auto publicKey = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(key.record.publicKey);
    if (!publicKey || publicKey->id != named) {
        return false;
    }
    return LibreSCRS::Plugin::signatureVerifies(publicKey->spki, mechanism, input, signature);
}

// The resolved plugin, for its per-session PIN deposit. depositPin is
// non-const, but the candidate routing holds plugins as
// shared_ptr<const CardPlugin> because the crypto NVIs (sign / decipher) are
// const. Depositing a per-session credential is a *logically const* mutation:
// the plugins keep it in session-keyed, mutex-guarded storage and the loaded
// plugin object is not truly const, so this const_cast is well-defined.
LibreSCRS::Plugin::CardPlugin& depositPlugin(const ResolvedKey& selection)
{
    return const_cast<LibreSCRS::Plugin::CardPlugin&>(*selection.plugin);
}

} // namespace

void bindLmRawCrypto(RawCryptoFlowDeps& deps)
{
    deps.preflight = preflight;
    deps.signOp = [named = deps.key](const ResolvedKey& key, Mechanism mechanism, std::span<const std::uint8_t> input,
                                     const LibreSCRS::Secure::String* pin, LibreSCRS::SmartCard::CardSession& session,
                                     LibreSCRS::CancelToken token) {
        return signRaw(named, key, mechanism, input, pin, session, token);
    };
    deps.decryptOp = decryptRaw;
    deps.deriveOp = deriveRaw;
}

void eraseDepositedPin(const CandidateList& candidates, LibreSCRS::SmartCard::CardSession& session,
                       const LibreSCRS::Plugin::PinId& pin) noexcept
{
    for (const auto& candidate : candidates) {
        if (candidate) {
            // const_cast: see depositPlugin.
            erasePinFrom(const_cast<LibreSCRS::Plugin::CardPlugin&>(*candidate), session, pin);
        }
    }
}

bool certKeyUsagePermitsDecrypt(std::span<const std::uint8_t> der)
{
    auto parsed = LibreSCRS::Certificate::ParsedCertificate::fromDer(der);
    if (!parsed) {
        return true; // unparseable -> defer to the card
    }
    const auto ku = parsed->keyUsage();
    if (!ku) {
        return true; // no keyUsage extension -> permissive
    }
    using KU = LibreSCRS::Certificate::KeyUsageBit;
    for (const auto bit : *ku) {
        if (bit == KU::KeyEncipherment || bit == KU::DataEncipherment) {
            return true;
        }
    }
    return false;
}

std::optional<LibreSCRS::Plugin::SignMechanism> ecdsaMechanismForDigest(std::size_t digestLength) noexcept
{
    using M = LibreSCRS::Plugin::SignMechanism;
    switch (digestLength) {
    case 32:
        return M::ECDSA_SHA256;
    case 48:
        return M::ECDSA_SHA384;
    case 64:
        return M::ECDSA_SHA512;
    default:
        return std::nullopt;
    }
}

RawCryptoStatus preflight(const ResolvedKey& resolved, Mechanism mechanism, std::span<const std::uint8_t> input,
                          LibreSCRS::SmartCard::CardSession& session)
{
    const auto refuse = [](RawCryptoStatus s) { return s; };
    // The key is the one the flow resolved off the card present NOW, with the
    // plugin that runs the operation; nothing is chosen here.
    if (!resolved.plugin || !resolved.certificate.key.has_value()) {
        return refuse(RawCryptoStatus::KeyNotFound);
    }
    // Here, so that no PIN and no consent is asked for a key that cannot be used.
    if (pinIsNotNamed(resolved.record)) {
        return refuse(RawCryptoStatus::KeyNotFound);
    }
    auto parsed = LibreSCRS::Certificate::ParsedCertificate::fromDer(resolved.certificate.derBytes);
    const CertKeyClass key = parsed ? classifyCertKey(*parsed) : CertKeyClass{};
    const std::size_t k = (key.bits + 7) / 8; // RSA modulus bytes; EC field bytes
    switch (mechanism) {
    case Mechanism::RsaPkcs1Sign:
        // PKCS#1 v1.5 type 01 padding needs at least 11 bytes of the modulus.
        if (key.type != KeyType::Rsa || input.empty() || input.size() + 11 > k) {
            return refuse(RawCryptoStatus::InvalidInput);
        }
        // A PACE card's RSA key hashes the message on the card and takes no
        // caller-built block; the PKCS#11 module offers it the hash-on-card
        // mechanism only. Refused here, before the PIN, for every client.
        if (resolved.plugin->preReadAuth(session) == LibreSCRS::Auth::PreReadAuthMethod::Can) {
            return refuse(RawCryptoStatus::InvalidInput);
        }
        break;
    case Mechanism::Sha256RsaPkcs1Sign:
        // The raw message; the frame bound caps it from above. Only a PACE
        // card's RSA key hashes it on the card; any other takes a caller-built
        // block and is never handed a message to hash.
        if (key.type != KeyType::Rsa || input.empty() ||
            resolved.plugin->preReadAuth(session) != LibreSCRS::Auth::PreReadAuthMethod::Can) {
            return refuse(RawCryptoStatus::InvalidInput);
        }
        break;
    case Mechanism::EcdsaSign:
        if (key.type != KeyType::Ec || !ecdsaMechanismForDigest(input.size())) {
            return refuse(RawCryptoStatus::InvalidInput);
        }
        break;
    case Mechanism::RsaPssSha256Sign:
    case Mechanism::RsaPssSha384Sign:
    case Mechanism::RsaPssSha512Sign: {
        // The caller's digest, whole: the plugin pads it and the card signs the
        // block. Only an RSA key whose plugin says it does that -- a card that
        // hashes the message itself never does, so it needs no rule of its own
        // here -- and only a modulus that holds digest + salt + 2 bytes.
        const auto digestLength = rsaPssDigestLength(mechanism);
        if (!digestLength || key.type != KeyType::Rsa || !resolved.record.canSignPss || input.size() != *digestLength ||
            k < 2 * *digestLength + 2) {
            return refuse(RawCryptoStatus::InvalidInput);
        }
        break;
    }
    case Mechanism::RsaPkcs1Decrypt:
        if (key.type != KeyType::Rsa) {
            return refuse(RawCryptoStatus::InvalidInput);
        }
        // For PKS the signature key (no keyEncipherment) is decrypt-incapable and
        // the card hard-fails NOT_ALLOWED; refused before consent, so a refused
        // decryption never asks for a PIN.
        if (!certKeyUsagePermitsDecrypt(resolved.certificate.derBytes)) {
            log::warn("rawcrypto: a decryption with a key whose certificate keyUsage forbids it");
            return refuse(RawCryptoStatus::NotSupported);
        }
        if (input.size() != k) {
            return refuse(RawCryptoStatus::InvalidInput);
        }
        break;
    case Mechanism::EcdhDerive:
        // A key agreement needs an EC key the plugin will derive with, and the
        // peer's uncompressed point on that key's curve. Checked here because
        // the plugin cannot name the curve (its field length does not), and a
        // malformed point under PACE secure messaging ends the session.
        if (key.type != KeyType::Ec || !resolved.record.canDerive) {
            return refuse(RawCryptoStatus::InvalidInput);
        }
        if (input.size() != 1 + 2 * k || input.front() != 0x04 ||
            !ecPeerPointOnCertCurve(resolved.certificate.derBytes, input)) {
            return refuse(RawCryptoStatus::InvalidInput);
        }
        break;
    default:
        return refuse(RawCryptoStatus::NotSupported);
    }
    return RawCryptoStatus::Ok;
}

RawCryptoResult signRaw(const LibreSCRS::Plugin::KeyId& named, const ResolvedKey& key, Mechanism mechanism,
                        std::span<const std::uint8_t> input, const LibreSCRS::Secure::String* pin,
                        LibreSCRS::SmartCard::CardSession& session, LibreSCRS::CancelToken token)
{
    if (!key.plugin || pinIsNotNamed(key.record)) {
        return err(RawCryptoStatus::KeyNotFound);
    }
    using SM = LibreSCRS::Plugin::SignMechanism;
    std::optional<SM> pluginMechanism;
    switch (mechanism) {
    case Mechanism::RsaPkcs1Sign:
        pluginMechanism = SM::RSA_PKCS;
        break;
    case Mechanism::Sha256RsaPkcs1Sign:
        pluginMechanism = SM::RSA_SHA256;
        break;
    case Mechanism::EcdsaSign:
        pluginMechanism = ecdsaMechanismForDigest(input.size());
        break;
    case Mechanism::RsaPssSha256Sign:
        pluginMechanism = SM::RSA_PSS_SHA256;
        break;
    case Mechanism::RsaPssSha384Sign:
        pluginMechanism = SM::RSA_PSS_SHA384;
        break;
    case Mechanism::RsaPssSha512Sign:
        pluginMechanism = SM::RSA_PSS_SHA512;
        break;
    default:
        break;
    }
    if (!pluginMechanism) {
        return err(RawCryptoStatus::InvalidInput); // the preflight refuses these first
    }
    // Consent per operation is the card's rule, read from the card in the
    // reader now. Without a PIN for THIS operation such a key is not touched.
    const bool perOperation = key.record.alwaysAuthenticate;
    if (perOperation && pin == nullptr) {
        return RawCryptoResult{.status = RawCryptoStatus::ConsentRequired, .bytes = {}, .alwaysAuthenticate = true};
    }
    // A PIN goes to the plugin, which verifies it and uses the key in one card
    // transaction; how long it stays there is underTheOperationsPin's rule.
    return underTheOperationsPin(depositPlugin(key), session, key.record, pin, perOperation, [&] {
        auto sr = key.plugin->sign(session, key.record.id, input, *pluginMechanism, token);
        RawCryptoResult out;
        out.status = mapSignOutcome(sr.outcome);
        out.alwaysAuthenticate = perOperation;
        // Checked here, inside the operation: a signature that fails the check
        // also erases the PIN deposited for it.
        if (out.status == RawCryptoStatus::Ok &&
            !isTheNamedKeysSignature(named, key, *pluginMechanism, input, sr.signature)) {
            out.status = RawCryptoStatus::KeyMismatch;
        }
        if (out.status == RawCryptoStatus::Ok) {
            out.bytes = std::move(sr.signature);
        } else if (out.status == RawCryptoStatus::KeyMismatch) {
            LibreSCRS::Agent::secureZero(sr.signature);
            sr.signature.clear();
            log::errorf("rawcrypto: the signature is not one of key {}; it is not returned",
                        keyIdentityPrefix(named.bytes));
        } else if (out.status == RawCryptoStatus::NotSupported) {
            log::warn("rawcrypto: the resolving plugin does not implement the requested sign mechanism");
        }
        return out;
    });
}

namespace {

// The body decryptRaw and deriveRaw share: one CardPlugin::decipher with
// @p pluginMechanism under the consent rule and PIN lifetime of signRaw, the
// result copied out through a cleansing buffer and the plugin's copy wiped on
// every outcome (a plaintext and a derived secret alike). The caller has
// checked that the request's mechanism is the one @p pluginMechanism runs.
RawCryptoResult decipherWithKey(const ResolvedKey& key, LibreSCRS::Plugin::DecipherMechanism pluginMechanism,
                                std::span<const std::uint8_t> input, const LibreSCRS::Secure::String* pin,
                                LibreSCRS::SmartCard::CardSession& session, LibreSCRS::CancelToken token,
                                const char* notSupportedWarning)
{
    // Before the consent rule: a key that cannot be used asks for no consent.
    if (pinIsNotNamed(key.record)) {
        return err(RawCryptoStatus::KeyNotFound);
    }
    // The card's per-operation consent rule, as in signRaw.
    const bool perOperation = key.record.alwaysAuthenticate;
    if (perOperation && pin == nullptr) {
        return RawCryptoResult{.status = RawCryptoStatus::ConsentRequired, .bytes = {}, .alwaysAuthenticate = true};
    }
    // The PIN for this operation goes to the plugin and lives as in signRaw:
    // VERIFY and the decipher in one card transaction.
    return underTheOperationsPin(depositPlugin(key), session, key.record, pin, perOperation, [&] {
        auto dr = key.plugin->decipher(session, key.record.id, input, pluginMechanism, token);
        RawCryptoResult out;
        out.status = mapDecipherOutcome(dr.outcome);
        out.alwaysAuthenticate = perOperation;
        if (out.status == RawCryptoStatus::Ok) {
            // SENSITIVE: copied out through a cleansing Secure::Buffer, so no
            // intermediate copy lingers; the returned vector is the host's to
            // wipe once it has handed the bytes on (Pkcs11Broker does).
            const LibreSCRS::Secure::Buffer recovered{std::span<const std::uint8_t>{dr.plaintext}};
            out.bytes.assign(recovered.data(), recovered.data() + recovered.size());
        } else if (out.status == RawCryptoStatus::NotSupported) {
            log::warn(notSupportedWarning);
        }
        LibreSCRS::Agent::secureZero(dr.plaintext);
        return out;
    });
}

} // namespace

RawCryptoResult decryptRaw(const ResolvedKey& key, Mechanism mechanism, std::span<const std::uint8_t> ciphertext,
                           const LibreSCRS::Secure::String* pin, LibreSCRS::SmartCard::CardSession& session,
                           LibreSCRS::CancelToken token)
{
    if (!key.plugin || !key.certificate.key.has_value()) {
        return err(RawCryptoStatus::KeyNotFound);
    }
    if (mechanism != Mechanism::RsaPkcs1Decrypt) {
        return err(RawCryptoStatus::InvalidInput);
    }
    // NotSupported is the pkcs15/NAM family (no doDecipher override), surfaced
    // so the host returns CKR_FUNCTION_NOT_SUPPORTED rather than a silent
    // failure. See the header's PER-FAMILY ROUTING note.
    return decipherWithKey(key, LibreSCRS::Plugin::DecipherMechanism::RSA_PKCS1_V15, ciphertext, pin, session, token,
                           "rawcrypto: decryptRaw resolved to a plugin without a raw-decipher primitive "
                           "(pkcs15/NAM family)");
}

RawCryptoResult deriveRaw(const ResolvedKey& key, Mechanism mechanism, std::span<const std::uint8_t> peerPoint,
                          const LibreSCRS::Secure::String* pin, LibreSCRS::SmartCard::CardSession& session,
                          LibreSCRS::CancelToken token)
{
    if (!key.plugin || !key.certificate.key.has_value()) {
        return err(RawCryptoStatus::KeyNotFound);
    }
    if (mechanism != Mechanism::EcdhDerive) {
        return err(RawCryptoStatus::InvalidInput); // the preflight refuses these first
    }
    auto out = decipherWithKey(key, LibreSCRS::Plugin::DecipherMechanism::ECDH_RAW, peerPoint, pin, session, token,
                               "rawcrypto: deriveRaw resolved to a plugin without ECDH for this key");
    // The secret is ceil(bits/8) bytes of the key's curve -- what the wire
    // promises every client. A plugin answer of another length is not passed on.
    if (out.status == RawCryptoStatus::Ok) {
        const auto parsed = LibreSCRS::Certificate::ParsedCertificate::fromDer(key.certificate.derBytes);
        const CertKeyClass curve = parsed ? classifyCertKey(*parsed) : CertKeyClass{};
        if (curve.type != KeyType::Ec || out.bytes.size() != (curve.bits + 7) / 8) {
            LibreSCRS::Agent::secureZero(out.bytes);
            out.bytes.clear();
            out.status = RawCryptoStatus::CardError;
            log::warn("rawcrypto: the plugin answered a key agreement with a secret of the wrong length");
        }
    }
    return out;
}

} // namespace LibreSCRS::Agent::Operations
