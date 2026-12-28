// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
// A card with a script, and card plugins that read it.
//
// ScriptedCard is the card: PINs with values, tries and uses that are spent,
// keys with real key material, certificates, and one log of every plugin call
// made against it. ScriptedCardPlugin is a plugin's view of that card; two
// plugins over one card see the same counters, and each publishes what its
// script lets it read.
//
// The answers follow what LibreMiddleware documents for CardPlugin, entry by
// entry: which refusal comes before a value is presented, what spends a try,
// what a count in the result refers to. A flow test built on this is only as
// true as that correspondence, so ScriptedCardPluginTest holds it.
//
// The log carries the entry, the PIN or key it named and the LENGTH of each
// value it was given. It has no field a value could be stored in.

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/ReadResult.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace LibreSCRS::Agent::Operations {

// --- key material -------------------------------------------------------------

enum class TestKeyAlgorithm : std::uint8_t { EcP256, Rsa2048 };

struct TestKey
{
    std::shared_ptr<EVP_PKEY> pkey;
    TestKeyAlgorithm algorithm = TestKeyAlgorithm::EcP256;
};

namespace ScriptedCardDetail {

inline TestKey generateKey(TestKeyAlgorithm algorithm)
{
    EVP_PKEY* raw = algorithm == TestKeyAlgorithm::EcP256
                        ? EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")
                        : EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(2048));
    if (raw == nullptr) {
        throw std::runtime_error{"scripted card: key generation failed"};
    }
    return TestKey{std::shared_ptr<EVP_PKEY>{raw, &EVP_PKEY_free}, algorithm};
}

inline const EVP_MD* digestOf(LibreSCRS::Plugin::SignMechanism mechanism)
{
    using M = LibreSCRS::Plugin::SignMechanism;
    switch (mechanism) {
    case M::RSA_SHA1:
        return EVP_sha1();
    case M::RSA_SHA256:
    case M::RSA_PSS_SHA256:
        return EVP_sha256();
    case M::RSA_SHA384:
    case M::RSA_PSS_SHA384:
        return EVP_sha384();
    case M::RSA_SHA512:
    case M::RSA_PSS_SHA512:
        return EVP_sha512();
    default:
        return nullptr;
    }
}

struct PkeyCtxFree
{
    void operator()(EVP_PKEY_CTX* p) const noexcept
    {
        EVP_PKEY_CTX_free(p);
    }
};
using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxFree>;

inline std::optional<std::vector<std::uint8_t>> rawSign(EVP_PKEY_CTX* ctx, std::span<const std::uint8_t> input)
{
    std::size_t length = 0;
    if (EVP_PKEY_sign(ctx, nullptr, &length, input.data(), input.size()) <= 0) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> out(length);
    if (EVP_PKEY_sign(ctx, out.data(), &length, input.data(), input.size()) <= 0) {
        return std::nullopt;
    }
    out.resize(length);
    return out;
}

// Whether the key signs with the mechanism an input of that length: what a
// plugin settles before it presents a PIN.
inline bool takesForSigning(const TestKey& key, LibreSCRS::Plugin::SignMechanism mechanism, std::size_t inputLength)
{
    using M = LibreSCRS::Plugin::SignMechanism;
    const bool ecdsa = mechanism == M::ECDSA_SHA256 || mechanism == M::ECDSA_SHA384 || mechanism == M::ECDSA_SHA512;
    if (key.algorithm == TestKeyAlgorithm::EcP256) {
        return ecdsa && (inputLength == 32 || inputLength == 48 || inputLength == 64);
    }
    if (ecdsa) {
        return false;
    }
    if (mechanism == M::RSA_PKCS) {
        return inputLength + 11 <= 256; // a block has to fit the modulus with its padding
    }
    const EVP_MD* md = digestOf(mechanism);
    if (md == nullptr) {
        return false;
    }
    const bool pss = mechanism == M::RSA_PSS_SHA256 || mechanism == M::RSA_PSS_SHA384 || mechanism == M::RSA_PSS_SHA512;
    return !pss || inputLength == static_cast<std::size_t>(EVP_MD_get_size(md));
}

// The signature in the form CardPlugin::sign returns for the mechanism:
// ECDSA as raw r || s, RSA as one block of the modulus length. nullopt for a
// mechanism of the other key family or an input the mechanism does not take.
inline std::optional<std::vector<std::uint8_t>> signWith(const TestKey& key, LibreSCRS::Plugin::SignMechanism mechanism,
                                                         std::span<const std::uint8_t> data)
{
    using M = LibreSCRS::Plugin::SignMechanism;
    PkeyCtx ctx{EVP_PKEY_CTX_new(key.pkey.get(), nullptr)};
    if (!ctx || EVP_PKEY_sign_init(ctx.get()) <= 0) {
        return std::nullopt;
    }
    if (key.algorithm == TestKeyAlgorithm::EcP256) {
        if (mechanism != M::ECDSA_SHA256 && mechanism != M::ECDSA_SHA384 && mechanism != M::ECDSA_SHA512) {
            return std::nullopt;
        }
        if (data.size() != 32 && data.size() != 48 && data.size() != 64) {
            return std::nullopt;
        }
        constexpr std::size_t kFieldBytes = 32;
        auto der = rawSign(ctx.get(), data.first(kFieldBytes)); // a longer hash counts by its leftmost bytes
        if (!der) {
            return std::nullopt;
        }
        const unsigned char* cursor = der->data();
        ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &cursor, static_cast<long>(der->size()));
        if (sig == nullptr) {
            return std::nullopt;
        }
        std::vector<std::uint8_t> out(2 * kFieldBytes);
        const bool ok =
            BN_bn2binpad(ECDSA_SIG_get0_r(sig), out.data(), static_cast<int>(kFieldBytes)) > 0 &&
            BN_bn2binpad(ECDSA_SIG_get0_s(sig), out.data() + kFieldBytes, static_cast<int>(kFieldBytes)) > 0;
        ECDSA_SIG_free(sig);
        return ok ? std::optional{std::move(out)} : std::nullopt;
    }

    if (mechanism == M::RSA_PKCS) { // the caller's DigestInfo, padded and signed as it is
        if (EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PADDING) <= 0) {
            return std::nullopt;
        }
        return rawSign(ctx.get(), data);
    }
    const EVP_MD* md = digestOf(mechanism);
    if (md == nullptr) {
        return std::nullopt;
    }
    const bool pss = mechanism == M::RSA_PSS_SHA256 || mechanism == M::RSA_PSS_SHA384 || mechanism == M::RSA_PSS_SHA512;
    if (pss) {
        if (data.size() != static_cast<std::size_t>(EVP_MD_get_size(md)) ||
            EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PSS_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_signature_md(ctx.get(), md) <= 0 || EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), md) <= 0 ||
            EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx.get(), RSA_PSS_SALTLEN_DIGEST) <= 0) {
            return std::nullopt;
        }
        return rawSign(ctx.get(), data);
    }
    // RSA_SHA*: the raw message; hash it, then PKCS#1 v1.5 over the DigestInfo.
    std::vector<std::uint8_t> digest(static_cast<std::size_t>(EVP_MD_get_size(md)));
    unsigned int digestLength = 0;
    if (EVP_Digest(data.data(), data.size(), digest.data(), &digestLength, md, nullptr) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_signature_md(ctx.get(), md) <= 0) {
        return std::nullopt;
    }
    return rawSign(ctx.get(), digest);
}

// RSA decryption with the padding stripped, or the shared secret of an EC key
// agreement with the uncompressed point of the other party.
inline std::optional<std::vector<std::uint8_t>>
decipherWith(const TestKey& key, LibreSCRS::Plugin::DecipherMechanism mechanism, std::span<const std::uint8_t> input)
{
    using M = LibreSCRS::Plugin::DecipherMechanism;
    PkeyCtx ctx{EVP_PKEY_CTX_new(key.pkey.get(), nullptr)};
    if (!ctx) {
        return std::nullopt;
    }
    std::size_t length = 0;
    if (mechanism == M::RSA_PKCS1_V15) {
        if (key.algorithm != TestKeyAlgorithm::Rsa2048 || EVP_PKEY_decrypt_init(ctx.get()) <= 0 ||
            EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PADDING) <= 0 ||
            EVP_PKEY_decrypt(ctx.get(), nullptr, &length, input.data(), input.size()) <= 0) {
            return std::nullopt;
        }
        std::vector<std::uint8_t> out(length);
        if (EVP_PKEY_decrypt(ctx.get(), out.data(), &length, input.data(), input.size()) <= 0) {
            return std::nullopt;
        }
        out.resize(length);
        return out;
    }
    if (key.algorithm != TestKeyAlgorithm::EcP256 || input.size() != 65 || input[0] != 0x04) {
        return std::nullopt;
    }
    std::shared_ptr<EVP_PKEY> peer{EVP_PKEY_new(), &EVP_PKEY_free};
    if (!peer || EVP_PKEY_copy_parameters(peer.get(), key.pkey.get()) <= 0 ||
        EVP_PKEY_set1_encoded_public_key(peer.get(), input.data(), input.size()) <= 0 ||
        EVP_PKEY_derive_init(ctx.get()) <= 0 || EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) <= 0 ||
        EVP_PKEY_derive(ctx.get(), nullptr, &length) <= 0) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> out(length);
    if (EVP_PKEY_derive(ctx.get(), out.data(), &length) <= 0) {
        return std::nullopt;
    }
    out.resize(length);
    return out;
}

inline std::string hex(std::span<const std::uint8_t> bytes)
{
    std::string out;
    char pair[3];
    for (const std::uint8_t b : bytes) {
        std::snprintf(pair, sizeof pair, "%02x", b);
        out += pair;
    }
    return out;
}

} // namespace ScriptedCardDetail

// One key pair per (algorithm, slot), generated once per process: scenarios
// ask for "the signing key" by slot and do not pay for key generation each.
inline TestKey testKey(TestKeyAlgorithm algorithm, int slot)
{
    static std::mutex mutex;
    static std::map<std::pair<TestKeyAlgorithm, int>, TestKey> keys;
    const std::lock_guard lock{mutex};
    auto [it, fresh] = keys.try_emplace({algorithm, slot});
    if (fresh) {
        it->second = ScriptedCardDetail::generateKey(algorithm);
    }
    return it->second;
}

// SubjectPublicKeyInfo of the key, DER.
inline std::vector<std::uint8_t> publicKeyOf(const TestKey& key)
{
    unsigned char* der = nullptr;
    const int length = i2d_PUBKEY(key.pkey.get(), &der);
    if (length <= 0) {
        throw std::runtime_error{"scripted card: public key encoding failed"};
    }
    std::vector<std::uint8_t> out(der, der + length);
    OPENSSL_free(der);
    return out;
}

// A self-signed certificate over the key, DER. keyUsage is the X.509v3
// extension as OpenSSL's configuration syntax writes it. An empty commonName
// makes a certificate that names no holder.
inline std::vector<std::uint8_t> certificateOver(const TestKey& key, const std::string& commonName,
                                                 const char* keyUsage = "critical,digitalSignature,nonRepudiation")
{
    static std::atomic<long long> serial{1000};
    std::unique_ptr<X509, void (*)(X509*)> cert{X509_new(), &X509_free};
    std::unique_ptr<X509_NAME, void (*)(X509_NAME*)> name{X509_NAME_new(), &X509_NAME_free};
    std::unique_ptr<ASN1_INTEGER, void (*)(ASN1_INTEGER*)> number{ASN1_INTEGER_new(), &ASN1_INTEGER_free};
    if (!cert || !name || !number) {
        throw std::runtime_error{"scripted card: certificate allocation failed"};
    }
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, cert.get(), cert.get(), nullptr, nullptr, 0);
    bool ok = X509_set_version(cert.get(), 2) == 1 && ASN1_INTEGER_set_int64(number.get(), ++serial) == 1 &&
              X509_set_serialNumber(cert.get(), number.get()) == 1 &&
              X509_gmtime_adj(X509_getm_notBefore(cert.get()), -86400L) != nullptr &&
              X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3650L * 86400L) != nullptr &&
              X509_NAME_add_entry_by_txt(
                  name.get(), commonName.empty() ? "O" : "CN", MBSTRING_UTF8,
                  reinterpret_cast<const unsigned char*>(commonName.empty() ? "Scripted" : commonName.c_str()), -1, -1,
                  0) == 1 &&
              X509_set_subject_name(cert.get(), name.get()) == 1 && X509_set_issuer_name(cert.get(), name.get()) == 1 &&
              X509_set_pubkey(cert.get(), key.pkey.get()) == 1;
    if (ok) {
        X509_EXTENSION* usage = X509V3_EXT_conf_nid(nullptr, &ctx, NID_key_usage, keyUsage);
        ok = usage != nullptr && X509_add_ext(cert.get(), usage, -1) == 1;
        X509_EXTENSION_free(usage);
    }
    ok = ok && X509_sign(cert.get(), key.pkey.get(), EVP_sha256()) > 0;
    unsigned char* der = nullptr;
    const int length = ok ? i2d_X509(cert.get(), &der) : 0;
    if (length <= 0) {
        throw std::runtime_error{"scripted card: certificate encoding failed"};
    }
    std::vector<std::uint8_t> out(der, der + length);
    OPENSSL_free(der);
    return out;
}

// --- the call log -------------------------------------------------------------

enum class CardEntry : std::uint8_t {
    ReadCard,
    ReadTokenInfo,
    ReadCertificates,
    ReadKeys,
    ReadKeyUse,
    GetPinList,
    ChangePin,
    UnblockPin,
    ActivateTransportPin,
    ActivateSigningKey,
    Sign,
    Decipher,
    DepositPin,
    SetCredentials,
    ClearCredentials,
};

[[nodiscard]] constexpr std::string_view toString(CardEntry entry) noexcept
{
    switch (entry) {
    case CardEntry::ReadCard:
        return "readCard";
    case CardEntry::ReadTokenInfo:
        return "readTokenInfo";
    case CardEntry::ReadCertificates:
        return "readCertificates";
    case CardEntry::ReadKeys:
        return "readKeys";
    case CardEntry::ReadKeyUse:
        return "readKeyUse";
    case CardEntry::GetPinList:
        return "getPINList";
    case CardEntry::ChangePin:
        return "changePIN";
    case CardEntry::UnblockPin:
        return "unblockPIN";
    case CardEntry::ActivateTransportPin:
        return "activateTransportPin";
    case CardEntry::ActivateSigningKey:
        return "activateSigningKey";
    case CardEntry::Sign:
        return "sign";
    case CardEntry::Decipher:
        return "decipher";
    case CardEntry::DepositPin:
        return "depositPin";
    case CardEntry::SetCredentials:
        return "setCredentials";
    case CardEntry::ClearCredentials:
        return "clearCredentials";
    }
    return "?";
}

// One plugin call. valueLengths holds the length of each value the entry was
// given, in parameter order (changePIN: old, new; unblockPIN: code, new PIN;
// activateTransportPin: transport value, new PIN; activateSigningKey, depositPin,
// setCredentials: the value; sign, decipher: the input).
struct CardCall
{
    std::string pluginId;
    CardEntry entry = CardEntry::ReadCard;
    std::optional<LibreSCRS::Plugin::PinId> pin;
    std::optional<LibreSCRS::Plugin::PinId> unblockingPin;
    std::optional<LibreSCRS::Plugin::KeyId> key;
    std::string credentialKey;
    std::vector<std::size_t> valueLengths;

    [[nodiscard]] bool operator==(const CardCall&) const = default;
};

[[nodiscard]] inline std::string describe(const LibreSCRS::Plugin::PinId& pin)
{
    using LibreSCRS::Plugin::PinScope;
    std::string out = "pin " + ScriptedCardDetail::hex(std::span{&pin.reference, 1});
    out += pin.scope == PinScope::Global ? "/global" : pin.scope == PinScope::Application ? "/application" : "/df:";
    out += ScriptedCardDetail::hex(pin.dfPath);
    return out;
}

[[nodiscard]] inline std::string describe(const CardCall& call)
{
    std::string out = call.pluginId + " " + std::string{toString(call.entry)};
    if (call.pin) {
        out += " " + describe(*call.pin);
    }
    if (call.unblockingPin) {
        out += " by " + describe(*call.unblockingPin);
    }
    if (call.key) {
        out += " key " + ScriptedCardDetail::hex(std::span{call.key->bytes}.first(4));
    }
    if (!call.credentialKey.empty()) {
        out += " '" + call.credentialKey + "'";
    }
    for (const std::size_t length : call.valueLengths) {
        out += " len=" + std::to_string(length);
    }
    return out;
}

[[nodiscard]] inline std::string describe(const std::vector<CardCall>& calls)
{
    std::string out;
    for (const auto& call : calls) {
        out += describe(call) + "\n";
    }
    return out;
}

// For a failed gtest comparison: the call as text, not as bytes.
inline void PrintTo(const CardCall& call, std::ostream* os)
{
    *os << describe(call);
}

// Every call against one card, by every plugin that reads it, in the order
// the calls were made.
class CardCallLog
{
public:
    void add(CardCall call)
    {
        const std::lock_guard lock{m_mutex};
        m_calls.push_back(std::move(call));
    }
    [[nodiscard]] std::vector<CardCall> calls() const
    {
        const std::lock_guard lock{m_mutex};
        return m_calls;
    }
    [[nodiscard]] std::vector<CardCall> calls(std::string_view pluginId) const
    {
        std::vector<CardCall> out;
        for (auto& call : calls()) {
            if (call.pluginId == pluginId) {
                out.push_back(std::move(call));
            }
        }
        return out;
    }
    [[nodiscard]] std::vector<CardEntry> entries() const
    {
        std::vector<CardEntry> out;
        for (const auto& call : calls()) {
            out.push_back(call.entry);
        }
        return out;
    }
    // The entries @p pluginId got, in order.
    [[nodiscard]] std::vector<CardEntry> entries(std::string_view pluginId) const
    {
        std::vector<CardEntry> out;
        for (const auto& call : calls(pluginId)) {
            out.push_back(call.entry);
        }
        return out;
    }
    [[nodiscard]] std::size_t count(CardEntry entry) const
    {
        const auto all = calls();
        return static_cast<std::size_t>(
            std::ranges::count_if(all, [&](const CardCall& c) { return c.entry == entry; }));
    }
    [[nodiscard]] std::size_t count(std::string_view pluginId, CardEntry entry) const
    {
        const auto all = calls();
        return static_cast<std::size_t>(
            std::ranges::count_if(all, [&](const CardCall& c) { return c.entry == entry && c.pluginId == pluginId; }));
    }
    void clear()
    {
        const std::lock_guard lock{m_mutex};
        m_calls.clear();
    }

private:
    mutable std::mutex m_mutex;
    std::vector<CardCall> m_calls;
};

// --- the card -----------------------------------------------------------------

// What a plugin does with the signature it is asked for.
enum class SignFault : std::uint8_t {
    None,
    // Answers Ok with a well-formed signature made by another key: a plugin
    // that did not check its own result. The host's own check has to catch it.
    SignsWithAnotherKey,
    // Notices that itself and answers SignResultOutcome::KeyMismatch.
    ReportsKeyMismatch,
};

class ScriptedCard
{
public:
    struct Pin
    {
        // What the card declares and what does not move: id, label, kind,
        // lengths, canChange, unblockable, unblockedBy, unblockStyle,
        // recovery, blockedGuidance, usesMax, probeSafe. `activatable` here
        // says the holder may replace a transport value; a plugin publishes
        // it only while the PIN is in transport mode. state, retriesLeft,
        // retriesMax, usesLeft, unblocksLeft and protects are filled in from
        // the fields below when a plugin reads the PIN.
        LibreSCRS::Plugin::PinStatusEntry declared;
        LibreSCRS::Secure::String value;
        // Transport, Operational or NeedsChange. Blocked is not a lifecycle:
        // it is retriesLeft == 0, and a reset returns the PIN to this.
        LibreSCRS::Plugin::PinState lifecycle = LibreSCRS::Plugin::PinState::Operational;
        int retriesLeft = 3;
        int retriesMax = 3;
        std::optional<int> usesLeft;
        std::optional<int> unblocksLeft;

        [[nodiscard]] LibreSCRS::Plugin::PinState state() const noexcept
        {
            return retriesLeft == 0 ? LibreSCRS::Plugin::PinState::Blocked : lifecycle;
        }
    };

    struct Key
    {
        TestKey material;
        // As a plugin that reads everything publishes it; activationPending
        // is the card's state and is cleared by a successful activation.
        LibreSCRS::Plugin::KeyData record;
    };

    // Everything an operation can spend or move, for "the same before and after".
    struct CounterRow
    {
        LibreSCRS::Plugin::PinId pin;
        LibreSCRS::Plugin::PinState state = LibreSCRS::Plugin::PinState::Unknown;
        int retriesLeft = 0;
        std::optional<int> usesLeft;
        std::optional<int> unblocksLeft;
        [[nodiscard]] bool operator==(const CounterRow&) const = default;
    };
    struct Counters
    {
        std::vector<CounterRow> pins;
        std::vector<bool> keysPendingActivation;
        [[nodiscard]] bool operator==(const Counters&) const = default;
    };

    std::vector<Pin> pins;
    std::vector<Key> keys;
    std::vector<LibreSCRS::Plugin::CertificateData> certificates;

    SignFault signFault = SignFault::None;
    TestKey otherKey; // signs under SignFault::SignsWithAnotherKey
    // How many times the key activation fails after the card accepted the PIN.
    int keyActivationFailures = 0;
    // The card accepts the unblocking code and then refuses the reset.
    bool resetFailsAfterAcceptedCode = false;

    CardCallLog log;
    // Held by a plugin for the length of one entry point.
    mutable std::mutex mutex;

    // A key record for the key pair: identity, canonical public key and key
    // facts as LibreMiddleware derives them. Protection stays Unknown and
    // every capability false until the scenario says otherwise.
    [[nodiscard]] static Key describeKey(const TestKey& material, std::string label, std::vector<std::uint8_t> cardId)
    {
        const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(publicKeyOf(material));
        if (!canonical) {
            throw std::runtime_error{"scripted card: the key has no canonical form"};
        }
        Key key;
        key.material = material;
        key.record.id = canonical->id;
        key.record.publicKey = canonical->spki;
        key.record.keyInfo = canonical->info;
        key.record.label = std::move(label);
        key.record.cardId = std::move(cardId);
        return key;
    }

    [[nodiscard]] Pin& pin(const LibreSCRS::Plugin::PinId& id)
    {
        const auto it = std::ranges::find_if(pins, [&](const Pin& p) { return p.declared.id == id; });
        if (it == pins.end()) {
            throw std::out_of_range{"scripted card: no such PIN"};
        }
        return *it;
    }
    [[nodiscard]] Key& key(const LibreSCRS::Plugin::KeyId& id)
    {
        const auto it = std::ranges::find_if(keys, [&](const Key& k) { return k.record.id == id; });
        if (it == keys.end()) {
            throw std::out_of_range{"scripted card: no such key"};
        }
        return *it;
    }
    [[nodiscard]] Counters counters() const
    {
        const std::lock_guard lock{mutex};
        Counters out;
        for (const auto& p : pins) {
            out.pins.push_back({p.declared.id, p.state(), p.retriesLeft, p.usesLeft, p.unblocksLeft});
        }
        for (const auto& k : keys) {
            out.keysPendingActivation.push_back(k.record.activationPending);
        }
        return out;
    }
};

// --- a plugin with nothing of its own ---------------------------------------------

// Overrides none of the optional entry points, so every call reaches
// LibreMiddleware's own default: a host sees the REAL Unsupported and the real
// empty list, not ones a test minted. Also the plugin to use where a test
// needs a candidate with given capabilities and nothing else.
class BareCardPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    explicit BareCardPlugin(std::string id, LibreSCRS::Plugin::CardCapabilities capabilities =
                                                LibreSCRS::Plugin::CardCapabilities::PinManagement)
        : m_capabilities(capabilities)
    {
        setIdentity(std::move(id), 0);
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return m_capabilities;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession&, GroupCallback) const override
    {
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }

private:
    LibreSCRS::Plugin::CardCapabilities m_capabilities;
};

// --- a plugin's view of the card ------------------------------------------------

// How the session comes to carry secure messaging through this plugin.
enum class ChannelOnCertificateRead : std::uint8_t {
    None,
    // The certificate read opens a channel when the session has no open one.
    Live,
    // The certificate read leaves a failed channel behind.
    Failed,
};

struct PluginScript
{
    LibreSCRS::Plugin::CardCapabilities capabilities =
        LibreSCRS::Plugin::CardCapabilities::PKI | LibreSCRS::Plugin::CardCapabilities::PinManagement;
    // What preReadAuth answers. Independent of `channel` on purpose: a plugin
    // may raise a channel it never announced, or announce one it never raises.
    LibreSCRS::Auth::PreReadAuthMethod preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::None;
    ChannelOnCertificateRead channel = ChannelOnCertificateRead::None;
    // Called in every read and every change of the card, once the entry is
    // logged: a test raises the card's channel here, in the call it means.
    std::function<void(CardEntry, LibreSCRS::SmartCard::CardSession&)> onCall;

    // What this plugin makes of each record of the card: edit it in place,
    // return false to leave it out of the list. A plugin that renames a PIN
    // here renames it wherever it publishes it (the key's pin, unblockedBy).
    std::function<bool(LibreSCRS::Plugin::PinStatusEntry&)> pinView;
    std::function<bool(LibreSCRS::Plugin::KeyData&)> keyView;
    std::function<bool(LibreSCRS::Plugin::CertificateData&)> certificateView;

    // What this plugin's read of one key and its PIN makes of its answer: edit
    // it in place, return false to give none.
    std::function<bool(LibreSCRS::Plugin::KeyUse&)> keyUseView;

    // Entries whose implementation throws, after the call is logged and
    // before anything else happens.
    std::set<CardEntry> throwing;
    // Answers given instead of asking the card, front first, one per call;
    // the card is left as it was. For the answers a state cannot produce.
    std::map<CardEntry, std::deque<LibreSCRS::Plugin::PINResult>> pinResults;
    // false: a plugin that keeps no PINs (depositPin answers false to a value).
    bool keepsDeposits = true;
};

class ScriptedCardPlugin final : public LibreSCRS::Plugin::CardPlugin
{
    using CardSession = LibreSCRS::SmartCard::CardSession;
    using Secret = LibreSCRS::Secure::String;
    using PinId = LibreSCRS::Plugin::PinId;
    using KeyId = LibreSCRS::Plugin::KeyId;
    using PinStatusEntry = LibreSCRS::Plugin::PinStatusEntry;
    using KeyData = LibreSCRS::Plugin::KeyData;
    using PINResult = LibreSCRS::Plugin::PINResult;
    using PINResultOutcome = LibreSCRS::Plugin::PINResultOutcome;
    using PinState = LibreSCRS::Plugin::PinState;

public:
    ScriptedCardPlugin(std::string id, std::shared_ptr<ScriptedCard> card, int priority = 0) : m_card(std::move(card))
    {
        setIdentity(std::move(id), priority);
    }

    // Changed by a test between calls; the entry points are const (candidates
    // are held as pointers to const) and consume the scripted answers.
    mutable PluginScript script;

    [[nodiscard]] const std::shared_ptr<ScriptedCard>& card() const noexcept
    {
        return m_card;
    }

    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return script.capabilities;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }
    // Not a card call: counted apart, so "this candidate was never touched"
    // stays a statement about the log.
    LibreSCRS::Auth::PreReadAuthMethod preReadAuth(CardSession&) const override
    {
        const std::lock_guard lock{m_card->mutex};
        ++m_preReadAuthQueries;
        return script.preReadAuth;
    }
    [[nodiscard]] std::size_t preReadAuthQueries() const
    {
        const std::lock_guard lock{m_card->mutex};
        return m_preReadAuthQueries;
    }

    LibreSCRS::Plugin::CardFieldGroup readTokenInfo(CardSession&) const override
    {
        const std::lock_guard lock{m_card->mutex};
        record(CardEntry::ReadTokenInfo);
        failIfScripted(CardEntry::ReadTokenInfo);
        return {};
    }
    void setCredentials(CardSession&, std::string_view key, const Secret& value) override
    {
        const std::lock_guard lock{m_card->mutex};
        CardCall call = callOf(CardEntry::SetCredentials);
        call.credentialKey = std::string{key};
        call.valueLengths = {value.size()};
        m_card->log.add(std::move(call));
    }
    void clearCredentials(CardSession& session) noexcept override
    {
        const std::lock_guard lock{m_card->mutex};
        record(CardEntry::ClearCredentials);
        std::erase_if(m_deposits, [&](const auto& entry) { return entry.first.first == &session; });
    }

    [[nodiscard]] bool holdsDeposit(const CardSession& session, const PinId& pin) const
    {
        const std::lock_guard lock{m_card->mutex};
        return m_deposits.contains({&session, pin});
    }

protected:
    LibreSCRS::Plugin::ReadResult doReadCard(CardSession&, GroupCallback) const override
    {
        const std::lock_guard lock{m_card->mutex};
        record(CardEntry::ReadCard);
        failIfScripted(CardEntry::ReadCard);
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }

    std::vector<LibreSCRS::Plugin::CertificateData> doReadCertificates(CardSession& session) const override
    {
        const std::lock_guard lock{m_card->mutex};
        record(CardEntry::ReadCertificates);
        failIfScripted(CardEntry::ReadCertificates); // a read that fails does so before the channel is up
        called(CardEntry::ReadCertificates, session);
        m_listed.insert(&session);
        using LibreSCRS::SmartCard::Testing::installStandInChannel;
        using LibreSCRS::SmartCard::Testing::StandInChannel;
        if (script.channel == ChannelOnCertificateRead::Live && !session.hasLiveSecureChannel()) {
            installStandInChannel(session, StandInChannel::LiveSecureMessaging);
        } else if (script.channel == ChannelOnCertificateRead::Failed && !session.carriesSecureMessaging()) {
            installStandInChannel(session, StandInChannel::FailedSecureMessaging);
        }
        std::vector<LibreSCRS::Plugin::CertificateData> out;
        for (auto certificate : m_card->certificates) {
            if (!script.certificateView || script.certificateView(certificate)) {
                out.push_back(std::move(certificate));
            }
        }
        return out;
    }

    std::vector<KeyData> doReadKeys(CardSession& session) const override
    {
        const std::lock_guard lock{m_card->mutex};
        record(CardEntry::ReadKeys);
        failIfScripted(CardEntry::ReadKeys);
        called(CardEntry::ReadKeys, session);
        m_listed.insert(&session);
        std::vector<KeyData> out;
        for (auto& [index, key] : viewOfKeys()) {
            out.push_back(std::move(key));
        }
        return out;
    }

    // One key and its PIN as they stand, from what the plugin would list. No
    // answer before a list was read on the session, for a key that waits for
    // activation, and for a state this plugin does not read.
    std::optional<LibreSCRS::Plugin::KeyUse> doReadKeyUse(CardSession& session, const KeyId& key) const override
    {
        using LibreSCRS::Plugin::KeyProtection;
        const std::lock_guard lock{m_card->mutex};
        CardCall call = callOf(CardEntry::ReadKeyUse);
        call.key = key;
        m_card->log.add(std::move(call));
        failIfScripted(CardEntry::ReadKeyUse);
        called(CardEntry::ReadKeyUse, session);
        const auto target = oneKey(key);
        if (!m_listed.contains(&session) || !target || target->second.activationPending ||
            target->second.protection == KeyProtection::Unknown) {
            return std::nullopt;
        }
        LibreSCRS::Plugin::KeyUse use{.key = target->second, .pin = std::nullopt};
        if (use.key.protection == KeyProtection::Pin) {
            const auto keyPin = use.key.pin ? onePin(*use.key.pin) : std::nullopt;
            if (!keyPin || keyPin->second.state == PinState::Unknown) {
                return std::nullopt;
            }
            // Only the fields the read answers for: a caller that goes by
            // another one goes by its default here.
            const PinStatusEntry& read = keyPin->second;
            PinStatusEntry& pin = use.pin.emplace();
            pin.id = read.id;
            pin.label = read.label;
            pin.kind = read.kind;
            pin.state = read.state;
            pin.retriesLeft = read.retriesLeft;
            pin.retriesMax = read.retriesMax;
            pin.usesLeft = read.usesLeft;
            pin.usesMax = read.usesMax;
            pin.unblocksLeft = read.unblocksLeft;
            pin.minLength = read.minLength;
            pin.maxLength = read.maxLength;
            pin.protects = read.protects;
        }
        if (script.keyUseView && !script.keyUseView(use)) {
            return std::nullopt;
        }
        return use;
    }

    std::vector<PinStatusEntry> doGetPINList(CardSession& session) const override
    {
        const std::lock_guard lock{m_card->mutex};
        record(CardEntry::GetPinList);
        failIfScripted(CardEntry::GetPinList);
        called(CardEntry::GetPinList, session);
        std::vector<PinStatusEntry> out;
        for (auto& [index, pin] : viewOfPins()) {
            out.push_back(std::move(pin));
        }
        return out;
    }

    PINResult doChangePIN(CardSession& session, const PinId& pin, const Secret& oldPin,
                          const Secret& newPin) const override
    {
        const std::lock_guard lock{m_card->mutex};
        CardCall call = callOf(CardEntry::ChangePin);
        call.pin = pin;
        call.valueLengths = {oldPin.size(), newPin.size()};
        m_card->log.add(std::move(call));
        failIfScripted(CardEntry::ChangePin);
        called(CardEntry::ChangePin, session);
        if (const auto scripted = scriptedAnswer(CardEntry::ChangePin)) {
            return *scripted;
        }
        if (oldPin.empty() || newPin.empty()) {
            return answer(PINResultOutcome::InvalidPin);
        }
        const auto target = onePin(pin);
        if (!target) {
            return answer(PINResultOutcome::PluginError);
        }
        if (!target->second.canChange) {
            return answer(PINResultOutcome::Unsupported);
        }
        if (!fits(target->second, oldPin) || !fits(target->second, newPin)) {
            return answer(PINResultOutcome::InvalidPin);
        }
        ScriptedCard::Pin& cardPin = m_card->pins[target->first];
        if (const auto refusal = present(cardPin, oldPin)) {
            return *refusal;
        }
        cardPin.value = newPin;
        cardPin.lifecycle = PinState::Operational;
        return answer(PINResultOutcome::Ok);
    }

    PINResult doActivateTransportPin(CardSession& session, const PinId& pin, const Secret& transportValue,
                                     const Secret& newPin) const override
    {
        const std::lock_guard lock{m_card->mutex};
        CardCall call = callOf(CardEntry::ActivateTransportPin);
        call.pin = pin;
        call.valueLengths = {transportValue.size(), newPin.size()};
        m_card->log.add(std::move(call));
        failIfScripted(CardEntry::ActivateTransportPin);
        called(CardEntry::ActivateTransportPin, session);
        if (const auto scripted = scriptedAnswer(CardEntry::ActivateTransportPin)) {
            return *scripted;
        }
        if (transportValue.empty() || newPin.empty()) {
            return answer(PINResultOutcome::InvalidPin);
        }
        const auto target = onePin(pin);
        if (!target) {
            return answer(PINResultOutcome::PluginError);
        }
        if (!target->second.activatable) {
            return answer(PINResultOutcome::Unsupported);
        }
        if (tooLong(target->second, transportValue) || !fits(target->second, newPin)) {
            return answer(PINResultOutcome::InvalidPin);
        }
        ScriptedCard::Pin& cardPin = m_card->pins[target->first];
        if (const auto refusal = present(cardPin, transportValue)) {
            return *refusal;
        }
        cardPin.value = newPin;
        cardPin.lifecycle = PinState::Operational;
        return answer(PINResultOutcome::Ok);
    }

    PINResult doUnblockPIN(CardSession& session, const PinId& pin, const PinId& puk, const Secret& pukValue,
                           const Secret& newPin) const override
    {
        using LibreSCRS::Plugin::UnblockStyle;
        const std::lock_guard lock{m_card->mutex};
        CardCall call = callOf(CardEntry::UnblockPin);
        call.pin = pin;
        call.unblockingPin = puk;
        call.valueLengths = {pukValue.size(), newPin.size()};
        m_card->log.add(std::move(call));
        failIfScripted(CardEntry::UnblockPin);
        called(CardEntry::UnblockPin, session);
        if (const auto scripted = scriptedAnswer(CardEntry::UnblockPin)) {
            return *scripted;
        }
        if (pukValue.empty()) {
            return answer(PINResultOutcome::InvalidPin);
        }
        const auto target = onePin(pin);
        if (!target) {
            return answer(PINResultOutcome::PluginError);
        }
        const PinStatusEntry& entry = target->second;
        if (!entry.unblockable || entry.unblockStyle == UnblockStyle::Unknown) {
            return answer(PINResultOutcome::Unsupported);
        }
        const auto code = onePin(puk);
        if (entry.unblockedBy != puk || !code) {
            return answer(PINResultOutcome::PluginError);
        }
        if ((entry.unblockStyle == UnblockStyle::ResetOnly && !newPin.empty()) ||
            (entry.unblockStyle == UnblockStyle::SetsNewPin && newPin.empty())) {
            return answer(PINResultOutcome::PluginError);
        }
        if (tooLong(code->second, pukValue) || (!newPin.empty() && !fits(entry, newPin))) {
            return answer(PINResultOutcome::InvalidPin);
        }
        // Every refusal above came before a command that could spend a try.
        ScriptedCard::Pin& cardCode = m_card->pins[code->first];
        if (cardCode.usesLeft == 0) {
            return blockedAnswer();
        }
        if (auto refusal = present(cardCode, pukValue)) {
            return *refusal; // the count refers to the unblocking code
        }
        if (cardCode.usesLeft) {
            --*cardCode.usesLeft; // an accepted code is a spent use, whatever the reset does
        }
        ScriptedCard::Pin& cardPin = m_card->pins[target->first];
        if (m_card->resetFailsAfterAcceptedCode || cardPin.unblocksLeft == 0) {
            return answer(PINResultOutcome::PluginError); // no verdict on the code
        }
        if (cardPin.unblocksLeft) {
            --*cardPin.unblocksLeft;
        }
        cardPin.retriesLeft = cardPin.retriesMax;
        if (!newPin.empty()) {
            cardPin.value = newPin;
            cardPin.lifecycle = PinState::Operational;
        }
        return answer(PINResultOutcome::Ok);
    }

    PINResult doActivateSigningKey(CardSession& session, const KeyId& key, const Secret& signPin) const override
    {
        const std::lock_guard lock{m_card->mutex};
        CardCall call = callOf(CardEntry::ActivateSigningKey);
        call.key = key;
        call.valueLengths = {signPin.size()};
        m_card->log.add(std::move(call));
        failIfScripted(CardEntry::ActivateSigningKey);
        called(CardEntry::ActivateSigningKey, session);
        if (const auto scripted = scriptedAnswer(CardEntry::ActivateSigningKey)) {
            return *scripted;
        }
        if (signPin.empty()) {
            return answer(PINResultOutcome::InvalidPin);
        }
        const auto target = oneKey(key);
        if (!target || target->second.protection != LibreSCRS::Plugin::KeyProtection::Pin || !target->second.pin) {
            return answer(PINResultOutcome::PluginError);
        }
        if (!target->second.activatable) {
            return answer(PINResultOutcome::Unsupported);
        }
        const auto keyPin = onePin(*target->second.pin);
        if (!keyPin) {
            return answer(PINResultOutcome::PluginError);
        }
        // A plugin that read the PIN as anything but usable does not present it.
        if (keyPin->second.state != PinState::Operational && keyPin->second.state != PinState::Unknown) {
            return answer(PINResultOutcome::Unsupported);
        }
        if (!fits(keyPin->second, signPin)) {
            return answer(PINResultOutcome::InvalidPin);
        }
        ScriptedCard::Pin& cardPin = m_card->pins[keyPin->first];
        if (const auto refusal = present(cardPin, signPin)) {
            return *refusal;
        }
        if (cardPin.lifecycle != PinState::Operational) {
            return answer(PINResultOutcome::PluginError); // read as unknown, and the card refused
        }
        if (m_card->keyActivationFailures > 0) {
            --m_card->keyActivationFailures;
            return answer(PINResultOutcome::KeyActivationFailed);
        }
        m_card->keys[target->first].record.activationPending = false;
        return answer(PINResultOutcome::Ok);
    }

    LibreSCRS::Plugin::SignResult doSign(CardSession& session, const KeyId& key, std::span<const std::uint8_t> data,
                                         LibreSCRS::Plugin::SignMechanism mechanism) const override
    {
        using LibreSCRS::Plugin::SignResult;
        using LibreSCRS::Plugin::SignResultOutcome;
        const std::lock_guard lock{m_card->mutex};
        CardCall call = callOf(CardEntry::Sign);
        call.key = key;
        call.valueLengths = {data.size()};
        m_card->log.add(std::move(call));
        failIfScripted(CardEntry::Sign);
        SignResult result;
        result.outcome = SignResultOutcome::PluginError;
        const auto target = oneKey(key);
        if (!target || !target->second.canSign ||
            !ScriptedCardDetail::takesForSigning(m_card->keys[target->first].material, mechanism, data.size())) {
            return result; // before a PIN is presented
        }
        switch (presentForOperation(session, target->second)) {
        case Presented::Refused:
            result.outcome = SignResultOutcome::PinIncorrect;
            return result;
        case Presented::Blocked:
            result.outcome = SignResultOutcome::PinBlocked;
            return result;
        case Presented::NotPossible:
            return result;
        case Presented::Accepted:
            break;
        }
        const ScriptedCard::Key& cardKey = m_card->keys[target->first];
        if (cardKey.record.activationPending) {
            return result; // the card does not sign with a key that waits for activation
        }
        if (m_card->signFault == SignFault::ReportsKeyMismatch) {
            result.outcome = SignResultOutcome::KeyMismatch;
            return result;
        }
        const TestKey& signer =
            m_card->signFault == SignFault::SignsWithAnotherKey ? m_card->otherKey : cardKey.material;
        auto signature = signer.pkey ? ScriptedCardDetail::signWith(signer, mechanism, data) : std::nullopt;
        if (!signature) {
            return result;
        }
        result.signature = std::move(*signature);
        result.outcome = SignResultOutcome::Ok;
        return result;
    }

    LibreSCRS::Plugin::DecipherResult doDecipher(CardSession& session, const KeyId& key,
                                                 std::span<const std::uint8_t> ciphertext,
                                                 LibreSCRS::Plugin::DecipherMechanism mechanism) const override
    {
        using LibreSCRS::Plugin::DecipherMechanism;
        using LibreSCRS::Plugin::DecipherResult;
        using LibreSCRS::Plugin::DecipherResultOutcome;
        const std::lock_guard lock{m_card->mutex};
        CardCall call = callOf(CardEntry::Decipher);
        call.key = key;
        call.valueLengths = {ciphertext.size()};
        m_card->log.add(std::move(call));
        failIfScripted(CardEntry::Decipher);
        DecipherResult result;
        result.outcome = DecipherResultOutcome::PluginError;
        const auto target = oneKey(key);
        if (!target ||
            !(mechanism == DecipherMechanism::ECDH_RAW ? target->second.canDerive : target->second.canDecipher)) {
            return result; // before a PIN is presented
        }
        switch (presentForOperation(session, target->second)) {
        case Presented::Refused:
            result.outcome = DecipherResultOutcome::PinIncorrect;
            return result;
        case Presented::Blocked:
            result.outcome = DecipherResultOutcome::PinBlocked;
            return result;
        case Presented::NotPossible:
            return result;
        case Presented::Accepted:
            break;
        }
        const ScriptedCard::Key& cardKey = m_card->keys[target->first];
        if (cardKey.record.activationPending) {
            return result;
        }
        auto plaintext = ScriptedCardDetail::decipherWith(cardKey.material, mechanism, ciphertext);
        if (!plaintext) {
            return result;
        }
        result.plaintext = std::move(*plaintext);
        result.outcome = DecipherResultOutcome::Ok;
        return result;
    }

    bool doDepositPin(CardSession& session, const PinId& pin, const Secret& value) override
    {
        const std::lock_guard lock{m_card->mutex};
        CardCall call = callOf(CardEntry::DepositPin);
        call.pin = pin;
        call.valueLengths = {value.size()};
        m_card->log.add(std::move(call));
        failIfScripted(CardEntry::DepositPin);
        if (value.empty()) {
            m_deposits.erase({&session, pin}); // that PIN and no other
            return true;
        }
        if (!script.keepsDeposits) {
            return false;
        }
        m_deposits.insert_or_assign({&session, pin}, value);
        return true;
    }

private:
    enum class Presented : std::uint8_t { Accepted, Refused, Blocked, NotPossible };

    [[nodiscard]] CardCall callOf(CardEntry entry) const
    {
        CardCall call;
        call.pluginId = pluginId();
        call.entry = entry;
        return call;
    }
    void record(CardEntry entry) const
    {
        m_card->log.add(callOf(entry));
    }
    void failIfScripted(CardEntry entry) const
    {
        if (script.throwing.contains(entry)) {
            throw std::runtime_error{"scripted card: " + std::string{toString(entry)} + " failed"};
        }
    }
    void called(CardEntry entry, CardSession& session) const
    {
        if (script.onCall) {
            script.onCall(entry, session);
        }
    }
    [[nodiscard]] std::optional<PINResult> scriptedAnswer(CardEntry entry) const
    {
        const auto it = script.pinResults.find(entry);
        if (it == script.pinResults.end() || it->second.empty()) {
            return std::nullopt;
        }
        PINResult out = it->second.front();
        it->second.pop_front();
        return out;
    }

    [[nodiscard]] static PINResult answer(PINResultOutcome outcome)
    {
        PINResult r;
        r.outcome = outcome;
        return r;
    }
    [[nodiscard]] static PINResult blockedAnswer()
    {
        PINResult r;
        r.outcome = PINResultOutcome::Blocked;
        r.blocked = true;
        r.retriesLeft = 0;
        return r;
    }
    // Presents a value to the card. Empty when the card accepted it (the
    // tries are then whole again); otherwise the refusal, with one try spent.
    [[nodiscard]] static std::optional<PINResult> present(ScriptedCard::Pin& pin, const Secret& value)
    {
        if (pin.retriesLeft == 0) {
            return blockedAnswer();
        }
        if (value == pin.value) {
            pin.retriesLeft = pin.retriesMax;
            return std::nullopt;
        }
        --pin.retriesLeft;
        if (pin.retriesLeft == 0) {
            return blockedAnswer();
        }
        PINResult r = answer(PINResultOutcome::InvalidPin);
        r.retriesLeft = pin.retriesLeft;
        return r;
    }
    [[nodiscard]] static bool tooLong(const PinStatusEntry& entry, const Secret& value)
    {
        return entry.maxLength && value.size() > *entry.maxLength;
    }
    [[nodiscard]] static bool fits(const PinStatusEntry& entry, const Secret& value)
    {
        return !(entry.minLength && value.size() < *entry.minLength) && !tooLong(entry, value);
    }

    // The PIN of an operation: the value deposited under the key's own PIN,
    // presented in the operation. A key without a PIN object runs without one,
    // whatever is deposited; a key of unknown protection is never used.
    [[nodiscard]] Presented presentForOperation(const CardSession& session, const KeyData& key) const
    {
        using LibreSCRS::Plugin::KeyProtection;
        if (key.protection == KeyProtection::None) {
            return Presented::Accepted;
        }
        if (key.protection != KeyProtection::Pin || !key.pin) {
            return Presented::NotPossible;
        }
        const auto keyPin = onePin(*key.pin);
        const auto deposit = m_deposits.find({&session, *key.pin});
        if (!keyPin || deposit == m_deposits.end()) {
            return Presented::NotPossible; // nothing deposited: no PIN is presented
        }
        ScriptedCard::Pin& cardPin = m_card->pins[keyPin->first];
        if (const auto refusal = present(cardPin, deposit->second)) {
            return refusal->outcome == PINResultOutcome::Blocked ? Presented::Blocked : Presented::Refused;
        }
        return cardPin.lifecycle == PinState::Operational ? Presented::Accepted : Presented::NotPossible;
    }

    // (index on the card, the record as this plugin publishes it)
    [[nodiscard]] std::vector<std::pair<std::size_t, KeyData>> viewOfKeys() const
    {
        std::vector<std::pair<std::size_t, KeyData>> out;
        for (std::size_t i = 0; i < m_card->keys.size(); ++i) {
            KeyData key = m_card->keys[i].record;
            if (!script.keyView || script.keyView(key)) {
                out.emplace_back(i, std::move(key));
            }
        }
        return out;
    }
    [[nodiscard]] std::vector<std::pair<std::size_t, PinStatusEntry>> viewOfPins() const
    {
        const auto keys = viewOfKeys();
        std::vector<std::pair<std::size_t, PinStatusEntry>> out;
        for (std::size_t i = 0; i < m_card->pins.size(); ++i) {
            const ScriptedCard::Pin& pin = m_card->pins[i];
            PinStatusEntry entry = pin.declared;
            entry.retriesMax = pin.retriesMax;
            entry.state = pin.state();
            entry.retriesLeft = pin.retriesLeft;
            entry.usesLeft = pin.usesLeft;
            entry.unblocksLeft = pin.unblocksLeft;
            entry.activatable = pin.declared.activatable && entry.state == PinState::Transport;
            if (!entry.unblockable) {
                entry.unblockedBy.reset();
                entry.unblockStyle = LibreSCRS::Plugin::UnblockStyle::Unknown;
            }
            if (script.pinView && !script.pinView(entry)) {
                continue;
            }
            entry.protects.clear();
            for (const auto& [index, key] : keys) {
                if (key.pin == entry.id) {
                    entry.protects.push_back(key.id);
                }
            }
            out.emplace_back(i, std::move(entry));
        }
        return out;
    }
    // The one PIN / key this plugin publishes under the identity; none when
    // the identity names nothing here, or more than one.
    [[nodiscard]] std::optional<std::pair<std::size_t, PinStatusEntry>> onePin(const PinId& id) const
    {
        std::optional<std::pair<std::size_t, PinStatusEntry>> found;
        for (auto& candidate : viewOfPins()) {
            if (candidate.second.id == id) {
                if (found) {
                    return std::nullopt;
                }
                found = std::move(candidate);
            }
        }
        return found;
    }
    [[nodiscard]] std::optional<std::pair<std::size_t, KeyData>> oneKey(const KeyId& id) const
    {
        std::optional<std::pair<std::size_t, KeyData>> found;
        for (auto& candidate : viewOfKeys()) {
            if (candidate.second.id == id) {
                if (found) {
                    return std::nullopt;
                }
                found = std::move(candidate);
            }
        }
        return found;
    }

    std::shared_ptr<ScriptedCard> m_card;
    // Keyed by the session and the PIN: one plugin serves every session.
    std::map<std::pair<const CardSession*, PinId>, Secret> m_deposits;
    // The sessions whose keys this plugin has listed.
    mutable std::set<const CardSession*> m_listed;
    mutable std::size_t m_preReadAuthQueries{0};
};

} // namespace LibreSCRS::Agent::Operations
