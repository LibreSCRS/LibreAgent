// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
//
// A scripted agent peer on a temporary AF_UNIX socket, with no Qt in it.
//
// This project already has two doubles for this seam and neither can stand in
// here: one talks over a bus, the other links Qt. The module this fake serves
// may link neither, so a third one exists -- and it is the framed CBOR wire it
// speaks, encoded by the same server-role encoders the real agent uses, so
// every byte it emits is canonical by construction rather than by hand.
//
// Threading: one accept thread and one blocking connection thread per client.
// The client under test is blocking and single-threaded by design, so nothing
// here needs an event loop.
//
// What it can be told to do, and why each one is here rather than convenient:
//   * delay a named call -- so a timeout budget can be shown to be two budgets
//     and not one;
//   * refuse a named call with a chosen SyncError -- a double that always
//     succeeds hides the half of the mapping that matters;
//   * push an unrelated event into the middle of an operation -- a client that
//     never sees an interleaved frame has not been shown to discard one.

#include <LibreSCRS/Agent/KeyIdentity.h>
#include <LibreSCRS/Agent/KeyType.h>
#include "wire/ClientCodec.h"
#include <LibreSCRS/Agent/wire/Framing.h>
#include <LibreSCRS/Agent/wire/Messages.h>
#include <LibreSCRS/Agent/wire/SyncError.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace LibreSCRS::Agent::Test {

// The canned answers this double gives, named so a suite states what it expects
// rather than repeating a literal. They are deliberately the SAME values the
// bus double serves: the two suites that drive the C ABI are one set of claims
// about the module, and a different constant on each side would turn a real
// disagreement into two green suites.
inline const std::vector<std::uint8_t> kCannedSig = {0xAA, 0xBB, 0xCC, 0xDD};
inline const std::vector<std::uint8_t> kCannedPlain = {0x11, 0x22, 0x33};
inline const std::vector<std::uint8_t> kCannedDer = {0x30, 0x82, 0x01};
inline const std::vector<std::uint8_t> kCannedExponent = {0x01, 0x00, 0x01};
/// The derived secret every Pkcs11.Derive answers: 48 bytes, a P-384 Z.
inline const std::vector<std::uint8_t> kCannedSecret(48, 0x5A);
inline constexpr const char* kCertId = "cert-abc";
inline constexpr const char* kReader0 = "/org/librescrs/Agent/reader/0";
inline constexpr const char* kCard0 = "/org/librescrs/Agent/card/0";
/// keyEncipherment | dataEncipherment -- what a decryptable key carries.
inline constexpr std::uint32_t kDecryptableKeyUsage = 0x0C;

/// A 2048-bit big-endian modulus whose top byte is non-zero (the CKA_*
/// unpadded convention).
[[nodiscard]] inline std::vector<std::uint8_t> cannedModulus()
{
    std::vector<std::uint8_t> n(256, 0x00);
    n[0] = 0xC4;
    for (std::size_t i = 1; i < n.size(); ++i)
        n[i] = static_cast<std::uint8_t>(i & 0xFF);
    return n;
}

/// @brief Connect a blocking SOCK_STREAM AF_UNIX socket to @p path.
/// @return the fd, or -1. The caller owns and closes it.
[[nodiscard]] int connectTo(const std::string& path);

/// @brief A short, unique socket path. sun_path is 104 bytes on Darwin and
///        108 on Linux, and the shortest of those is the one to fit.
[[nodiscard]] std::string makeSocketPath(const char* tag);

/// @brief Which call a script entry applies to. These are the wire's own
///        request names; the fake refuses to invent any others.
enum class Call : std::uint8_t {
    Hello,
    GetState,
    ReadCertificates,
    GetCertDer,
    PkPublicKey,
    PkLogin,
    PkLogout,
    PkLoginState,
    PkSignRaw,
    PkDecrypt,
    PkDerive,
};

/// @brief Key facts a certificate's cert-info reports where they differ from
///        the record of its key: each one set replaces what cert-info would
///        otherwise copy from the record, and nothing else changes.
struct CertKeyFacts
{
    std::optional<KeyType> keyType;
    std::optional<std::uint32_t> keyBits;
    std::optional<bool> canDerive;
    std::optional<bool> alwaysAuthenticate;
};

/// @brief One scripted certificate a ReadCertificates operation returns.
struct FakeCert
{
    std::string certId;
    std::string subjectCn;
    bool signingCapable = true;
    std::uint32_t keyUsageBits = 0;
    std::uint32_t trustStatus = 255;
    bool alwaysAuthenticate = false;
    std::vector<std::uint8_t> keyId; ///< filled with the certId's bytes by addCert()
    KeyType keyType = KeyType::Rsa;
    std::uint32_t keyBits = 2048; ///< matches cannedModulus()
    bool canDerive = false;
    bool canSignPss = false; ///< cert-info `canSignPss`
    std::string crv;         ///< EC only: what PkPublicKey answers
    std::vector<std::uint8_t> ecX;
    std::vector<std::uint8_t> ecY;
    bool ecPointSeated = false;    ///< setEcPoint() was called
    std::vector<std::uint8_t> der; ///< what GetCertDer answers; empty -> kCannedDer
    bool keySignsPss = false;      ///< key-info `canSignPss`
    bool deciphers = true;         ///< key-info `canDecipher`, for an RSA key
    /// How the certificate pairs with its key. One that offers none carries no keyIdentity.
    CertPairing pairing = CertPairing::Proven;
    /// The identity of the key it offers; unset, the one keyIdentityOf(certId) names.
    /// Two certificates given the same one offer one key.
    std::optional<KeyIdentityBytes> keyIdentity;
    CertKeyFacts certInfoFacts;     ///< cert-info facts that differ from the key record
    bool activationPending = false; ///< key-info `activationPending`
    bool activatable = false;       ///< key-info `activatable`
    bool keyRecordListed = true;    ///< false: the listing's `keys` carry no record for the key it names
};

/// @brief One scripted reader, and the card (if any) seated in it.
struct FakeReader
{
    std::string handle;
    std::string name;
    bool hasCard = false;
    std::string card;
    Wire::PreReadAuth preAuth = Wire::PreReadAuth::None;
    std::vector<FakeCert> certs;
};

class FakeSocketAgent
{
public:
    FakeSocketAgent();
    ~FakeSocketAgent();

    FakeSocketAgent(const FakeSocketAgent&) = delete;
    FakeSocketAgent& operator=(const FakeSocketAgent&) = delete;

    /// @brief Add a reader with no card.
    void addReader(std::string handle, std::string name = "Fake reader");
    /// @brief Add a reader with a card seated in it.
    void addReader(std::string handle, bool hasCard, std::string card,
                   Wire::PreReadAuth preAuth = Wire::PreReadAuth::None);
    /// @brief Rename a reader. The carded overload names every reader alike,
    ///        and two tokens are only told apart by what differs.
    void setReaderName(const std::string& handle, std::string name);
    /// @brief Attach a signing certificate to a card. An empty @p subjectCn
    ///        serves a subject with no CN.
    // The key a certificate of this double offers, by identity: fixed per
    // certId, so a request naming it finds the certificate again.
    [[nodiscard]] static std::vector<std::uint8_t> keyIdentityOf(const std::string& certId);

    void addCert(const std::string& card, std::string certId, bool signingCapable = true,
                 std::uint32_t keyUsageBits = 0, std::string subjectCn = "Fake Subject");

    /// @brief Mark a served certificate's key as one the card asks the PIN for
    ///        before every use (cert-info and key-info `alwaysAuthenticate`).
    void setAlwaysAuthenticate(const std::string& certId, bool on = true);
    /// @brief Mark a served certificate's key as one the agent signs RSA-PSS
    ///        with: key-info `canSignPss`, and cert-info `canSignPss` with it,
    ///        as the agent reports the one fact in both places.
    void setSignsRsaPss(const std::string& certId, bool on = true);
    /// @brief Whether the key record of @p certId's key says the card
    ///        deciphers with it.
    void setDeciphers(const std::string& certId, bool on);
    /// @brief Set cert-info `canSignPss` alone, leaving the key record as it
    ///        is: a listing whose two places disagree.
    void setCertInfoSignsRsaPss(const std::string& certId, bool on);
    /// @brief The key record's activation bits for @p certId's key.
    void setKeyActivation(const std::string& certId, bool activationPending, bool activatable);
    /// @brief Serve @p certId as a certificate that offers no key: pairing
    ///        `noKey` and no keyIdentity.
    void setOffersNoKey(const std::string& certId);
    /// @brief Serve @p certId with @p pairing. One that offers no key carries
    ///        no keyIdentity.
    void setPairing(const std::string& certId, CertPairing pairing);
    /// @brief The key @p certId offers is @p identity: two certificates given
    ///        one identity offer one key, and the listing describes it once.
    void setKeyIdentity(const std::string& certId, const KeyIdentityBytes& identity);
    /// @brief The CKA_ID @p certId reports (cert-info `keyId`, and the record's
    ///        `cardId`), in place of its certId's bytes.
    void setKeyId(const std::string& certId, std::vector<std::uint8_t> keyId);
    /// @brief Report @p facts in @p certId's cert-info alone, leaving the
    ///        record of its key as it is: a listing whose two places disagree.
    void setCertKeyFacts(const std::string& certId, const CertKeyFacts& facts);
    /// @brief List every card's certificates in the reverse order.
    void reverseCertificates();
    /// @brief List @p certId's certificate first on its card.
    void listFirst(const std::string& certId);
    /// @brief Serve @p certId as naming its key (pairing `proven`, a
    ///        keyIdentity) while the listing's `keys` carry no record for that
    ///        key: a listing that contradicts itself.
    void setKeyRecordMissing(const std::string& certId);
    /// @brief Give a served certificate's key the facts an EC (or other) key
    ///        reports: its CKA_ID, family, size and whether the agent derives.
    void setKeyFacts(const std::string& certId, std::vector<std::uint8_t> keyId, KeyType type, std::uint32_t bits,
                     bool canDerive);
    /// @brief The EC point PkPublicKey answers for @p certId. An EC key that
    ///        was never given one is refused (KeyNotFound) rather than answered
    ///        with an empty point: the double does not invent a key it was not
    ///        told. Seat an empty point here to send a malformed one on purpose.
    void setEcPoint(const std::string& certId, std::string crv, std::vector<std::uint8_t> x,
                    std::vector<std::uint8_t> y);
    /// @brief The DER GetCertDer answers for @p certId, in place of kCannedDer.
    void setCertDer(const std::string& certId, std::vector<std::uint8_t> der);

    /// @brief Make @p call sleep before it answers.
    void delayCall(Call call, std::chrono::milliseconds d);
    /// @brief Make @p call answer with an error reply carrying @p e.
    void failCall(Call call, Wire::SyncError e);
    /// @brief Push one CardAdded event between OpStarted and OpFinished of the
    ///        next ReadCertificates. A client that does not discard it will
    ///        mistake it for its own reply.
    void interleaveEventInsideNextOperation(bool on = true);
    /// @brief Answer Hello with these feature tokens.
    void setFeatures(std::vector<std::string> features);
    /// @brief Answer the next Hello with a protocol the client did not ask for.
    void refuseNextHello(bool on = true);
    /// @brief Attach one file descriptor to the next reply.
    ///
    /// Nothing on this seam carries a descriptor, so a client that quietly
    /// accepted one would be accepting a file it never asked for and leaking
    /// it. Only a fake can produce that frame.
    void attachDescriptorToNextReply(bool on = true);

    /// @brief Bind on a caller-chosen path instead of the generated one. Must
    ///        be called before start(): a harness that has to hand the path to
    ///        another process needs to choose it, not read it back.
    void setPath(std::string path);

    /// @brief Bind, listen, and start accepting. Idempotent.
    void start();
    /// @brief Stop accepting, join every thread, unlink the socket.
    void stop();

    [[nodiscard]] const std::string& path() const noexcept
    {
        return m_path;
    }
    /// @brief Connections accepted so far.
    [[nodiscard]] int connectionsOpened() const noexcept
    {
        return m_opened.load();
    }
    /// @brief Connections that have ended: the peer's last copy of the
    ///        descriptor was closed, or the peer stopped speaking the contract.
    [[nodiscard]] int connectionsClosed() const noexcept
    {
        return m_closed.load();
    }
    /// @brief How many requests of @p call have been served.
    [[nodiscard]] int callCount(Call call) const;
    /// @brief The bytes of the most recent PkSignRaw. A canned signature alone
    ///        would pass even if the module had sent the wrong input.
    [[nodiscard]] std::vector<std::uint8_t> lastSignInput() const;
    /// @brief The `mech` of the most recent PkSignRaw.
    [[nodiscard]] std::string lastSignMechanism() const;
    /// @brief The key identity the most recent request of @p call named
    ///        (PkPublicKey, PkSignRaw, PkDecrypt, PkDerive); empty before one.
    [[nodiscard]] std::vector<std::uint8_t> lastKey(Call call) const;
    /// @brief The peer point of the most recent PkDerive, as the module sent it.
    [[nodiscard]] std::vector<std::uint8_t> lastDerivePoint() const;
    /// @brief Answer PkSignRaw with @p f's result instead of kCannedSig: a
    ///        suite that checks the reply's shape (an ECDSA r||s width) or
    ///        signs with a real key says what the agent answers.
    void setSignResponder(std::function<std::vector<std::uint8_t>(const Wire::PkSignRaw&)> f);
    /// @brief Answer PkDerive with @p f's result instead of kCannedSecret: the
    ///        interop suite derives with a real key.
    void setDeriveResponder(std::function<std::vector<std::uint8_t>(const Wire::PkDerive&)> f);
    /// @brief The most recent Hello this fake served. A client that means to
    ///        opt out of presence events has to be caught on the wire; a fake
    ///        that only counted the call would pass either way.
    [[nodiscard]] Wire::Hello lastHello() const;

    /// @brief End the login on @p reader the way the agent does on its own
    ///        (idle, lifetime): Pkcs11.LoginState answers false from now on.
    void expireLogin(const std::string& reader);

    /// @brief Take the card out of the first reader that has one.
    void removeCard();
    /// @brief Put it back, with the certificates it had. The agent names every
    ///        insertion anew, so the card's handle ends in a new segment.
    void insertCard();
    /// @brief Seat another card, with the same certificates, in the first
    ///        reader that has one: a card change only the token serial shows.
    void swapCard(std::string card);

private:
    void acceptLoop();
    void serve(int fd);
    [[nodiscard]] bool answer(int fd, const Wire::RequestEnvelope& env);
    void applyScript(Call call);
    [[nodiscard]] std::optional<Wire::SyncError> scriptedFailure(Call call) const;
    [[nodiscard]] Wire::StateReply buildState() const;
    [[nodiscard]] Wire::CertListResult buildListing(const std::string& card) const;
    [[nodiscard]] bool servesKey(const std::vector<std::uint8_t>& key) const;
    void recordKey(Call call, const std::vector<std::uint8_t>& key);

    std::string m_path;
    int m_listen = -1;
    std::atomic<bool> m_running{false};
    std::atomic<int> m_opened{0};
    std::atomic<int> m_closed{0};
    std::thread m_acceptor;
    std::vector<std::thread> m_conns;

    mutable std::mutex m_mutex;
    std::vector<FakeReader> m_readers;
    std::vector<FakeReader> m_removed; ///< cards taken out, for insertCard()
    std::vector<std::uint8_t> m_lastSignInput;
    std::string m_lastSignMechanism;
    std::vector<std::uint8_t> m_lastDerivePoint;
    std::map<Call, std::vector<std::uint8_t>> m_lastKeys;
    std::function<std::vector<std::uint8_t>(const Wire::PkSignRaw&)> m_signResponder;
    std::function<std::vector<std::uint8_t>(const Wire::PkDerive&)> m_deriveResponder;
    Wire::Hello m_lastHello;
    std::map<Call, std::chrono::milliseconds> m_delays;
    std::map<Call, Wire::SyncError> m_failures;
    std::map<Call, int> m_counts;
    std::vector<std::string> m_features;
    std::set<std::string> m_loggedIn; ///< readers with a login, as Pkcs11.LoginState answers
    bool m_interleave = false;
    bool m_refuseHello = false;
    bool m_attachFd = false;
    std::uint64_t m_nextOp = 1;
    std::uint64_t m_insertions = 0; ///< for insertCard()'s new handles
};

} // namespace LibreSCRS::Agent::Test
