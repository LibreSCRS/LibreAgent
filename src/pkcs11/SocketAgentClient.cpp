// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <LibreSCRS/Agent/pkcs11/SocketAgentClient.h>

#include <LibreSCRS/Agent/KeyType.h>
#include <LibreSCRS/Agent/SecureZero.h>
#include <LibreSCRS/Agent/crypto/Mechanism.h>

#include "wire/ClientCodec.h"
#include <LibreSCRS/Agent/wire/Framing.h>
#include <LibreSCRS/Agent/wire/Messages.h>
#include <LibreSCRS/Agent/wire/SyncError.h>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <expected>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace LibreSCRS::Pkcs11Agent {
namespace W = LibreSCRS::Agent::Wire;

namespace {

/// Map a wire refusal onto the module's own vocabulary.
///
/// Every row the two transports share is here, the dismissed prompt included:
/// it reaches the loader as CKR_FUNCTION_CANCELED on this transport exactly as
/// it already did on the bus, rather than as the device error a shared generic
/// bucket used to make of it. The claims that hold the two tables to one answer
/// are not in this file -- they are the contract suite both transports
/// instantiate (tests/AgentClientContract.h).
[[nodiscard]] Status mapWireError(W::SyncError e) noexcept
{
    switch (e) {
    case W::SyncError::UserNotLoggedIn:
        return Status::UserNotLoggedIn;
    case W::SyncError::NotAuthorized:
        return Status::NotAuthorized;
    case W::SyncError::AuthFailed:
        return Status::AuthFailed;
    case W::SyncError::Cancelled:
        return Status::Cancelled;
    case W::SyncError::KeyNotFound:
        return Status::KeyNotFound;
    case W::SyncError::UnknownCard:
        return Status::UnknownCard;
    case W::SyncError::NotSupported:
    case W::SyncError::UnsupportedOnThisCard:
        return Status::NotSupported;
    case W::SyncError::RateLimited:
        return Status::RateLimited;
    case W::SyncError::CommunicationError:
        return Status::Communication;
    case W::SyncError::InvalidRequest:
        return Status::InvalidInput;
    default:
        return Status::GeneralError;
    }
}

[[nodiscard]] Status statusOf(const W::ErrInfo& info) noexcept
{
    if (const auto* sync = std::get_if<W::SyncError>(&info.code))
        return mapWireError(*sync);
    // A numeric ErrorCode on this seam means an async failure classification
    // arrived where a synchronous refusal was expected; there is nothing in the
    // module's vocabulary that is more specific than "general".
    return Status::GeneralError;
}

} // namespace

struct SocketAgentClient::Impl
{
    std::string path;
    SocketTimeouts budgets;
    PeerCheck peerCheck;
    int fd = -1;
    bool handshakeOk = false;
    // What the agent's Hello offered. An agent drops the connection on a request
    // it does not know, so an optional request is sent only when offered here.
    std::vector<std::string> features;
    std::uint64_t nextRequestId = 1;
    // Public-key results are immutable for the life of a card and the loader
    // asks for them per attribute read, so they are cached exactly as the bus
    // client caches them.
    // Keyed by the key's identity, the argument every such call names.
    std::map<LibreSCRS::Agent::KeyIdentityBytes, LibreSCRS::Agent::Operations::CertPublicKey> keyCache;
    // The keys the certificates of the last listing offer, rebuilt from every
    // listing the agent answered. A key not among them is one no certificate
    // offers: the client answers KeyNotFound without asking the agent.
    std::set<LibreSCRS::Agent::KeyIdentityBytes> offeredKeys;

    [[nodiscard]] bool offers(const LibreSCRS::Agent::KeyIdentityBytes& key) const
    {
        return offeredKeys.contains(key);
    }

    // One connection, so one call at a time -- and that is exactly why a
    // presence read must not queue behind one. The module deliberately drops
    // its own global lock across a human-paced call so an unrelated C_* is not
    // stalled behind a PIN prompt; a client that made the socket the new global
    // lock would put that stall straight back, one layer down: a presence read
    // issued while a signature sits at a PIN prompt would wait out the whole
    // prompt before it could answer.
    std::mutex callMutex;
    std::mutex cacheMutex;
    AgentSnapshot cachedSnapshot;
    bool haveSnapshot = false;

    ~Impl()
    {
        closeSocket();
    }

    void closeSocket() noexcept
    {
        // Forgotten before it is closed: a child forked in between then leaks a
        // copy instead of closing a number the parent has reused.
        if (const int old = std::exchange(fd, -1); old >= 0)
            ::close(old);
        handshakeOk = false;
    }

    [[nodiscard]] bool setTimeout(int secs) const noexcept
    {
        timeval tv{};
        tv.tv_sec = secs;
        tv.tv_usec = 0;
        const bool r = ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0;
        const bool s = ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
        return r && s;
    }

    /// Connect and shake hands. Order matters: the budgets are set BEFORE the
    /// first byte, or the handshake itself is the one call with no deadline.
    bool connect()
    {
        if (fd >= 0)
            return handshakeOk;
        const int s = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0)
            return false;
        // The module lives inside whatever process loaded it; a child that
        // process spawns must not inherit a connection holding its lease.
        (void)::fcntl(s, F_SETFD, FD_CLOEXEC);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        if (path.empty() || path.size() >= sizeof(addr.sun_path)) {
            ::close(s);
            return false;
        }
        std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
        if (::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(s);
            return false;
        }
        // Who is at the other end is decided before anything is sent: a
        // refusal here costs the peer nothing it could learn from.
        bool accepted = !peerCheck;
        if (peerCheck) {
            try {
                accepted = peerCheck(s);
            } catch (...) {
                accepted = false;
            }
        }
        if (!accepted) {
            ::close(s);
            return false;
        }
#ifdef SO_NOSIGPIPE
        // Darwin has no MSG_NOSIGNAL; without this a peer that closed would
        // take the whole loading process down with SIGPIPE.
        const int on = 1;
        (void)::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
        fd = s;
        (void)setTimeout(budgets.publicDataSecs);

        // The feature tokens are READ, not assumed. Nothing optional is
        // required today, but a handshake that failed must surface as
        // DeviceRemoved rather than as a quiet zero slots.
        const auto reply = call(W::Hello{W::kProtocolVersion}, budgets.publicDataSecs);
        // A refused or failed handshake closes the socket, so the next call
        // connects afresh instead of reading this verdict back for ever.
        if (!reply.has_value() || !std::holds_alternative<W::HelloAck>(*reply)) {
            closeSocket();
            return false;
        }
        features = std::get<W::HelloAck>(*reply).features;
        handshakeOk = true;
        return true;
    }

    W::CertListResult readCertificates(const std::string& card)
    {
        // ReadCertificates is an OPERATION, not a call: OpStarted names an op id,
        // the list arrives as an OpResultReady event for that id, and OpFinished
        // closes it. Reading only the first frame would leave two frames in the
        // socket for the next call to mistake for its own.
        W::CertListResult out;
        const auto started = call(W::ReadCertificates{card}, budgets.publicDataSecs);
        if (!started.has_value())
            return out;
        const auto* op = std::get_if<W::OpStarted>(&*started);
        if (op == nullptr)
            return out;
        const std::uint64_t opId = op->op;

        for (;;) {
            auto frame = W::recvFrame(fd);
            if (!frame.has_value()) {
                closeSocket();
                return out;
            }
            if (!frame->fds.empty()) {
                closeSocket();
                return {};
            }
            const auto decoded = W::parseEvent(frame->body, {});
            if (!decoded.has_value()) {
                // A reply frame here is a reply to nothing this client is waiting
                // for; keep reading rather than treating it as our result.
                if (W::parseReply(frame->body, {}).has_value())
                    continue;
                closeSocket();
                return {};
            }
            if (const auto* ready = std::get_if<W::OpResultReady>(&decoded->event)) {
                if (ready->op != opId)
                    continue;
                if (const auto* list = std::get_if<W::CertListResult>(&ready->result))
                    out = *list;
                continue;
            }
            if (const auto* fin = std::get_if<W::OpFinished>(&decoded->event)) {
                if (fin->op != opId)
                    continue;
                if (fin->status != Agent::Operations::OperationStatus::Ok)
                    return {};
                return out;
            }
            // Anything else arriving inside our operation is someone else's news.
        }
    }

    /// Send one request and read frames until this request's reply arrives.
    ///
    /// Events that land in the middle belong to nobody here -- this client
    /// keeps no subscription -- and are discarded. An unrecognised reply arm or
    /// event is not an error: append tolerance is the wire's contract.
    ///
    /// The error is what the caller answers with: InvalidInput for a request no
    /// frame carries -- nothing was sent, and the connection stays --
    /// DeviceRemoved for a connection that could not serve the call, closed.
    [[nodiscard]] std::expected<W::ReplyVariant, Status> call(const W::Request& request, int timeoutSecs)
    {
        if (fd < 0)
            return std::unexpected(Status::DeviceRemoved);
        if (!setTimeout(timeoutSecs))
            return std::unexpected(Status::DeviceRemoved);

        const std::uint64_t id = nextRequestId++;
        const auto body = W::encodeRequest(request, id);
        if (const auto sent = W::sendFrame(fd, body); !sent.has_value()) {
            // Refused by its length before a byte went out. The login the agent
            // keeps belongs to this connection, so it is not given up for that.
            if (sent.error() == W::FrameError::Oversize)
                return std::unexpected(Status::InvalidInput);
            closeSocket();
            return std::unexpected(Status::DeviceRemoved);
        }

        for (;;) {
            auto frame = W::recvFrame(fd);
            if (!frame.has_value()) {
                closeSocket();
                return std::unexpected(Status::DeviceRemoved);
            }
            // A frame may carry a secret (a derived Z, a plaintext), and so may
            // one that is not ours: whatever happens to it, its bytes are wiped
            // when this pass ends. What the caller keeps was decoded out of it.
            const LibreSCRS::Agent::SecureZeroOnExit wipe{frame->body};
            // No payload on this seam rides a descriptor. One that does is
            // either a different contract or an attempt to hand this process a
            // file it never asked for; the frame is refused and the descriptors
            // are closed rather than dropped, which UniqueFd does on scope exit.
            if (!frame->fds.empty()) {
                closeSocket();
                return std::unexpected(Status::DeviceRemoved);
            }
            if (auto decoded = W::parseReply(frame->body, {})) {
                if (decoded->requestId != id) {
                    // A reply to something else: not ours to read, nor to keep.
                    if (auto* z = std::get_if<W::DerivedSecretReply>(&decoded->reply))
                        LibreSCRS::Agent::secureZero(z->z);
                    if (auto* raw = std::get_if<W::RawSignatureReply>(&decoded->reply))
                        LibreSCRS::Agent::secureZero(raw->sig);
                    continue;
                }
                return std::move(decoded->reply);
            }
            if (W::parseEvent(frame->body, {}).has_value())
                continue; // an event arriving inside our call. Discard it.
            // Neither a reply nor an event: the peer is not speaking this
            // contract any more.
            closeSocket();
            return std::unexpected(Status::DeviceRemoved);
        }
    }
};

SocketAgentClient::SocketAgentClient(std::string socketPath, SocketTimeouts timeouts, PeerCheck peerCheck)
    : m_impl(std::make_unique<Impl>())
{
    m_impl->path = std::move(socketPath);
    m_impl->budgets = timeouts;
    m_impl->peerCheck = std::move(peerCheck);
    (void)m_impl->connect();
}

SocketAgentClient::~SocketAgentClient() = default;

void SocketAgentClient::closeInheritedTransport() noexcept
{
    // close(2) and two stores, nothing that waits: callMutex may be held by a
    // thread that stayed in the parent. The connection itself is the parent's
    // and stays open there.
    if (m_impl->fd >= 0) {
        (void)::close(m_impl->fd);
        m_impl->fd = -1;
    }
    m_impl->handshakeOk = false;
}

bool SocketAgentClient::connected() const noexcept
{
    return m_impl && m_impl->fd >= 0 && m_impl->handshakeOk;
}

AgentSnapshot SocketAgentClient::snapshot()
{
    AgentSnapshot snap;

    // A presence read NEVER waits for the socket. If another call owns it --
    // a PIN prompt, a signature on the card -- the answer is what was last
    // seen, which is what a snapshot is. Blocking here would stall an
    // application's slot enumeration behind a human, which is the failure the
    // module drops its own lock to avoid.
    std::unique_lock<std::mutex> lock{m_impl->callMutex, std::try_to_lock};
    if (!lock.owns_lock()) {
        const std::lock_guard cache{m_impl->cacheMutex};
        return m_impl->cachedSnapshot;
    }

    if (!m_impl->connect())
        return snap;

    const auto stateReply = m_impl->call(W::GetState{}, m_impl->budgets.publicDataSecs);
    if (!stateReply.has_value())
        return snap;
    const auto* state = std::get_if<W::StateReply>(&*stateReply);
    if (state == nullptr)
        return snap;

    // Addressing is split on this wire and that is a real difference, not a
    // rename: certificates are read per CARD, while every Pk* call names a
    // READER. The reader->card mapping is the state reply's own.
    std::map<std::string, const W::CardState*> cardsByHandle;
    for (const auto& c : state->cards)
        cardsByHandle.emplace(c.handle, &c);
    // This listing replaces what the last one said about every key.
    std::set<LibreSCRS::Agent::KeyIdentityBytes> offeredKeys;

    for (const auto& r : state->readers) {
        ReaderState reader;
        reader.readerPath = r.handle;
        reader.readerName = r.name;
        reader.hasCard = r.hasCard;
        if (!r.hasCard || !r.card.has_value()) {
            snap.readers.push_back(std::move(reader));
            continue;
        }
        const auto it = cardsByHandle.find(*r.card);
        const W::PreReadAuth preAuth = (it == cardsByHandle.end()) ? W::PreReadAuth::None : it->second->preAuth;

        const auto listing = m_impl->readCertificates(*r.card);
        for (const auto& e : listing.certs) {
            NeutralCert cert;
            cert.certId = e.certId;
            cert.keyId = e.keyId;
            // The key the certificate offers, as the listing's record of it
            // describes it. cert-info's own canSignPss, canDerive and
            // alwaysAuthenticate are not read: the key record is where those
            // facts live. The family and size are the certificate's.
            if (e.keyIdentity) {
                const auto record = std::ranges::find(listing.keys, *e.keyIdentity, &W::KeyInfo::keyIdentity);
                if (record != listing.keys.end()) {
                    cert.key = NeutralKey{.identity = record->keyIdentity,
                                          .activationPending = record->activationPending,
                                          .activatable = record->activatable,
                                          .canDecipher = record->canDecipher,
                                          .canSignPss = record->canSignPss,
                                          .canDerive = record->canDerive,
                                          .alwaysAuthenticate = record->alwaysAuthenticate};
                    offeredKeys.insert(record->keyIdentity);
                }
            }
            cert.keyType = e.keyType;
            cert.keyBits = e.keyBits;
            cert.signingCapable = e.signingCapable;
            cert.keyUsageBits = e.keyUsageBits;
            if (const auto sg = e.fields.find("subject"); sg != e.fields.end()) {
                if (const auto cn = sg->second.find("cn"); cn != sg->second.end()) {
                    cert.subjectCn = cn->second.value;
                }
            }
            if (auto entry = certEntryFrom(cert, preAuth)) {
                reader.certs.push_back(std::move(*entry));
            } else {
                reader.certsWithoutKey.push_back(certObjectFrom(cert));
            }
        }
        // What a loader shows for the token, and what tells two of them apart.
        reader.tokenLabel = tokenLabelFor(reader.certs, r.name);
        reader.tokenSerial = tokenSerialFor(*r.card);
        snap.readers.push_back(std::move(reader));
    }
    m_impl->offeredKeys = std::move(offeredKeys);
    {
        const std::lock_guard cache{m_impl->cacheMutex};
        m_impl->cachedSnapshot = snap;
        m_impl->haveSnapshot = true;
    }
    return snap;
}

BytesResult SocketAgentClient::certDer(const std::string& reader, const std::string& certId)
{
    const std::lock_guard<std::mutex> lock{m_impl->callMutex};
    BytesResult out;
    if (!m_impl->connect()) {
        out.status = Status::DeviceRemoved;
        return out;
    }
    const auto reply = m_impl->call(W::GetCertDer{reader, certId}, m_impl->budgets.publicDataSecs);
    if (!reply.has_value()) {
        out.status = reply.error();
        return out;
    }
    if (const auto* err = std::get_if<W::ErrInfo>(&*reply)) {
        out.status = statusOf(*err);
        return out;
    }
    const auto* der = std::get_if<W::CertDerReply>(&*reply);
    if (der == nullptr)
        return out;
    out.status = Status::Ok;
    out.bytes = der->der;
    return out;
}

PublicKeyResult SocketAgentClient::publicKey(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                             LibreSCRS::Agent::KeyType keyType)
{
    using LibreSCRS::Agent::KeyType;
    namespace Ops = LibreSCRS::Agent::Operations;
    const std::lock_guard<std::mutex> lock{m_impl->callMutex};
    // A key the last listing does not offer: answered here, without asking
    // the agent -- unless there is no agent to reach at all.
    if (!m_impl->offers(key)) {
        return std::unexpected(m_impl->connect() ? Status::KeyNotFound : Status::DeviceRemoved);
    }
    if (const auto hit = m_impl->keyCache.find(key); hit != m_impl->keyCache.end()) {
        // The cache holds the key the agent served; a request for another
        // family is answered as an uncached one would be.
        const auto cached = std::holds_alternative<Ops::EcPublicKey>(hit->second) ? KeyType::Ec : KeyType::Rsa;
        if (cached != keyType)
            return std::unexpected(Status::NotSupported);
        return hit->second;
    }

    if (!m_impl->connect())
        return std::unexpected(Status::DeviceRemoved);
    const auto reply = m_impl->call(W::PkPublicKey{reader, {key.begin(), key.end()}}, m_impl->budgets.publicDataSecs);
    if (!reply.has_value())
        return std::unexpected(reply.error());
    if (const auto* err = std::get_if<W::ErrInfo>(&*reply))
        return std::unexpected(statusOf(*err));
    const auto* pk = std::get_if<W::PublicKeyReply>(&*reply);
    if (pk == nullptr)
        return std::unexpected(Status::GeneralError);
    Ops::CertPublicKey value;
    if (const auto* rsa = std::get_if<W::RsaPublicKey>(pk); rsa != nullptr && keyType == KeyType::Rsa) {
        value = Ops::RsaPublicKey{.modulus = rsa->n, .exponent = rsa->e};
    } else if (const auto* ec = std::get_if<W::EcPublicKey>(pk); ec != nullptr && keyType == KeyType::Ec) {
        // The wire decoder already refused any other curve or width.
        value = Ops::EcPublicKey{.crv = ec->crv, .x = ec->x, .y = ec->y};
    } else {
        // The agent's key is not of the family the snapshot reported.
        return std::unexpected(Status::NotSupported);
    }
    m_impl->keyCache.emplace(key, value);
    return value;
}

LoginResult SocketAgentClient::login(const std::string& reader)
{
    const std::lock_guard<std::mutex> lock{m_impl->callMutex};
    LoginResult out;
    if (!m_impl->connect()) {
        out.status = Status::DeviceRemoved;
        return out;
    }
    const auto reply = m_impl->call(W::PkLogin{reader}, m_impl->budgets.interactiveSecs);
    if (!reply.has_value()) {
        out.status = reply.error();
        return out;
    }
    if (const auto* err = std::get_if<W::ErrInfo>(&*reply)) {
        out.status = statusOf(*err);
        return out;
    }
    if (!std::holds_alternative<W::AckReply>(*reply))
        return out;
    out.status = Status::Ok;
    // The socket contract's PkLogin carries no lease duration; zero means "the
    // agent did not say", which is what the module already treats as no hint.
    out.idleTimeoutSecs = 0;
    return out;
}

Status SocketAgentClient::logout(const std::string& reader)
{
    const std::lock_guard<std::mutex> lock{m_impl->callMutex};
    if (!m_impl->connect())
        return Status::DeviceRemoved;
    const auto reply = m_impl->call(W::PkLogout{reader}, m_impl->budgets.interactiveSecs);
    if (!reply.has_value())
        return reply.error();
    if (const auto* err = std::get_if<W::ErrInfo>(&*reply))
        return statusOf(*err);
    return std::holds_alternative<W::AckReply>(*reply) ? Status::Ok : Status::GeneralError;
}

std::optional<bool> SocketAgentClient::loginActive(const std::string& reader)
{
    // Never waits: the loader asks this from any thread, and a PIN prompt may
    // own the one connection for minutes.
    std::unique_lock<std::mutex> lock{m_impl->callMutex, std::try_to_lock};
    if (!lock.owns_lock() || !m_impl->connect())
        return std::nullopt;
    if (std::ranges::find(m_impl->features, std::string_view{"login-state"}) == m_impl->features.end())
        return std::nullopt;
    const auto reply = m_impl->call(W::PkLoginState{reader}, m_impl->budgets.loginStateSecs);
    if (!reply.has_value())
        return std::nullopt;
    if (const auto* state = std::get_if<W::LoginStateReply>(&*reply))
        return state->active;
    return std::nullopt;
}

BytesResult SocketAgentClient::signRaw(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                       LibreSCRS::Agent::Mechanism mechanism, std::span<const std::uint8_t> input)
{
    const std::string_view token = LibreSCRS::Agent::mechanismToken(mechanism);
    if (LibreSCRS::Agent::signMechanismFromToken(token) != mechanism) {
        return BytesResult{.status = Status::NotSupported, .bytes = {}}; // not a signing mechanism of this wire
    }
    const std::lock_guard<std::mutex> lock{m_impl->callMutex};
    BytesResult out;
    if (!m_impl->connect()) {
        out.status = Status::DeviceRemoved;
        return out;
    }
    // A key the last listing does not offer: answered here, without asking
    // the agent.
    if (!m_impl->offers(key)) {
        out.status = Status::KeyNotFound;
        return out;
    }
    const std::vector<std::uint8_t> keyBytes(key.begin(), key.end());
    auto reply = m_impl->call(W::PkSignRaw{reader, keyBytes, std::string{token}, {input.begin(), input.end()}},
                              m_impl->budgets.interactiveSecs);
    if (!reply.has_value()) {
        out.status = reply.error();
        return out;
    }
    if (const auto* err = std::get_if<W::ErrInfo>(&*reply)) {
        out.status = statusOf(*err);
        return out;
    }
    const auto* sig = std::get_if<W::RawSignatureReply>(&*reply);
    if (sig == nullptr) {
        // A derived secret from a misbehaving agent is still a secret.
        if (auto* z = std::get_if<W::DerivedSecretReply>(&*reply))
            LibreSCRS::Agent::secureZero(z->z);
        return out;
    }
    out.status = Status::Ok;
    out.bytes = sig->sig;
    return out;
}

BytesResult SocketAgentClient::decrypt(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                       std::span<const std::uint8_t> ciphertext)
{
    const std::lock_guard<std::mutex> lock{m_impl->callMutex};
    BytesResult out;
    if (!m_impl->connect()) {
        out.status = Status::DeviceRemoved;
        return out;
    }
    // A key the last listing does not offer: answered here, without asking
    // the agent.
    if (!m_impl->offers(key)) {
        out.status = Status::KeyNotFound;
        return out;
    }
    const std::vector<std::uint8_t> keyBytes(key.begin(), key.end());
    auto reply = m_impl->call(
        W::PkDecrypt{reader,
                     keyBytes,
                     std::string{LibreSCRS::Agent::mechanismToken(LibreSCRS::Agent::Mechanism::RsaPkcs1Decrypt)},
                     {ciphertext.begin(), ciphertext.end()}},
        m_impl->budgets.interactiveSecs);
    if (!reply.has_value()) {
        out.status = reply.error();
        return out;
    }
    if (const auto* err = std::get_if<W::ErrInfo>(&*reply)) {
        out.status = statusOf(*err);
        return out;
    }
    auto* plain = std::get_if<W::RawSignatureReply>(&*reply);
    if (plain == nullptr) {
        // An arm that is not a plaintext, for our own request: a derived secret
        // from a misbehaving agent is still a secret, so it is wiped here.
        if (auto* z = std::get_if<W::DerivedSecretReply>(&*reply))
            LibreSCRS::Agent::secureZero(z->z);
        return out;
    }
    out.status = Status::Ok;
    out.bytes = std::move(plain->sig); // moved, never copied: nothing is left in the reply; the caller wipes it
    return out;
}

BytesResult SocketAgentClient::derive(const std::string& reader, const LibreSCRS::Agent::KeyIdentityBytes& key,
                                      std::span<const std::uint8_t> peerPoint)
{
    const std::lock_guard<std::mutex> lock{m_impl->callMutex};
    BytesResult out;
    if (!m_impl->connect()) {
        out.status = Status::DeviceRemoved;
        return out;
    }
    // A key the last listing does not offer: answered here, without asking
    // the agent.
    if (!m_impl->offers(key)) {
        out.status = Status::KeyNotFound;
        return out;
    }
    const std::vector<std::uint8_t> keyBytes(key.begin(), key.end());
    auto reply = m_impl->call(W::PkDerive{reader, keyBytes, {peerPoint.begin(), peerPoint.end()}},
                              m_impl->budgets.interactiveSecs);
    if (!reply.has_value()) {
        out.status = reply.error();
        return out;
    }
    if (const auto* err = std::get_if<W::ErrInfo>(&*reply)) {
        out.status = statusOf(*err);
        return out;
    }
    auto* secret = std::get_if<W::DerivedSecretReply>(&*reply);
    if (secret == nullptr) {
        // The other secret-bearing arm for our own request: wiped, not dropped.
        if (auto* raw = std::get_if<W::RawSignatureReply>(&*reply))
            LibreSCRS::Agent::secureZero(raw->sig);
        return out;
    }
    out.status = Status::Ok;
    out.bytes = std::move(secret->z); // moved, never copied: nothing is left in the reply; the caller wipes it
    return out;
}

} // namespace LibreSCRS::Pkcs11Agent
