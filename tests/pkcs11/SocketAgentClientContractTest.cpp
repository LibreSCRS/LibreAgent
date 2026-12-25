// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The shared AgentClient contract, instantiated over the socket transport.
//
// There are no claims here. They live in the installed header this includes,
// and the other host's tree instantiates the same header over its own client.
// What this file supplies is the traits type: the socket double's script, and
// nothing else.

#include "fakes/FakeSocketAgent.h"

#include <LibreSCRS/Agent/pkcs11/SocketAgentClient.h>
#include "AgentClientContract.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace T = LibreSCRS::Agent::Test;
namespace P = LibreSCRS::Pkcs11Agent;
namespace W = LibreSCRS::Agent::Wire;
using P::Testing::Refusal;

// RFC 5280 keyEncipherment, so the served cert is a complete one rather than a
// cert-shaped placeholder.
constexpr std::uint32_t kKeyEncipherment = 1U << 2;
// RFC 5280 digitalSignature alone: a key that signs and may not encipher.
constexpr std::uint32_t kDigitalSignature = 1U << 0;
// RFC 5280 keyAgreement: a key that derives and does not sign.
constexpr std::uint32_t kKeyAgreement = 1U << 4;

// Short budgets: the contract parks no call behind a delay, and the shipped
// ten-minute interactive budget is only a ceiling here.
constexpr P::SocketTimeouts kFastBudgets{/*publicDataSecs=*/2, /*interactiveSecs=*/8};

/// The wire's own spelling for a contract refusal.
///
/// This is the DOUBLE's script, not the client's table: the fake writes the
/// token onto the wire and SocketAgentClient reads it back through its own
/// mapping, which is the code under test. A switch rather than a lookup, so a
/// Refusal appended to the contract is a build failure here.
W::SyncError wireNameFor(Refusal r) noexcept
{
    switch (r) {
    case Refusal::UserNotLoggedIn:
        return W::SyncError::UserNotLoggedIn;
    case Refusal::NotAuthorized:
        return W::SyncError::NotAuthorized;
    case Refusal::AuthFailed:
        return W::SyncError::AuthFailed;
    case Refusal::Cancelled:
        return W::SyncError::Cancelled;
    case Refusal::KeyNotFound:
        return W::SyncError::KeyNotFound;
    case Refusal::UnknownCard:
        return W::SyncError::UnknownCard;
    case Refusal::NotSupported:
        return W::SyncError::NotSupported;
    case Refusal::RateLimited:
        return W::SyncError::RateLimited;
    case Refusal::Communication:
        return W::SyncError::CommunicationError;
    case Refusal::InvalidRequest:
        return W::SyncError::InvalidRequest;
    }
    return W::SyncError::CommunicationError;
}

struct SocketContractHarness
{
    std::unique_ptr<T::FakeSocketAgent> fake;
    std::unique_ptr<P::SocketAgentClient> impl;

    P::AgentClient& client()
    {
        return *impl;
    }
};

struct SocketContractTraits
{
    using Harness = SocketContractHarness;

    static std::string reader()
    {
        return "r1";
    }
    static std::string certId()
    {
        return "certid-1";
    }
    // The double offers each certificate's key under an identity fixed per certId.
    static LibreSCRS::Agent::KeyIdentityBytes keyIdentity()
    {
        return LibreSCRS::Agent::keyIdentityFrom(T::FakeSocketAgent::keyIdentityOf(certId())).value();
    }
    // The carded addReader() names every reader alike.
    static std::string readerName()
    {
        return "Fake reader";
    }
    // addCert()'s default subject CN.
    static std::string holderName()
    {
        return "Fake Subject";
    }
    // The card's handle is "c1", which has no '/' to cut at.
    static std::string tokenSerial()
    {
        return "c1";
    }

    // PkLogin's reply is a bare ack: this wire has no lease-duration field.
    static bool carriesLeaseDuration()
    {
        return false;
    }

    static std::unique_ptr<Harness> serving()
    {
        return make({});
    }

    // An agent from before Pkcs11.LoginState: its Hello does not offer it.
    static std::unique_ptr<Harness> servingWithoutLoginState()
    {
        return make([](T::FakeSocketAgent& fake) { fake.setFeatures({"credentials"}); });
    }

    static std::unique_ptr<Harness> servingCardWithoutCertificate()
    {
        return make({}, /*withCert=*/false);
    }

    static std::unique_ptr<Harness> servingCertWithoutCommonName()
    {
        return make({}, /*withCert=*/true, /*subjectCn=*/"");
    }

    static std::unique_ptr<Harness> servingAlwaysAuthenticateCert()
    {
        return make([](T::FakeSocketAgent& fake) { fake.setAlwaysAuthenticate(certId()); });
    }

    static std::unique_ptr<Harness> servingRsaPssCert()
    {
        return make([](T::FakeSocketAgent& fake) { fake.setSignsRsaPss(certId()); });
    }

    static std::vector<std::uint8_t> ecKeyId()
    {
        return {0xF7, 0x13, 0x4B, 0x02, 0x7C, 0xD6, 0x45, 0x57, 0x86, 0x0A, 0xF5, 0x4E, 0xB9, 0xCD, 0x1D, 0x41};
    }

    static std::unique_ptr<Harness> servingEcCert()
    {
        return make([](T::FakeSocketAgent& fake) {
            fake.setKeyFacts(certId(), ecKeyId(), LibreSCRS::Agent::KeyType::Ec, 384, /*canDerive=*/true);
            fake.setEcPoint(certId(), "P-384", std::vector<std::uint8_t>(48, 0x11),
                            std::vector<std::uint8_t>(48, 0x22));
        });
    }

    static std::unique_ptr<Harness> servingSigningOnlyRsaCert()
    {
        return make({}, /*withCert=*/true, holderName(), /*signingCapable=*/true, kDigitalSignature);
    }

    static std::unique_ptr<Harness> servingRsaCertBehindTheCan()
    {
        return make({}, /*withCert=*/true, holderName(), /*signingCapable=*/true, kKeyEncipherment,
                    W::PreReadAuth::Can);
    }

    static std::unique_ptr<Harness> servingRsaCertThatDoesNotDecipher()
    {
        return make([](T::FakeSocketAgent& fake) { fake.setDeciphers(certId(), false); },
                    /*withCert=*/true, holderName(), /*signingCapable=*/true, kKeyEncipherment);
    }

    static std::unique_ptr<Harness> servingDeriveOnlyEcCert()
    {
        return make(
            [](T::FakeSocketAgent& fake) {
                fake.setKeyFacts(certId(), ecKeyId(), LibreSCRS::Agent::KeyType::Ec, 384, /*canDerive=*/true);
            },
            /*withCert=*/true, holderName(), /*signingCapable=*/false, kKeyAgreement);
    }

    static std::vector<std::uint8_t> cannedSecret()
    {
        return T::kCannedSecret;
    }

    static std::unique_ptr<Harness> refusingDerive(Refusal r)
    {
        const W::SyncError e = wireNameFor(r);
        return make([e](T::FakeSocketAgent& fake) {
            fake.setKeyFacts(certId(), ecKeyId(), LibreSCRS::Agent::KeyType::Ec, 384, /*canDerive=*/true);
            fake.failCall(T::Call::PkDerive, e);
        });
    }

    static std::unique_ptr<Harness> refusingLogin(Refusal r)
    {
        const W::SyncError e = wireNameFor(r);
        return make([e](T::FakeSocketAgent& fake) { fake.failCall(T::Call::PkLogin, e); });
    }

    static std::unique_ptr<Harness> refusingSign(Refusal r)
    {
        const W::SyncError e = wireNameFor(r);
        return make([e](T::FakeSocketAgent& fake) { fake.failCall(T::Call::PkSignRaw, e); });
    }

    static std::unique_ptr<Harness> refusingDecrypt(Refusal r)
    {
        const W::SyncError e = wireNameFor(r);
        return make([e](T::FakeSocketAgent& fake) { fake.failCall(T::Call::PkDecrypt, e); });
    }

    using Script = std::function<void(T::FakeSocketAgent&)>;

    static std::unique_ptr<Harness> servingScripted(std::vector<Script> steps)
    {
        return make([steps = std::move(steps)](T::FakeSocketAgent& fake) {
            for (const auto& step : steps)
                step(fake);
        });
    }

    // setKeyFacts() and setAlwaysAuthenticate() write the record and cert-info
    // alike; scriptCertKeyFacts() then overrides cert-info alone.
    static Script scriptKeyFacts(LibreSCRS::Agent::KeyType type, bool canDerive, bool alwaysAuthenticate)
    {
        return [=](T::FakeSocketAgent& fake) {
            const bool ec = type == LibreSCRS::Agent::KeyType::Ec;
            const std::string id = certId();
            fake.setKeyFacts(id, ec ? ecKeyId() : std::vector<std::uint8_t>(id.begin(), id.end()), type,
                             ec ? 384U : 2048U, canDerive);
            fake.setAlwaysAuthenticate(certId(), alwaysAuthenticate);
        };
    }

    static Script scriptCertKeyFacts(LibreSCRS::Agent::KeyType type, bool canDerive, bool alwaysAuthenticate)
    {
        return [=](T::FakeSocketAgent& fake) {
            fake.setCertKeyFacts(
                certId(),
                T::CertKeyFacts{.keyType = type, .canDerive = canDerive, .alwaysAuthenticate = alwaysAuthenticate});
        };
    }

    static Script scriptCertificate(LibreSCRS::Agent::CertPairing pairing,
                                    std::optional<LibreSCRS::Agent::KeyIdentityBytes> keyIdentity,
                                    std::vector<std::uint8_t> keyId, std::vector<std::uint8_t> der)
    {
        return [=](T::FakeSocketAgent& fake) {
            std::string id = "cert-";
            for (const std::uint8_t b : der) {
                static constexpr char kHex[] = "0123456789abcdef";
                id += kHex[b >> 4];
                id += kHex[b & 0x0F];
            }
            fake.addCert("c1", id, /*signingCapable=*/true, kKeyEncipherment, "Another Holder");
            fake.setCertDer(id, der);
            fake.setPairing(id, pairing);
            if (keyIdentity && LibreSCRS::Agent::offersKey(pairing))
                fake.setKeyIdentity(id, *keyIdentity);
            fake.setKeyId(id, keyId);
            fake.listFirst(id);
        };
    }

    static int publicKeyReads(const Harness& h)
    {
        return h.fake->callCount(T::Call::PkPublicKey);
    }

    static std::unique_ptr<Harness> unreachable()
    {
        // An address of the shape the double would have bound, with nothing
        // listening on it. Not a malformed path: an address a client can try
        // and fail to reach is what a stopped agent leaves behind.
        auto h = std::make_unique<Harness>();
        h->impl = std::make_unique<P::SocketAgentClient>(T::makeSocketPath("t7-absent"), kFastBudgets);
        return h;
    }

private:
    static std::unique_ptr<Harness> make(const std::function<void(T::FakeSocketAgent&)>& script, bool withCert = true,
                                         const std::string& subjectCn = holderName(), bool signingCapable = true,
                                         std::uint32_t keyUsage = kKeyEncipherment,
                                         W::PreReadAuth preAuth = W::PreReadAuth::None)
    {
        auto h = std::make_unique<Harness>();
        h->fake = std::make_unique<T::FakeSocketAgent>();
        h->fake->addReader(reader(), /*hasCard=*/true, "c1", preAuth);
        if (withCert) {
            h->fake->addCert("c1", certId(), signingCapable, keyUsage, subjectCn);
        }
        if (script) {
            script(*h->fake);
        }
        h->fake->start();
        h->impl = std::make_unique<P::SocketAgentClient>(h->fake->path(), kFastBudgets);
        // A module lists the slots before it touches a key: the listing is
        // where this client learns the identity each certificate's key has.
        static_cast<void>(h->impl->snapshot());
        return h;
    }
};

} // namespace

namespace LibreSCRS::Pkcs11Agent::Testing {

INSTANTIATE_TYPED_TEST_SUITE_P(Socket, AgentClientContract, ::SocketContractTraits);

} // namespace LibreSCRS::Pkcs11Agent::Testing
