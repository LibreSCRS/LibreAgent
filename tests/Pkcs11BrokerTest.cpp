// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Hermetic, card-free, bus-free exercise of Pkcs11Broker — the logic behind the
// org.librescrs.Agent.Pkcs11_1 surface. The card I/O (CertDerExport,
// RawCryptoFlow) and the worker-thread hop are injected as function seams, the
// clock is injected, and the LeaseManager runs in-process. The thin transport
// forwarding (ManagerObject -> these methods + caller resolution) is covered by
// the backend's D-Bus introspection test.
#include "AllowAllAuthorizer.h"
#include <LibreSCRS/Agent/backend/Authorizer.h>
#include "Pkcs11BrokerTestSupport.h"
#include <LibreSCRS/Agent/AgentCore.h>
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/pkcs11/Pkcs11Broker.h>
#include <LibreSCRS/Agent/pkcs11/LeaseManager.h>
#include "fakes/FakeAuthorizer.h"
#include "fakes/FakePrompter.h"
#include <LibreSCRS/CancelToken.h>
#include <gtest/gtest.h>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <variant>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::testsupport;
using namespace std::chrono;

namespace {

constexpr const char* kReader = "/org/librescrs/Agent/reader/0";
constexpr const char* kCertId = "abc123";
const std::vector<std::uint8_t> kDer{0xde, 0xad, 0xbe, 0xef};
const std::vector<std::uint8_t> kInput{0x01, 0x02, 0x03};
// A PIN of the card, as the lease knows it.
const std::string kPinId = "0x81";
// The key the read cache files the card's certificates under.
constexpr const char* kCacheKey = "card-A";

Pkcs11Broker::Caller appCaller()
{
    return Pkcs11Broker::Caller{.busName = CallerToken{":1.42"}, .label = "firefox"};
}

// Drive signRaw/decrypt with an ARBITRARY mechanism (the testsupport helpers
// hardcode the single wired arm), returning the terminal CryptoOutcome: Ok maps
// to CryptoOutcome::Ok, a failure returns its fail Outcome. Throws if the reply
// was not fulfilled inline (a wiring bug).
Pkcs11Broker::CryptoOutcome signRawMechanismOutcome(Pkcs11Broker& obj, Mechanism m, const Pkcs11Broker::Caller& caller)
{
    using CO = Pkcs11Broker::CryptoOutcome;
    auto cap = std::make_shared<std::optional<CO>>();
    obj.signRaw(kReader, kCertId, m, MechParamsEmpty{}, kInput, caller,
                Reply<CO, std::vector<std::uint8_t>>{[cap](const std::vector<std::uint8_t>&) { *cap = CO::Ok; },
                                                     [cap](CO oc) { *cap = oc; }, CO::CardError});
    if (!cap->has_value()) {
        throw std::logic_error{"signRaw reply not fulfilled inline"};
    }
    return **cap;
}

Pkcs11Broker::CryptoOutcome decryptMechanismOutcome(Pkcs11Broker& obj, Mechanism m, const Pkcs11Broker::Caller& caller)
{
    using CO = Pkcs11Broker::CryptoOutcome;
    auto cap = std::make_shared<std::optional<CO>>();
    obj.decrypt(kReader, kCertId, m, MechParamsEmpty{}, kInput, caller,
                Reply<CO, std::vector<std::uint8_t>>{[cap](const std::vector<std::uint8_t>&) { *cap = CO::Ok; },
                                                     [cap](CO oc) { *cap = oc; }, CO::CardError});
    if (!cap->has_value()) {
        throw std::logic_error{"decrypt reply not fulfilled inline"};
    }
    return **cap;
}

Pkcs11Broker::CryptoOutcome deriveOutcome(Pkcs11Broker& obj, const MechanismParams& params)
{
    using CO = Pkcs11Broker::CryptoOutcome;
    auto cap = std::make_shared<std::optional<CO>>();
    obj.derive(kReader, kCertId, params, appCaller(),
               Reply<CO, std::vector<std::uint8_t>>{[cap](const std::vector<std::uint8_t>&) { *cap = CO::Ok; },
                                                    [cap](CO oc) { *cap = oc; }, CO::CardError});
    if (!cap->has_value()) {
        throw std::logic_error{"derive reply not fulfilled inline"};
    }
    return **cap;
}

// Drives Pkcs11Broker with controllable seams + an injected clock.
struct Harness
{
    std::shared_ptr<Pkcs11::LeaseManager> lease = std::make_shared<Pkcs11::LeaseManager>(
        Pkcs11::LeaseConfig{.idleTimeout = minutes(10), .maxLifetime = hours(8)});
    AllowAllAuthorizer authz;

    // Injected clock the lease reads through Pkcs11Broker::nowOr.
    steady_clock::time_point clockNow{};

    // Seam control knobs. The card is now an opaque per-insertion ObjectId.
    std::optional<ObjectId> cardKey{ObjectId{7}};
    std::optional<std::vector<std::uint8_t>> certDerResult{kDer};
    std::expected<Pkcs11Broker::PublicKey, Pkcs11Broker::CryptoOutcome> publicKeyResult{
        Pkcs11Broker::PublicKey{Operations::RsaPublicKey{.modulus = {0xAB, 0xCD}, .exponent = {0x01, 0x00, 0x01}}}};
    Pkcs11Broker::LoginOutcome loginOutcome{Pkcs11Broker::LoginOutcome::Ok};
    Pkcs11Broker::CryptoResult signResult{Pkcs11Broker::CryptoOutcome::Ok, {'S', 'I', 'G'}};
    Pkcs11Broker::CryptoResult decryptResult{Pkcs11Broker::CryptoOutcome::Ok, {'P', 'T'}};
    Pkcs11Broker::CryptoResult deriveResult{Pkcs11Broker::CryptoOutcome::Ok, std::vector<std::uint8_t>(48, 0x5A)};
    int deriveCalls{0};
    bool wireDerive = true; // false: the host leaves Deps::derive unset
    std::vector<std::uint8_t> capturedDerivePoint;

    int loginCalls{0};
    int signCalls{0};
    int decryptCalls{0};
    // The requester (caller display label) the crypto seam last received, so a
    // test can assert it reaches the PIN-as-consent prompt (never blank).
    std::string capturedSignRequester;
    std::string capturedDecryptRequester;
    // The certificates of the card in the reader, as a completed read leaves
    // them: the real cache, looked up as the agent looks it up.
    CardReadCache readCache;
    int cachedLookups{0};

    // Wired into Deps::shutdown (defaults to never-cancellable); a test binds a
    // CancelSource token to drive the completion-wrapper re-check.
    LibreSCRS::CancelToken shutdown{};
    // Runs INSIDE the sign seam before it completes — lets a test land a
    // shutdown cancel between the (modelled) worker check and the completion.
    std::function<void()> onSignSeam{};

    Pkcs11Broker make()
    {
        return Pkcs11Broker{Pkcs11Broker::Deps{
            .lease = lease,
            .authorizer = authz,
            .certDer = certDerSeam([this](const std::string&, const std::string&) { return certDerResult; }),
            .publicKey = publicKeySeam([this](const std::string&, const std::string&) { return publicKeyResult; }),
            .login = loginSeam([this](const std::string&) {
                ++loginCalls;
                return loginOutcome;
            }),
            .signRaw = cryptoSeam([this](const std::string&, const std::string&, std::span<const std::uint8_t>,
                                         const std::string& requester, const Pkcs11Broker::LeasePinState&) {
                ++signCalls;
                capturedSignRequester = requester;
                if (onSignSeam) {
                    onSignSeam();
                }
                return signResult;
            }),
            .decrypt = cryptoSeam([this](const std::string&, const std::string&, std::span<const std::uint8_t>,
                                         const std::string& requester, const Pkcs11Broker::LeasePinState&) {
                ++decryptCalls;
                capturedDecryptRequester = requester;
                return decryptResult;
            }),
            .derive = !wireDerive ? Pkcs11Broker::CryptoSeam{}
                                  : cryptoSeam([this](const std::string&, const std::string&,
                                                      std::span<const std::uint8_t> bytes, const std::string&,
                                                      const Pkcs11Broker::LeasePinState&) {
                                        ++deriveCalls;
                                        capturedDerivePoint.assign(bytes.begin(), bytes.end());
                                        return deriveResult;
                                    }),
            .resolveCardKey = [this](const std::string&) { return cardKey; },
            .cachedCertificates =
                [this](const std::string&) {
                    ++cachedLookups;
                    return readCache.getCertificates(kCacheKey);
                },
            .shutdown = shutdown,
            .now = [this]() { return clockNow; },
        }};
    }
};

} // namespace

// --- CertDer + Login/Logout -----------------------------------------------

TEST(Pkcs11Broker, CertDerReturnsDerForKnownCert)
{
    Harness h;
    auto obj = h.make();
    EXPECT_EQ(callCertDer(obj, kReader, kCertId, appCaller()), kDer);
}

TEST(Pkcs11Broker, CertDerThrowsKeyNotFoundOnMiss)
{
    Harness h;
    h.certDerResult = std::nullopt;
    auto obj = h.make();
    try {
        static_cast<void>(callCertDer(obj, kReader, kCertId, appCaller()));
        FAIL() << "expected KeyNotFound";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::KeyNotFound);
    }
}

TEST(Pkcs11Broker, CertDerThrowsUnknownCardWhenNoCard)
{
    Harness h;
    h.cardKey = std::nullopt;
    auto obj = h.make();
    try {
        static_cast<void>(callCertDer(obj, kReader, kCertId, appCaller()));
        FAIL() << "expected UnknownCard";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::UnknownCard);
    }
}

// --- PssCertificates: which keys sign RSA-PSS, from the last completed read ---

namespace {

CertSnapshot cachedCert(std::string certId, bool canSignPss)
{
    CertSnapshot c;
    c.certId = std::move(certId);
    c.signingCapable = true;
    c.keyType = KeyType::Rsa;
    c.keyBits = 2048;
    c.canSignPss = canSignPss;
    return c;
}

} // namespace

// The answer is exactly the certificates whose key signs RSA-PSS. Public data:
// no login, no lease, no PIN prompt, no card.
TEST(Pkcs11Broker, PssCertificatesNamesExactlyTheKeysThatSignRsaPss)
{
    Harness h;
    h.readCache.putCertificates(kCacheKey, {cachedCert("signs-pss", true), cachedCert("pkcs1-only", false)}, {});
    auto obj = h.make();
    const auto ids = obj.pssCertificates(kReader, appCaller());
    ASSERT_TRUE(ids.has_value());
    EXPECT_EQ(*ids, std::vector<std::string>{"signs-pss"});
    EXPECT_EQ(h.loginCalls + h.signCalls + h.decryptCalls, 0);
    EXPECT_FALSE(h.lease->isActive(Pkcs11::LeaseKey{.caller = CallerToken{":1.42"}, .card = *h.cardKey}, h.clockNow))
        << "asking grants nothing";
}

// A card that was read and has no such key is a verdict: an empty answer, not
// an error.
TEST(Pkcs11Broker, PssCertificatesOfACardWithNoSuchKeyIsAnEmptyAnswer)
{
    Harness h;
    h.readCache.putCertificates(kCacheKey, {cachedCert("pkcs1-only", false)}, {});
    auto obj = h.make();
    auto ids = obj.pssCertificates(kReader, appCaller());
    ASSERT_TRUE(ids.has_value());
    EXPECT_TRUE(ids->empty());

    h.readCache.putCertificates(kCacheKey, {}, {});
    ids = obj.pssCertificates(kReader, appCaller());
    ASSERT_TRUE(ids.has_value()) << "a read that found no certificate is a completed read";
    EXPECT_TRUE(ids->empty());
}

// With no completed read the agent does not know, and says so: an error the
// caller asks again after, never an empty answer it would take for a verdict
// and never the answer for a certificate that does not exist.
TEST(Pkcs11Broker, PssCertificatesWithoutACompletedReadIsACardError)
{
    Harness h;
    auto obj = h.make();
    const auto ids = obj.pssCertificates(kReader, appCaller());
    ASSERT_FALSE(ids.has_value()) << "no read yet is not 'no such key'";
    EXPECT_EQ(ids.error(), Pkcs11Broker::CryptoOutcome::CardError);
    EXPECT_NE(ids.error(), Pkcs11Broker::CryptoOutcome::KeyNotFound);
    EXPECT_EQ(h.cachedLookups, 1);
}

// A reader with no card is UnknownCard, as for CertDer, and the cache is not
// even asked.
TEST(Pkcs11Broker, PssCertificatesWithNoCardIsUnknownCardAndNeverAsksTheCache)
{
    Harness h;
    h.readCache.putCertificates(kCacheKey, {cachedCert("signs-pss", true)}, {});
    h.cardKey = std::nullopt;
    auto obj = h.make();
    const auto ids = obj.pssCertificates(kReader, appCaller());
    ASSERT_FALSE(ids.has_value());
    EXPECT_EQ(ids.error(), Pkcs11Broker::CryptoOutcome::UnknownCard);
    EXPECT_EQ(h.cachedLookups, 0);
}

// PublicKey is public data (no consent/lease) returning, for an RSA key, the
// modulus + exponent the crypto-free module serves as CKA_MODULUS /
// CKA_PUBLIC_EXPONENT.
TEST(Pkcs11Broker, PublicKeyReturnsModulusAndExponent)
{
    Harness h;
    auto obj = h.make();
    const auto pk = callPublicKey(obj, kReader, kCertId, appCaller());
    const auto& rsa = std::get<Operations::RsaPublicKey>(pk);
    EXPECT_EQ(rsa.modulus, (std::vector<std::uint8_t>{0xAB, 0xCD}));
    EXPECT_EQ(rsa.exponent, (std::vector<std::uint8_t>{0x01, 0x00, 0x01}));
}

// An EC key's public point is served the same way, at fixed width.
TEST(Pkcs11Broker, PublicKeyServesAnEcPoint)
{
    Harness h;
    h.publicKeyResult = Pkcs11Broker::PublicKey{Operations::EcPublicKey{
        .crv = "P-384", .x = std::vector<std::uint8_t>(48, 0x11), .y = std::vector<std::uint8_t>(48, 0x22)}};
    auto obj = h.make();
    const auto pk = callPublicKey(obj, kReader, kCertId, appCaller());
    const auto* ec = std::get_if<Operations::EcPublicKey>(&pk);
    ASSERT_NE(ec, nullptr);
    EXPECT_EQ(ec->crv, "P-384");
    EXPECT_EQ(ec->x.size(), 48u);
}

TEST(Pkcs11Broker, PublicKeyThrowsKeyNotFoundOnMiss)
{
    Harness h;
    h.publicKeyResult = std::unexpected(Pkcs11Broker::CryptoOutcome::KeyNotFound);
    auto obj = h.make();
    try {
        static_cast<void>(callPublicKey(obj, kReader, kCertId, appCaller()));
        FAIL() << "expected KeyNotFound";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::KeyNotFound);
    }
}

// A certificate whose key is neither RSA nor EC on a NIST curve: the seam's
// refusal reaches the caller as it is.
TEST(Pkcs11Broker, PublicKeyRefusesAKeyOfAnotherKind)
{
    Harness h;
    h.publicKeyResult = std::unexpected(Pkcs11Broker::CryptoOutcome::NotSupported);
    auto obj = h.make();
    try {
        static_cast<void>(callPublicKey(obj, kReader, kCertId, appCaller()));
        FAIL() << "expected NotSupported";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::NotSupported);
    }
}

TEST(Pkcs11Broker, PublicKeyThrowsUnknownCardWhenNoCard)
{
    Harness h;
    h.cardKey = std::nullopt;
    auto obj = h.make();
    try {
        static_cast<void>(callPublicKey(obj, kReader, kCertId, appCaller()));
        FAIL() << "expected UnknownCard";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::UnknownCard);
    }
}

TEST(Pkcs11Broker, LoginGrantsLeaseAndReturnsIdleTimeout)
{
    Harness h;
    auto obj = h.make();
    const std::uint32_t idle = callLogin(obj, kReader, appCaller());
    EXPECT_EQ(idle, 600u); // 10 min idle timeout
    EXPECT_EQ(h.loginCalls, 1);
    // The lease is now active for (caller, card): a SignRaw rides it.
    EXPECT_NO_THROW(static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller())));
}

TEST(Pkcs11Broker, LoginRejectedWhenAuthorizerDenies)
{
    struct DenyAll final : Authorizer
    {
        AuthorizationOutcome authorize(std::string_view, const CallerToken&) override
        {
            return AuthorizationOutcome::Denied;
        }
    };
    Harness h;
    DenyAll deny;
    Pkcs11Broker obj{Pkcs11Broker::Deps{
        .lease = h.lease,
        .authorizer = deny,
        .certDer = certDerSeam([&](const std::string&, const std::string&) { return h.certDerResult; }),
        .publicKey = publicKeySeam([&](const std::string&, const std::string&) { return h.publicKeyResult; }),
        .login = loginSeam([&](const std::string&) { return h.loginOutcome; }),
        .signRaw = cryptoSeam([&](const std::string&, const std::string&, std::span<const std::uint8_t>,
                                  const std::string&, const Pkcs11Broker::LeasePinState&) { return h.signResult; }),
        .decrypt = cryptoSeam([&](const std::string&, const std::string&, std::span<const std::uint8_t>,
                                  const std::string&, const Pkcs11Broker::LeasePinState&) { return h.decryptResult; }),
        .resolveCardKey = [&](const std::string&) { return h.cardKey; },
        .cachedCertificates = [](const std::string&) { return std::nullopt; },
        .now = [&]() { return h.clockNow; },
    }};
    try {
        static_cast<void>(callLogin(obj, kReader, appCaller()));
        FAIL() << "expected NotAuthorized";
    } catch (Pkcs11Broker::LoginOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::LoginOutcome::NotAuthorized);
    }
}

// An authority that makes a person decide (a polkit dialog) answers late. The
// broker must not wait for it: the thread calling login() dispatches every
// other request too. The synchronous answer here takes two seconds; the
// asynchronous one is held until the test releases it.
TEST(Pkcs11Broker, LoginDoesNotWaitForTheAuthority)
{
    struct SlowAuthority final : Authorizer
    {
        AuthorizationOutcome authorize(std::string_view, const CallerToken&) override
        {
            std::this_thread::sleep_for(std::chrono::seconds(2));
            return AuthorizationOutcome::Granted;
        }
        void authorizeAsync(std::string_view, const CallerToken&, Completion done) override
        {
            pending = std::move(done);
        }
        Completion pending;
    };
    Harness h;
    SlowAuthority slow;
    Pkcs11Broker obj{Pkcs11Broker::Deps{
        .lease = h.lease,
        .authorizer = slow,
        .certDer = certDerSeam([&](const std::string&, const std::string&) { return h.certDerResult; }),
        .publicKey = publicKeySeam([&](const std::string&, const std::string&) { return h.publicKeyResult; }),
        .login = loginSeam([&](const std::string&) {
            ++h.loginCalls;
            return h.loginOutcome;
        }),
        .signRaw = cryptoSeam([&](const std::string&, const std::string&, std::span<const std::uint8_t>,
                                  const std::string&, const Pkcs11Broker::LeasePinState&) { return h.signResult; }),
        .decrypt = cryptoSeam([&](const std::string&, const std::string&, std::span<const std::uint8_t>,
                                  const std::string&, const Pkcs11Broker::LeasePinState&) { return h.decryptResult; }),
        .resolveCardKey = [&](const std::string&) { return h.cardKey; },
        .cachedCertificates = [](const std::string&) { return std::nullopt; },
        .now = [&]() { return h.clockNow; },
    }};

    using LO = Pkcs11Broker::LoginOutcome;
    std::optional<std::uint32_t> granted;
    std::optional<LO> refused;
    const auto started = std::chrono::steady_clock::now();
    obj.login(kReader, appCaller(),
              Reply<LO, std::uint32_t>{[&](const std::uint32_t& idle) { granted = idle; },
                                       [&](LO outcome) { refused = outcome; }, LO::CardError});
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::milliseconds(500));
    EXPECT_FALSE(granted.has_value());
    EXPECT_FALSE(refused.has_value());
    EXPECT_EQ(h.loginCalls, 0);

    // Meanwhile another client is served.
    EXPECT_EQ(callCertDer(obj, kReader, kCertId, appCaller()), kDer);

    ASSERT_TRUE(slow.pending);
    slow.pending(AuthorizationOutcome::Granted);
    EXPECT_EQ(granted, std::optional<std::uint32_t>{600u});
    EXPECT_EQ(h.loginCalls, 1);
}

TEST(Pkcs11Broker, LoginCancelledByUserSurfacesCancelled)
{
    Harness h;
    h.loginOutcome = Pkcs11Broker::LoginOutcome::Cancelled;
    auto obj = h.make();
    try {
        static_cast<void>(callLogin(obj, kReader, appCaller()));
        FAIL() << "expected Cancelled";
    } catch (Pkcs11Broker::LoginOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::LoginOutcome::Cancelled);
    }
    // No lease was granted.
    EXPECT_FALSE(h.lease->isActive(Pkcs11::LeaseKey{.caller = CallerToken{":1.42"}, .card = *h.cardKey}, h.clockNow));
}

TEST(Pkcs11Broker, LogoutRevokesLease)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    obj.logout(kReader, appCaller());
    // SignRaw now fails not-logged-in.
    try {
        static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller()));
        FAIL() << "expected UserNotLoggedIn after logout";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::UserNotLoggedIn);
    }
}

// The answer a PKCS#11 module gives a loader that asks whether it is logged in.
TEST(Pkcs11Broker, LoginStateFollowsTheLease)
{
    Harness h;
    auto obj = h.make();
    EXPECT_FALSE(obj.loginActive(kReader, appCaller())) << "before the login";
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    EXPECT_TRUE(obj.loginActive(kReader, appCaller()));
    Pkcs11Broker::Caller other{.busName = CallerToken{":1.99"}, .label = "other"};
    EXPECT_FALSE(obj.loginActive(kReader, other)) << "another caller's lease is not this one's";
    obj.logout(kReader, appCaller());
    EXPECT_FALSE(obj.loginActive(kReader, appCaller())) << "after the logout";
}

// NSS asks every second. If asking counted as use, the lease would never idle out.
TEST(Pkcs11Broker, ALoginStateQueryDoesNotExtendTheLease)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller())); // t=0
    h.clockNow += minutes(9);
    EXPECT_TRUE(obj.loginActive(kReader, appCaller())); // asked at t=9
    h.clockNow += minutes(2);                           // t=11: 10 idle minutes since the login
    EXPECT_FALSE(obj.loginActive(kReader, appCaller()));
    try {
        static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller()));
        FAIL() << "the query at t=9 must not have kept the lease alive";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::UserNotLoggedIn);
    }
}

// Asking does not stand in for consent: what the lease records about the PIN
// is what it recorded before the question.
TEST(Pkcs11Broker, ALoginStateQueryLeavesTheVerifiedPinAlone)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    const Pkcs11::LeaseKey key{.caller = CallerToken{":1.42"}, .card = *h.cardKey};
    EXPECT_FALSE(h.lease->isPinVerified(key, kPinId));
    EXPECT_TRUE(obj.loginActive(kReader, appCaller()));
    EXPECT_FALSE(h.lease->isPinVerified(key, kPinId)) << "a query is not a verified PIN";
    h.lease->markPinVerified(key, kPinId);
    EXPECT_TRUE(obj.loginActive(kReader, appCaller()));
    EXPECT_TRUE(h.lease->isPinVerified(key, kPinId)) << "nor does it clear one";
}

TEST(Pkcs11Broker, LoginStateOfAnUnknownCardIsFalse)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    h.cardKey.reset();
    EXPECT_FALSE(obj.loginActive(kReader, appCaller()));
}

TEST(Pkcs11Broker, LogoutIsIdempotentWithNoCard)
{
    Harness h;
    h.cardKey = std::nullopt;
    auto obj = h.make();
    EXPECT_NO_THROW(obj.logout(kReader, appCaller()));
}

// --- SignRaw / Decrypt (lease-gated + audited) ----------------------------

TEST(Pkcs11Broker, SignRawWithoutLoginThrowsUserNotLoggedIn)
{
    Harness h;
    auto obj = h.make();
    try {
        static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller()));
        FAIL() << "expected UserNotLoggedIn";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::UserNotLoggedIn);
    }
    EXPECT_EQ(h.signCalls, 0) << "no card op without a lease";
}

TEST(Pkcs11Broker, SignRawWithinLeaseReturnsBytes)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    const auto sig = callSignRaw(obj, kReader, kCertId, kInput, appCaller());
    EXPECT_EQ(sig, (std::vector<std::uint8_t>{'S', 'I', 'G'}));
    EXPECT_EQ(h.signCalls, 1);
}

TEST(Pkcs11Broker, CryptoSeamReceivesTheCallerLabelAsRequester)
{
    // PIN-as-consent is the security model, so the prompt must name the app
    // asking. The host threads Caller::label into the crypto seam as the
    // requester — never blank — for both SignRaw and Decrypt.
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller()));
    EXPECT_EQ(h.capturedSignRequester, "firefox") << "SignRaw threads the caller label to the prompt";
    static_cast<void>(callDecrypt(obj, kReader, kCertId, kInput, appCaller()));
    EXPECT_EQ(h.capturedDecryptRequester, "firefox") << "Decrypt threads the caller label to the prompt";
}

TEST(Pkcs11Broker, SignRawTouchExtendsIdleClock)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller())); // grant at t=0
    h.clockNow += minutes(9);
    EXPECT_NO_THROW(static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller()))); // touch at t=9
    h.clockNow += minutes(9);                                                                    // t=18, < 9+10
    EXPECT_NO_THROW(static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller())))
        << "the touch at t=9 kept the lease alive past the original 10-min idle";
}

TEST(Pkcs11Broker, SignRawExpiredLeaseThrowsUserNotLoggedIn)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    h.clockNow += minutes(11); // past idle timeout, no intervening touch
    try {
        static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller()));
        FAIL() << "expected UserNotLoggedIn for an expired lease";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::UserNotLoggedIn);
    }
}

TEST(Pkcs11Broker, SignRawAuthFailedRevokesLease)
{
    Harness h;
    h.signResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::AuthFailed, {}};
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    try {
        static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller()));
        FAIL() << "expected AuthFailed";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::AuthFailed);
    }
    // Lease was revoked -> next op is not-logged-in (forces a re-prompt).
    h.signResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::Ok, {'S'}};
    try {
        static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller()));
        FAIL() << "expected UserNotLoggedIn after an auth-failure-revoked lease";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::UserNotLoggedIn);
    }
}

// --- runCrypto completion TOCTOU re-check ----------------------------------
// The per-reader worker skips the broker completion when the shutdown token is
// already cancelled, but a cancellation can land AFTER that check while the
// completion wrapper is in flight. The wrapper re-checks its value-captured
// token copy immediately before its AuthFailed lease revoke (its only raw
// broker deref) and skips the completion: no revoke, no reply — the dropped
// reply delivers its fail-closed fallback instead.
TEST(Pkcs11Broker, AuthFailedCompletionSkipsRevokeAndReplyWhenShutdownCancelsMidWindow)
{
    Harness h;
    LibreSCRS::CancelSource shutdown;
    h.shutdown = shutdown.token();
    h.signResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::AuthFailed, {}};
    // The cancel lands inside the seam — after the worker's own pre-completion
    // check would have passed, before the broker wrapper runs.
    h.onSignSeam = [&shutdown] { static_cast<void>(shutdown.requestCancel()); };
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    // The wrapper skips: what arrives is the dropped reply's fail-closed
    // fallback (CardError), never the AuthFailed the skipped completion carried.
    EXPECT_EQ(signRawMechanismOutcome(obj, Mechanism::RsaPkcs1Sign, appCaller()),
              Pkcs11Broker::CryptoOutcome::CardError);
    EXPECT_EQ(h.signCalls, 1) << "the seam ran; only the completion was skipped";
    // And the lease survived: the skipped wrapper never revoked it.
    EXPECT_TRUE(h.lease->isActive(Pkcs11::LeaseKey{.caller = CallerToken{":1.42"}, .card = *h.cardKey}, h.clockNow));
}

// The re-check must not misfire: with a wired-but-untripped token the AuthFailed
// completion behaves exactly as before (lease revoked, AuthFailed surfaced).
TEST(Pkcs11Broker, AuthFailedCompletionWithUntrippedShutdownTokenStillRevokesLease)
{
    Harness h;
    LibreSCRS::CancelSource shutdown;
    h.shutdown = shutdown.token();
    h.signResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::AuthFailed, {}};
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    EXPECT_EQ(signRawMechanismOutcome(obj, Mechanism::RsaPkcs1Sign, appCaller()),
              Pkcs11Broker::CryptoOutcome::AuthFailed);
    EXPECT_FALSE(h.lease->isActive(Pkcs11::LeaseKey{.caller = CallerToken{":1.42"}, .card = *h.cardKey}, h.clockNow));
}

TEST(Pkcs11Broker, DecryptWithinLeaseReturnsPlaintext)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    const auto pt = callDecrypt(obj, kReader, kCertId, kInput, appCaller());
    EXPECT_EQ(pt, (std::vector<std::uint8_t>{'P', 'T'}));
    EXPECT_EQ(h.decryptCalls, 1);
}

TEST(Pkcs11Broker, NamSignNotSupportedSurfacesNotSupported)
{
    // The NAM degraded path: the seam returns NotSupported (LmRawCrypto already
    // produces it for the pkcs15 family) -> the host raises Error.NotSupported,
    // which the module maps to CKR_FUNCTION_NOT_SUPPORTED.
    Harness h;
    h.signResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::NotSupported, {}};
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    try {
        static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller()));
        FAIL() << "expected NotSupported";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::NotSupported);
    }
}

TEST(Pkcs11Broker, NamDecryptNotSupportedSurfacesNotSupported)
{
    Harness h;
    h.decryptResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::NotSupported, {}};
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    try {
        static_cast<void>(callDecrypt(obj, kReader, kCertId, kInput, appCaller()));
        FAIL() << "expected NotSupported";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::NotSupported);
    }
}

TEST(Pkcs11Broker, LeaseScopedToCaller)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller())); // caller :1.42
    // A different caller has no lease for the same card.
    Pkcs11Broker::Caller other{.busName = CallerToken{":1.99"}, .label = "evil"};
    try {
        static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, other));
        FAIL() << "a different caller must not ride :1.42's lease";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::UserNotLoggedIn);
    }
}

// --- Mechanism + MechanismParams carried through the CryptoSeam -----------

// The wire SignRaw/Decrypt methods carry no mechanism, so ManagerObject supplies
// the constant RsaPkcs1Sign / RsaPkcs1Decrypt + MechParamsEmpty. Inject a RAW
// seam (not the cryptoSeam adapter) to observe the mechanism the broker forwards.
TEST(Pkcs11Broker, ForwardsRsaPkcs1MechanismToSeam)
{
    Harness h;
    Mechanism sawSign{Mechanism::EcdsaSign}; // sentinels != expected
    Mechanism sawDecrypt{Mechanism::EcdsaSign};
    bool signEmpty = false, decEmpty = false;
    Pkcs11Broker obj{Pkcs11Broker::Deps{
        .lease = h.lease,
        .authorizer = h.authz,
        .certDer = certDerSeam([&](const std::string&, const std::string&) { return h.certDerResult; }),
        .publicKey = publicKeySeam([&](const std::string&, const std::string&) { return h.publicKeyResult; }),
        .login = loginSeam([&](const std::string&) { return h.loginOutcome; }),
        .signRaw =
            [&](const std::string&, const std::string&, Mechanism m, const MechanismParams& p,
                std::span<const std::uint8_t>, const std::string&, const Pkcs11Broker::LeasePinState&,
                std::function<void(Pkcs11Broker::CryptoResult)> done) {
                sawSign = m;
                signEmpty = std::holds_alternative<MechParamsEmpty>(p);
                done(h.signResult);
            },
        .decrypt =
            [&](const std::string&, const std::string&, Mechanism m, const MechanismParams& p,
                std::span<const std::uint8_t>, const std::string&, const Pkcs11Broker::LeasePinState&,
                std::function<void(Pkcs11Broker::CryptoResult)> done) {
                sawDecrypt = m;
                decEmpty = std::holds_alternative<MechParamsEmpty>(p);
                done(h.decryptResult);
            },
        .resolveCardKey = [&](const std::string&) { return h.cardKey; },
        .cachedCertificates = [](const std::string&) { return std::nullopt; },
        .now = [&]() { return h.clockNow; }}};
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    static_cast<void>(callSignRaw(obj, kReader, kCertId, kInput, appCaller()));
    static_cast<void>(callDecrypt(obj, kReader, kCertId, kInput, appCaller()));
    EXPECT_EQ(sawSign, Mechanism::RsaPkcs1Sign);
    EXPECT_EQ(sawDecrypt, Mechanism::RsaPkcs1Decrypt);
    EXPECT_TRUE(signEmpty);
    EXPECT_TRUE(decEmpty);
}

// Mechanism gate: the SignRaw path wires the sign primitives (RsaPkcs1Sign,
// Sha256RsaPkcs1Sign, EcdsaSign, the three RsaPss*Sign); Decrypt wires
// RsaPkcs1Decrypt. Any arm
// outside the wired set is rejected NotSupported BEFORE the seam runs, so a
// mechanism of another path can never be silently executed as the seam's
// default primitive. The gate precedes the lease touch, so a live lease does
// not let such an arm through.
TEST(Pkcs11Broker, SignRawRejectsNonWiredMechanismNotSupported)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller())); // a live lease would otherwise allow the op
    // A decryption is not a signature, even with the same RSA key.
    EXPECT_EQ(signRawMechanismOutcome(obj, Mechanism::RsaPkcs1Decrypt, appCaller()),
              Pkcs11Broker::CryptoOutcome::NotSupported);
    // ECDH derive is a private-key op but not a sign primitive — still rejected.
    EXPECT_EQ(signRawMechanismOutcome(obj, Mechanism::EcdhDerive, appCaller()),
              Pkcs11Broker::CryptoOutcome::NotSupported);
    EXPECT_EQ(h.signCalls, 0) << "the seam must never run for a non-wired mechanism";
}

// The EcdsaSign (CKM_ECDSA) arm IS wired end to end: it passes the mechanism
// gate, rides the lease exactly like the RSA sign, reaches the seam, and
// returns the seam's bytes — no NotSupported. This pins the broker half of EC
// signing so a future gate change cannot silently re-close the arm.
TEST(Pkcs11Broker, SignRawAcceptsEcdsaMechanismEndToEnd)
{
    Harness h;
    Mechanism sawSign{Mechanism::RsaPkcs1Sign}; // sentinel != expected
    Pkcs11Broker obj{Pkcs11Broker::Deps{
        .lease = h.lease,
        .authorizer = h.authz,
        .certDer = certDerSeam([&](const std::string&, const std::string&) { return h.certDerResult; }),
        .publicKey = publicKeySeam([&](const std::string&, const std::string&) { return h.publicKeyResult; }),
        .login = loginSeam([&](const std::string&) { return h.loginOutcome; }),
        .signRaw =
            [&](const std::string&, const std::string&, Mechanism m, const MechanismParams&,
                std::span<const std::uint8_t>, const std::string&, const Pkcs11Broker::LeasePinState&,
                std::function<void(Pkcs11Broker::CryptoResult)> done) {
                ++h.signCalls;
                sawSign = m;
                done(h.signResult); // Ok / {'S','I','G'}
            },
        .decrypt = [&](const std::string&, const std::string&, Mechanism, const MechanismParams&,
                       std::span<const std::uint8_t>, const std::string&, const Pkcs11Broker::LeasePinState&,
                       std::function<void(Pkcs11Broker::CryptoResult)> done) { done(h.decryptResult); },
        .resolveCardKey = [&](const std::string&) { return h.cardKey; },
        .cachedCertificates = [](const std::string&) { return std::nullopt; },
        .now = [&]() { return h.clockNow; }}};
    static_cast<void>(callLogin(obj, kReader, appCaller()));

    EXPECT_EQ(signRawMechanismOutcome(obj, Mechanism::EcdsaSign, appCaller()), Pkcs11Broker::CryptoOutcome::Ok);
    EXPECT_EQ(h.signCalls, 1) << "the seam must run for the wired ECDSA arm";
    EXPECT_EQ(sawSign, Mechanism::EcdsaSign) << "the broker forwards CKM_ECDSA to the seam unchanged";
}

// A card that hashes on-card is asked for exactly that mechanism.
TEST(Pkcs11Broker, SignRawForwardsTheHashOnCardMechanism)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    EXPECT_EQ(signRawMechanismOutcome(obj, Mechanism::Sha256RsaPkcs1Sign, appCaller()),
              Pkcs11Broker::CryptoOutcome::Ok);
    EXPECT_EQ(h.signCalls, 1);
}

// The three RSA-PSS mechanisms are signatures like the others: each reaches
// the seam as itself, on empty parameters, and only under a live lease.
TEST(Pkcs11Broker, SignRawForwardsEachRsaPssMechanismAsItself)
{
    Harness h;
    std::vector<Mechanism> saw;
    bool allEmpty = true;
    Pkcs11Broker obj{Pkcs11Broker::Deps{
        .lease = h.lease,
        .authorizer = h.authz,
        .certDer = certDerSeam([&](const std::string&, const std::string&) { return h.certDerResult; }),
        .publicKey = publicKeySeam([&](const std::string&, const std::string&) { return h.publicKeyResult; }),
        .login = loginSeam([&](const std::string&) { return h.loginOutcome; }),
        .signRaw =
            [&](const std::string&, const std::string&, Mechanism m, const MechanismParams& p,
                std::span<const std::uint8_t>, const std::string&, const Pkcs11Broker::LeasePinState&,
                std::function<void(Pkcs11Broker::CryptoResult)> done) {
                saw.push_back(m);
                allEmpty = allEmpty && std::holds_alternative<MechParamsEmpty>(p);
                done(h.signResult);
            },
        .decrypt = [&](const std::string&, const std::string&, Mechanism, const MechanismParams&,
                       std::span<const std::uint8_t>, const std::string&, const Pkcs11Broker::LeasePinState&,
                       std::function<void(Pkcs11Broker::CryptoResult)> done) { done(h.decryptResult); },
        .resolveCardKey = [&](const std::string&) { return h.cardKey; },
        .cachedCertificates = [](const std::string&) { return std::nullopt; },
        .now = [&]() { return h.clockNow; }}};
    const std::vector<Mechanism> pss{Mechanism::RsaPssSha256Sign, Mechanism::RsaPssSha384Sign,
                                     Mechanism::RsaPssSha512Sign};
    for (const Mechanism m : pss) {
        EXPECT_EQ(signRawMechanismOutcome(obj, m, appCaller()), Pkcs11Broker::CryptoOutcome::UserNotLoggedIn)
            << "no lease, no signature";
    }
    EXPECT_TRUE(saw.empty()) << "the seam never runs without a lease";
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    for (const Mechanism m : pss) {
        EXPECT_EQ(signRawMechanismOutcome(obj, m, appCaller()), Pkcs11Broker::CryptoOutcome::Ok);
    }
    EXPECT_EQ(saw, pss) << "each mechanism reaches the seam unchanged, never as another";
    EXPECT_TRUE(allEmpty);
}

// A wrong PIN under an RSA-PSS signature ends the lease, as under any other.
TEST(Pkcs11Broker, AnAuthFailureUnderRsaPssRevokesTheLease)
{
    Harness h;
    h.signResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::AuthFailed, {}};
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    EXPECT_EQ(signRawMechanismOutcome(obj, Mechanism::RsaPssSha384Sign, appCaller()),
              Pkcs11Broker::CryptoOutcome::AuthFailed);
    EXPECT_EQ(h.signCalls, 1);
    EXPECT_FALSE(h.lease->isActive(Pkcs11::LeaseKey{.caller = CallerToken{":1.42"}, .card = *h.cardKey}, h.clockNow));
}

// An RSA-PSS signature is not a decryption: that path refuses all three before
// its seam runs.
TEST(Pkcs11Broker, DecryptRefusesTheRsaPssMechanisms)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    for (const Mechanism m : {Mechanism::RsaPssSha256Sign, Mechanism::RsaPssSha384Sign, Mechanism::RsaPssSha512Sign}) {
        EXPECT_EQ(decryptMechanismOutcome(obj, m, appCaller()), Pkcs11Broker::CryptoOutcome::NotSupported);
    }
    EXPECT_EQ(h.decryptCalls, 0);
}

// A request the key refuses is the caller's mistake, not the card's: it
// reaches the caller as such and the lease stays.
TEST(Pkcs11Broker, AnInvalidInputKeepsTheLease)
{
    Harness h;
    h.signResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::InvalidInput, {}};
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    EXPECT_EQ(signRawMechanismOutcome(obj, Mechanism::EcdsaSign, appCaller()),
              Pkcs11Broker::CryptoOutcome::InvalidInput);
    h.signResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::Ok, {'S'}};
    EXPECT_EQ(signRawMechanismOutcome(obj, Mechanism::EcdsaSign, appCaller()), Pkcs11Broker::CryptoOutcome::Ok)
        << "no new login was needed";
}

TEST(Pkcs11Broker, DecryptRejectsNonWiredMechanismNotSupported)
{
    Harness h;
    auto obj = h.make();
    static_cast<void>(callLogin(obj, kReader, appCaller()));
    EXPECT_EQ(decryptMechanismOutcome(obj, Mechanism::EcdhDerive, appCaller()),
              Pkcs11Broker::CryptoOutcome::NotSupported);
    // The wired SIGN arm is not a decrypt arm either — cross-arm requests fail closed.
    EXPECT_EQ(decryptMechanismOutcome(obj, Mechanism::RsaPkcs1Sign, appCaller()),
              Pkcs11Broker::CryptoOutcome::NotSupported);
    EXPECT_EQ(h.decryptCalls, 0) << "the seam must never run for a non-wired mechanism";
}

// A Reply dropped without ever being fulfilled (worker op torn down mid-flight)
// MUST deliver its fallback Outcome from the last owner's destructor — the
// fail-closed guarantee that stops a client hanging forever. This is the
// neutral-Outcome analogue of the old fail-closed communication-error dtor.
TEST(Pkcs11Broker, DroppedReplyDeliversFallbackOutcomeFailClosed)
{
    std::optional<Pkcs11Broker::CryptoOutcome> got;
    {
        Reply<Pkcs11Broker::CryptoOutcome, std::vector<std::uint8_t>> reply{
            [](const std::vector<std::uint8_t>&) {}, [&got](Pkcs11Broker::CryptoOutcome oc) { got = oc; },
            Pkcs11Broker::CryptoOutcome::CardError};
    } // dropped unfulfilled
    ASSERT_TRUE(got.has_value());
    EXPECT_EQ(*got, Pkcs11Broker::CryptoOutcome::CardError);
}

// --- Broker ownership + Deps-seam building inside AgentCore ----------------
// AgentCore now OWNS the Pkcs11Broker and builds its Deps seams from its own
// scheduler / prompt gate / credential cache plus the injected reader/card
// resolution seams. These cases prove the aggregate hands out a live broker
// whose gates are wired to those injected seams. Hermetic: the reader seam
// returns nullopt so no worker is ever enqueued (no PC/SC, no card).

namespace {

namespace fs = std::filesystem;

// The base CapabilityResolver's defaulted virtuals already model the
// empty-candidate resolver a bus-free wiring test needs.
class NeutralResolver final : public CapabilityResolver
{};

// Owns the borrowed collaborators + config dir alongside the AgentCore under
// test, with the two card-resolution seams supplied per case.
struct CoreHarness
{
    fs::path dir;
    NeutralResolver resolver;
    FakeAuthorizer authorizer;
    std::shared_ptr<Operations::FakePrompter> prompter{std::make_shared<Operations::FakePrompter>()};
    AgentCore core;

    CoreHarness(const char* tag, ResolveReaderCard resolveReaderCard, Pkcs11Broker::ResolveCardKeySeam resolveCardKey)
        : dir(fs::temp_directory_path() / (std::string{"libreagent-broker-core-"} + tag)),
          core(resolver, authorizer, prompter, dir / "agent.conf", dir / "cache", std::move(resolveReaderCard),
               std::move(resolveCardKey))
    {}
    ~CoreHarness()
    {
        fs::remove_all(dir);
    }
};

ResolveReaderCard noCardReader()
{
    return [](const std::string&) -> std::optional<ReaderCard> { return std::nullopt; };
}

} // namespace

TEST(Pkcs11BrokerOwnedByAgentCore, UnknownCardWhenResolveCardKeyEmpty)
{
    // No card present per the broker's card gate -> UnknownCard, without ever
    // reaching AgentCore's certDer seam.
    CoreHarness h{"unknown", noCardReader(),
                  [](const std::string&) -> std::optional<ObjectId> { return std::nullopt; }};
    try {
        static_cast<void>(callCertDer(h.core.pkcs11(), kReader, kCertId, appCaller()));
        FAIL() << "expected UnknownCard";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::UnknownCard);
    }
}

TEST(Pkcs11BrokerOwnedByAgentCore, CertDerKeyNotFoundWhenReaderUnresolved)
{
    // Card present (broker gate passes) but AgentCore's certDer seam finds no
    // reader routing -> nullopt export -> KeyNotFound. Proves the certDer seam is
    // wired to the injected reader resolver.
    CoreHarness h{"certkeynf", noCardReader(), [](const std::string&) { return std::optional<ObjectId>{ObjectId{7}}; }};
    try {
        static_cast<void>(callCertDer(h.core.pkcs11(), kReader, kCertId, appCaller()));
        FAIL() << "expected KeyNotFound";
    } catch (Pkcs11Broker::CryptoOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::CryptoOutcome::KeyNotFound);
    }
}

TEST(Pkcs11BrokerOwnedByAgentCore, LoginCardErrorWhenReaderUnresolved)
{
    // Card present + authorized (broker gates pass) but AgentCore's login seam
    // finds no reader routing -> CardError. Proves the login seam is wired to the
    // injected reader resolver.
    CoreHarness h{"logincarderr", noCardReader(),
                  [](const std::string&) { return std::optional<ObjectId>{ObjectId{7}}; }};
    try {
        static_cast<void>(callLogin(h.core.pkcs11(), kReader, appCaller()));
        FAIL() << "expected CardError";
    } catch (Pkcs11Broker::LoginOutcome oc) {
        EXPECT_EQ(oc, Pkcs11Broker::LoginOutcome::CardError);
    }
}

// --- Derive ---------------------------------------------------------------

// Only ECDH with CKD_NULL and no shared data is run; the point is what the seam gets.
TEST(Pkcs11Broker, DeriveRunsCkdNullOnly)
{
    Harness h;
    auto obj = h.make();
    callLogin(obj, kReader, appCaller());
    const std::vector<std::uint8_t> point(97, 0x04);
    EXPECT_EQ(deriveOutcome(obj, MechParamsEcdh{.peerPublicPoint = point, .kdf = 2, .sharedData = {}}),
              Pkcs11Broker::CryptoOutcome::NotSupported);
    EXPECT_EQ(deriveOutcome(obj, MechParamsEcdh{.peerPublicPoint = point, .kdf = kEcdhKdfNull, .sharedData = {0x01}}),
              Pkcs11Broker::CryptoOutcome::NotSupported);
    EXPECT_EQ(deriveOutcome(obj, MechParamsEmpty{}), Pkcs11Broker::CryptoOutcome::NotSupported);
    EXPECT_EQ(h.deriveCalls, 0);
    EXPECT_EQ(deriveOutcome(obj, MechParamsEcdh{.peerPublicPoint = point, .kdf = kEcdhKdfNull, .sharedData = {}}),
              Pkcs11Broker::CryptoOutcome::Ok);
    EXPECT_EQ(h.capturedDerivePoint, point);
}

TEST(Pkcs11Broker, DeriveIsLeaseGatedLikeASignature)
{
    Harness h;
    auto obj = h.make();
    EXPECT_EQ(deriveOutcome(obj, MechParamsEcdh{.peerPublicPoint = {0x04}, .kdf = kEcdhKdfNull, .sharedData = {}}),
              Pkcs11Broker::CryptoOutcome::UserNotLoggedIn);
    EXPECT_EQ(h.deriveCalls, 0);
}

TEST(Pkcs11Broker, ARefusedPointKeepsTheLease)
{
    Harness h;
    h.deriveResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::InvalidInput, {}};
    auto obj = h.make();
    callLogin(obj, kReader, appCaller());
    const MechParamsEcdh params{.peerPublicPoint = {0x04}, .kdf = kEcdhKdfNull, .sharedData = {}};
    EXPECT_EQ(deriveOutcome(obj, params), Pkcs11Broker::CryptoOutcome::InvalidInput);
    h.deriveResult = Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::Ok, {0x5A}};
    EXPECT_EQ(deriveOutcome(obj, params), Pkcs11Broker::CryptoOutcome::Ok);
}

// A host that routes a derive but wires no seam for it answers NotSupported:
// never an exception out of the bus thread, never a lease touched.
TEST(Pkcs11Broker, AnUnwiredDeriveIsNotSupported)
{
    Harness h;
    h.wireDerive = false;
    auto obj = h.make();
    callLogin(obj, kReader, appCaller());
    Pkcs11Broker::CryptoOutcome outcome{Pkcs11Broker::CryptoOutcome::Ok};
    EXPECT_NO_THROW(
        outcome = deriveOutcome(obj, MechParamsEcdh{.peerPublicPoint = {0x04}, .kdf = kEcdhKdfNull, .sharedData = {}}));
    EXPECT_EQ(outcome, Pkcs11Broker::CryptoOutcome::NotSupported);
}
