// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// A hot certificate cache serves ReadCertificates from RAM without opening a
// session or running the cert reader (mirrors GetPhotoOperation's cache-hit
// contract).

#include "AllowAllAuthorizer.h"
#include "TestCertMint.h"
#include "util/Sha256Hex.h"
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/operations/ReadCertificatesOperation.h>

#include "fakes/FakeCardViewSource.h"
#include <LibreSCRS/Agent/pkcs11/LeaseManager.h>
#include <LibreSCRS/Agent/pkcs11/Pkcs11Broker.h>

#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <gtest/gtest.h>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;

namespace {

// Stateless beyond its record of reads; shared by every operation here.
FakeCardViewSource& cardViews()
{
    static FakeCardViewSource source;
    return source;
}

struct EmittedFinish
{
    std::uint32_t status;
    std::uint32_t errorCode;
};

class FakeOperationChannel final : public OperationChannel
{
public:
    void emitFinished(OperationStatus status, ErrorCode errorCode, std::string_view, std::string_view) noexcept override
    {
        finishes.push_back({static_cast<std::uint32_t>(status), static_cast<std::uint32_t>(errorCode)});
    }
    void emitPropertiesChanged() noexcept override {}
    bool emitResult(const ResultPayload& result) noexcept override
    {
        if (const auto* certs = std::get_if<std::vector<CertSnapshot>>(&result)) {
            captured = *certs;
        }
        if (onResult) {
            onResult();
        }
        return deliver;
    }
    bool deliver = true;            ///< false models a channel that fails to encode or post
    std::function<void()> onResult; ///< runs as the result is emitted, before Finished
    std::vector<EmittedFinish> finishes;
    std::optional<std::vector<CertSnapshot>> captured;
};

std::vector<CertSnapshot> certsFixture()
{
    CertSnapshot cert;
    cert.certId = "abc123";
    cert.signingCapable = true;
    std::vector<CertSnapshot> certs;
    certs.push_back(std::move(cert));
    return certs;
}

// Holder whose factory fails the test if invoked: the cache-hot path must never
// acquire a session.
inline std::unique_ptr<CardSessionHolder> makeUnusedHolder()
{
    auto factory = [](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        ADD_FAILURE() << "holder must not open a session when the cert cache is hot";
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [](std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) { return CandidateList{}; };
    return std::make_unique<CardSessionHolder>("Unused", std::move(factory), std::move(resolver));
}

class UnusedCertReader final : public CertificateReader
{
public:
    CertReadOutcome read(const CardView&) override
    {
        ADD_FAILURE() << "certReader must not run when the cert cache is hot";
        return CertReadOutcome{};
    }
};

// A trust verifier that fails the test if invoked -- the cache-hit path must
// never re-derive a verdict for an already-cached (already-verdicted) cert.
class UnusedTrustVerifier final : public TrustVerifier
{
public:
    TrustVerdict verify(std::span<const std::uint8_t>, std::span<const std::vector<std::uint8_t>>) override
    {
        ADD_FAILURE() << "trustVerifier must not run when the cert cache is hot";
        return TrustVerdict{};
    }
};

// Deterministic fixed-verdict fake for the cold-read path, which is not this
// test's concern (CertReadFlowTest owns the verdict-mapping matrix).
class FixedTrustVerifier final : public TrustVerifier
{
public:
    TrustVerdict verify(std::span<const std::uint8_t>, std::span<const std::vector<std::uint8_t>>) override
    {
        return TrustVerdict{CertTrustStatus::Unknown, {}};
    }
};

class UnusedPrompter final : public PrompterClientBase
{
public:
    PromptResult requestPin(const PromptOptions&) override
    {
        return {};
    }
    PromptResult requestCan(const PromptOptions&) override
    {
        return {};
    }
    PromptResult requestMrz(const PromptOptions&) override
    {
        return {};
    }
};

// A working holder that opens a detached session and resolves no candidates, so a
// COLD read reaches the fake reader and succeeds (mirrors CertReadFlowTest).
inline std::unique_ptr<CardSessionHolder> makeWorkingHolder()
{
    auto factory = [](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [](std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) { return CandidateList{}; };
    return std::make_unique<CardSessionHolder>("FakeReader", std::move(factory), std::move(resolver));
}

// A reader that returns a fixed successful outcome — drives the populate path.
class OkCertReader final : public CertificateReader
{
public:
    explicit OkCertReader(std::vector<CertSnapshot> certs) : m_certs(std::move(certs)) {}
    CertReadOutcome read(const CardView&) override
    {
        return CertReadOutcome{CertReadOutcome::Status::Ok, m_certs, {}};
    }

private:
    std::vector<CertSnapshot> m_certs;
};

} // namespace

TEST(ReadCertificatesOperation, CacheHitSkipsFlowAndEmitsCertificates)
{
    CardReadCache readCache;
    readCache.putCertificates("card-A", certsFixture(), {});
    auto holder = makeUnusedHolder();
    UnusedCertReader certReader;
    UnusedTrustVerifier trustVerifier;
    UnusedPrompter prompter;
    PromptSerializer serializer;
    CredentialCache credCache;

    auto adaptor = std::make_unique<FakeOperationChannel>();
    auto* raw = adaptor.get();

    auto state = std::make_shared<OperationState>();
    ReadCertificatesOperation op(std::move(adaptor),
                                 ReadCertificatesOperation::Deps{
                                     .holder = holder.get(),
                                     .cardViews = cardViews(),
                                     .certReader = certReader,
                                     .trustVerifier = trustVerifier,
                                     .prompter = prompter,
                                     .serializer = serializer,
                                     .credentials = credCache,
                                     .readCache = readCache,
                                     .cardKey = "card-A",
                                     .readerName = "FakeReader",
                                     .requester = "test",
                                     .artifact = "certificates",
                                     .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
                                 },
                                 state);
    op.runOnWorker();

    ASSERT_EQ(raw->finishes.size(), 1u);
    EXPECT_EQ(raw->finishes[0].status, static_cast<std::uint32_t>(OperationStatus::Ok));
    ASSERT_TRUE(raw->captured.has_value());
    ASSERT_EQ(raw->captured->size(), 1u);
    EXPECT_EQ(raw->captured->front().certId, "abc123");
}

// A cold read (empty cache) runs the flow and POPULATES the cache — this op owns
// its own cache-write, so a dropped putCertificates would silently re-walk the
// card forever with no other test failing.
TEST(ReadCertificatesOperation, ColdReadPopulatesTheCache)
{
    CardReadCache readCache; // starts cold
    auto holder = makeWorkingHolder();
    OkCertReader certReader(certsFixture());
    FixedTrustVerifier trustVerifier;
    UnusedPrompter prompter;
    PromptSerializer serializer;
    CredentialCache credCache;

    auto adaptor = std::make_unique<FakeOperationChannel>();
    auto* raw = adaptor.get();

    auto state = std::make_shared<OperationState>();
    ReadCertificatesOperation op(std::move(adaptor),
                                 ReadCertificatesOperation::Deps{
                                     .holder = holder.get(),
                                     .cardViews = cardViews(),
                                     .certReader = certReader,
                                     .trustVerifier = trustVerifier,
                                     .prompter = prompter,
                                     .serializer = serializer,
                                     .credentials = credCache,
                                     .readCache = readCache,
                                     .cardKey = "card-A",
                                     .readerName = "FakeReader",
                                     .requester = "test",
                                     .artifact = "certificates",
                                     .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
                                 },
                                 state);

    ASSERT_FALSE(readCache.getCertificates("card-A").has_value()) << "cache starts cold";
    op.runOnWorker();

    ASSERT_EQ(raw->finishes.size(), 1u);
    EXPECT_EQ(raw->finishes[0].status, static_cast<std::uint32_t>(OperationStatus::Ok));
    auto cached = readCache.getCertificates("card-A");
    ASSERT_TRUE(cached.has_value()) << "a successful cold read must populate the cache";
    ASSERT_EQ(cached->size(), 1u);
    EXPECT_EQ(cached->front().certId, "abc123");
}

// A result the channel fails to deliver must not finish Ok, on the cold read
// and on the cache hit that follows it.
TEST(ReadCertificatesOperation, UndeliveredResultFinishesErrorOnColdReadAndCacheHit)
{
    CardReadCache readCache;
    auto holder = makeWorkingHolder();
    OkCertReader certReader(certsFixture());
    FixedTrustVerifier trustVerifier;
    UnusedPrompter prompter;
    PromptSerializer serializer;
    CredentialCache credCache;

    for (int run = 0; run < 2; ++run) {
        auto adaptor = std::make_unique<FakeOperationChannel>();
        adaptor->deliver = false;
        auto* raw = adaptor.get();
        ReadCertificatesOperation op(std::move(adaptor),
                                     ReadCertificatesOperation::Deps{
                                         .holder = holder.get(),
                                         .cardViews = cardViews(),
                                         .certReader = certReader,
                                         .trustVerifier = trustVerifier,
                                         .prompter = prompter,
                                         .serializer = serializer,
                                         .credentials = credCache,
                                         .readCache = readCache,
                                         .cardKey = "card-A",
                                         .readerName = "FakeReader",
                                         .requester = "test",
                                         .artifact = "certificates",
                                         .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
                                     },
                                     std::make_shared<OperationState>());
        op.runOnWorker();
        ASSERT_EQ(raw->finishes.size(), 1u) << "run " << run;
        EXPECT_EQ(raw->finishes[0].status, static_cast<std::uint32_t>(OperationStatus::Error));
        EXPECT_EQ(raw->finishes[0].errorCode, static_cast<std::uint32_t>(ErrorCode::CommunicationError));
        EXPECT_TRUE(readCache.getCertificates("card-A").has_value()) << "run " << run;
    }
}

// --- which keys sign RSA-PSS, answered from what a real read left behind ------

namespace {

// A card plugin that counts every read of the card's certificates and can be
// told to fail from a given read on.
class CountingCertPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    explicit CountingCertPlugin(std::vector<LibreSCRS::Plugin::CertificateData> certs,
                                std::vector<LibreSCRS::Plugin::KeyData> keys)
        : m_certs(std::move(certs)), m_keys(std::move(keys))
    {
        setIdentity("opensc", 0);
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return LibreSCRS::Plugin::CardCapabilities::PKI;
    }
    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        return {};
    }

    mutable int m_readCalls = 0;
    mutable int m_keyReadCalls = 0;
    int m_throwFromRead = 0; ///< 0: never; n: the n-th read and every later one throws

protected:
    std::vector<LibreSCRS::Plugin::CertificateData>
    doReadCertificates(LibreSCRS::SmartCard::CardSession&) const override
    {
        ++m_readCalls;
        if (m_throwFromRead != 0 && m_readCalls >= m_throwFromRead) {
            throw std::runtime_error{"stub: the card is gone"};
        }
        return m_certs;
    }
    std::vector<LibreSCRS::Plugin::KeyData> doReadKeys(LibreSCRS::SmartCard::CardSession&) const override
    {
        ++m_keyReadCalls;
        return m_keys;
    }
    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession&, GroupCallback) const override
    {
        return LibreSCRS::Plugin::ReadResult::communicationError(LibreSCRS::Auth::ErrorKeys::genericComm());
    }

private:
    std::vector<LibreSCRS::Plugin::CertificateData> m_certs;
    std::vector<LibreSCRS::Plugin::KeyData> m_keys;
};

// Pairs the certificate with a key on the card and returns that key's record.
// `tag` tells one key of a card from another.
LibreSCRS::Plugin::KeyData keyOnTheCardFor(LibreSCRS::Plugin::CertificateData& cd, std::uint8_t tag)
{
    LibreSCRS::Plugin::KeyData key;
    key.id.bytes.fill(tag);
    // Used without a PIN: the plugin reads keys and presents no PIN, so this
    // is a key it can run an operation with, and the listing describes it.
    key.protection = LibreSCRS::Plugin::KeyProtection::None;
    cd.pairing = LibreSCRS::Plugin::Pairing::Proven;
    cd.key = key.id;
    return key;
}

// A holder whose session resolves to @p plugin, so the read reaches it through
// the real certificate reader.
std::unique_ptr<CardSessionHolder> makeHolderOver(std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin)
{
    auto factory = [](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [plugin = std::move(plugin)](std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) {
        return CandidateList{plugin};
    };
    return std::make_unique<CardSessionHolder>("FakeReader", std::move(factory), std::move(resolver));
}

// One real ReadCertificates over @p plugin into @p readCache; returns how it finished.
EmittedFinish readCertificatesThrough(const std::shared_ptr<CountingCertPlugin>& plugin, CardReadCache& readCache)
{
    auto holder = makeHolderOver(plugin);
    LmCertificateReader certReader;
    FixedTrustVerifier trustVerifier;
    UnusedPrompter prompter;
    PromptSerializer serializer;
    CredentialCache credCache;
    auto adaptor = std::make_unique<FakeOperationChannel>();
    auto* raw = adaptor.get();
    ReadCertificatesOperation op(std::move(adaptor),
                                 ReadCertificatesOperation::Deps{
                                     .holder = holder.get(),
                                     .cardViews = cardViews(),
                                     .certReader = certReader,
                                     .trustVerifier = trustVerifier,
                                     .prompter = prompter,
                                     .serializer = serializer,
                                     .credentials = credCache,
                                     .readCache = readCache,
                                     .cardKey = "card-A",
                                     .readerName = "FakeReader",
                                     .requester = "test",
                                     .artifact = "certificates",
                                     .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
                                 },
                                 std::make_shared<OperationState>());
    op.runOnWorker();
    EXPECT_EQ(raw->finishes.size(), 1u);
    return raw->finishes.empty() ? EmittedFinish{~0u, ~0u} : raw->finishes.front();
}

// The broker as the agent wires it for this question: the card in the reader,
// and that card's entry in @p readCache. Nothing else of it is used here.
Pkcs11Broker brokerOver(CardReadCache& readCache, AllowAllAuthorizer& authorizer)
{
    return Pkcs11Broker{Pkcs11Broker::Deps{
        .lease = std::make_shared<Pkcs11::LeaseManager>(Pkcs11::LeaseConfig{}),
        .authorizer = authorizer,
        .certDer = {},
        .publicKey = {},
        .login = {},
        .signRaw = {},
        .decrypt = {},
        .derive = {},
        .resolveCardKey = [](const std::string&) { return std::optional<ObjectId>{ObjectId{7}}; },
        .cachedCertificates = [&readCache](const std::string&) { return readCache.getCertificates("card-A"); },
    }};
}

const Pkcs11Broker::Caller kModule{.busName = CallerToken{":1.42"}, .label = "pkcs11-module"};

} // namespace

// After a read, the question is answered from what the read left in the cache:
// the plugin is not asked again -- not once, and not when it could no longer
// answer.
TEST(ReadCertificatesOperation, TheRsaPssAnswerComesFromTheReadNeverFromTheCard)
{
    namespace T = LibreSCRS::Agent::Test;
    LibreSCRS::Plugin::CertificateData signsPss;
    signsPss.derBytes = T::selfSignedCert(T::rsaKey().get(), "Pss", "critical,digitalSignature");
    LibreSCRS::Plugin::KeyData signsPssKey = keyOnTheCardFor(signsPss, 0x9A);
    signsPssKey.canSignPss = true;
    LibreSCRS::Plugin::CertificateData ec;
    ec.derBytes = T::selfSignedCert(T::ecKey("P-384").get(), "Ec", "critical,digitalSignature");
    LibreSCRS::Plugin::KeyData ecKey = keyOnTheCardFor(ec, 0x47);
    auto plugin = std::make_shared<CountingCertPlugin>(std::vector{signsPss, ec}, std::vector{signsPssKey, ecKey});

    CardReadCache readCache;
    AllowAllAuthorizer authorizer;
    auto broker = brokerOver(readCache, authorizer);
    const auto before = broker.pssCertificates("reader", kModule);
    ASSERT_FALSE(before.has_value());
    EXPECT_EQ(before.error(), Pkcs11Broker::CryptoOutcome::CardError) << "no read has completed yet";
    EXPECT_EQ(plugin->m_readCalls, 0) << "asking does not read the card";

    ASSERT_EQ(readCertificatesThrough(plugin, readCache).status, static_cast<std::uint32_t>(OperationStatus::Ok));
    const int readsOfTheOperation = plugin->m_readCalls;
    ASSERT_GE(readsOfTheOperation, 1);
    const int keyReadsOfTheOperation = plugin->m_keyReadCalls;
    ASSERT_GE(keyReadsOfTheOperation, 1) << "the RSA-PSS capability is the key's, read with the certificates";

    const std::vector<std::string> want{LibreSCRS::Agent::sha256Hex(signsPss.derBytes)};
    for (int i = 0; i < 3; ++i) {
        const auto ids = broker.pssCertificates("reader", kModule);
        ASSERT_TRUE(ids.has_value());
        EXPECT_EQ(*ids, want);
    }
    EXPECT_EQ(plugin->m_readCalls, readsOfTheOperation) << "the answer must not cost a read of the card";
    EXPECT_EQ(plugin->m_keyReadCalls, keyReadsOfTheOperation) << "nor a read of its keys";

    plugin->m_throwFromRead = readsOfTheOperation + 1; // the card would fail any further read
    const auto ids = broker.pssCertificates("reader", kModule);
    ASSERT_TRUE(ids.has_value());
    EXPECT_EQ(*ids, want);
    EXPECT_EQ(plugin->m_readCalls, readsOfTheOperation);
}

// A read the plugin fails ends as a read of a card with no certificate, and
// the question is answered the same way: an empty answer.
TEST(ReadCertificatesOperation, ARsaPssAnswerAfterAReadThePluginFailsIsEmpty)
{
    namespace T = LibreSCRS::Agent::Test;
    LibreSCRS::Plugin::CertificateData signsPss;
    signsPss.derBytes = T::selfSignedCert(T::rsaKey().get(), "Pss", "critical,digitalSignature");
    LibreSCRS::Plugin::KeyData signsPssKey = keyOnTheCardFor(signsPss, 0x9A);
    signsPssKey.canSignPss = true;
    auto plugin = std::make_shared<CountingCertPlugin>(std::vector{signsPss}, std::vector{signsPssKey});
    plugin->m_throwFromRead = 1;

    CardReadCache readCache;
    AllowAllAuthorizer authorizer;
    auto broker = brokerOver(readCache, authorizer);
    ASSERT_EQ(readCertificatesThrough(plugin, readCache).status, static_cast<std::uint32_t>(OperationStatus::Ok));
    const auto cached = readCache.getCertificates("card-A");
    ASSERT_TRUE(cached.has_value()) << "the completed read left its (empty) answer";
    EXPECT_TRUE(cached->empty());
    const auto ids = broker.pssCertificates("reader", kModule);
    ASSERT_TRUE(ids.has_value());
    EXPECT_TRUE(ids->empty());
}

// The read leaves each certificate's DER in the cache, found by its certId, and
// it is there by the time the client sees the result: a client that asks for a
// DER the moment it has the list is answered from the read, not from the card.
TEST(ReadCertificatesOperation, AReadLeavesEachCertificatesDerInTheCacheBeforeTheResult)
{
    namespace T = LibreSCRS::Agent::Test;
    LibreSCRS::Plugin::CertificateData rsa;
    rsa.derBytes = T::selfSignedCert(T::rsaKey().get(), "Rsa", "critical,digitalSignature");
    LibreSCRS::Plugin::KeyData rsaKey = keyOnTheCardFor(rsa, 0x9A);
    LibreSCRS::Plugin::CertificateData ec;
    ec.derBytes = T::selfSignedCert(T::ecKey("P-384").get(), "Ec", "critical,digitalSignature");
    LibreSCRS::Plugin::KeyData ecKey = keyOnTheCardFor(ec, 0x47);
    auto plugin = std::make_shared<CountingCertPlugin>(std::vector{rsa, ec}, std::vector{rsaKey, ecKey});
    const auto rsaId = LibreSCRS::Agent::sha256Hex(rsa.derBytes);
    const auto ecId = LibreSCRS::Agent::sha256Hex(ec.derBytes);

    CardReadCache readCache;
    auto holder = makeHolderOver(plugin);
    LmCertificateReader certReader;
    FixedTrustVerifier trustVerifier;
    UnusedPrompter prompter;
    PromptSerializer serializer;
    CredentialCache credCache;
    auto adaptor = std::make_unique<FakeOperationChannel>();
    auto* raw = adaptor.get();
    bool derAtResult = false;
    raw->onResult = [&] {
        const auto atResult = readCache.certificateDer("card-A", rsaId);
        derAtResult = atResult.has_value() && *atResult == rsa.derBytes;
    };
    ReadCertificatesOperation op(std::move(adaptor),
                                 ReadCertificatesOperation::Deps{
                                     .holder = holder.get(),
                                     .cardViews = cardViews(),
                                     .certReader = certReader,
                                     .trustVerifier = trustVerifier,
                                     .prompter = prompter,
                                     .serializer = serializer,
                                     .credentials = credCache,
                                     .readCache = readCache,
                                     .cardKey = "card-A",
                                     .readerName = "FakeReader",
                                     .requester = "test",
                                     .artifact = "certificates",
                                     .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
                                 },
                                 std::make_shared<OperationState>());
    op.runOnWorker();

    ASSERT_EQ(raw->finishes.size(), 1u);
    ASSERT_EQ(raw->finishes[0].status, static_cast<std::uint32_t>(OperationStatus::Ok));
    EXPECT_TRUE(derAtResult) << "the DER is in the cache before the result reaches the client";
    const auto rsaDer = readCache.certificateDer("card-A", rsaId);
    ASSERT_TRUE(rsaDer.has_value());
    EXPECT_EQ(*rsaDer, rsa.derBytes);
    const auto ecDer = readCache.certificateDer("card-A", ecId);
    ASSERT_TRUE(ecDer.has_value());
    EXPECT_EQ(*ecDer, ec.derBytes);
    EXPECT_EQ(plugin->m_readCalls, 1) << "one read of the card";
}
