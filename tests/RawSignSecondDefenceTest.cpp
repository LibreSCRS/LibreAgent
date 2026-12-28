// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// A raw signature leaves the agent only once the agent itself has checked it.
// The flow runs end to end over the scripted card: the production card view,
// preflight and sign operation, with real keys. A plugin that hands back a
// well-formed signature made by another key -- or a key record whose public
// key is not the key the request named -- gets its signature dropped, the
// key's PIN forgotten by the lease, and one device error: no second
// signature, no second PIN.
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/OperationBase.h> // OperationPhaseSink
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/pkcs11/Pkcs11Broker.h>
#include <LibreSCRS/Agent/util/HexEncode.h>
#include <LibreSCRS/Agent/value/PinIdText.h>
#include <LibreSCRS/Agent/value/SyncErrorTaxonomy.h>
#include "operations/CardView.h"    // resolveCardView
#include "operations/LmRawCrypto.h" // bindLmRawCrypto, signRaw
#include "operations/RawCryptoFlow.h"
#include "fakes/CardScenarios.h"
#include "fakes/FakeCardViewSource.h"
#include "fakes/FakeLogSink.h"
#include "fakes/ScriptedCardPlugin.h"

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/SignatureCheck.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
namespace S = LibreSCRS::Agent::Operations::CardScenarios;

namespace {

// The steps before the PIN go through the production seam, as the agent
// takes them; on the cards here the state calls for none.
CredentialManager& stepSeam()
{
    static LmCredentialManager seam;
    return seam;
}

using LibreSCRS::Plugin::SignMechanism;

// Answers every PIN window with the PIN of the card's key.
class CardPinPrompter final : public PrompterClientBase
{
public:
    int pinCalls = 0;
    PromptResult requestPin(const PromptOptions&) override
    {
        ++pinCalls;
        return PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{std::string{S::kPinValue}}, ""};
    }
    // The card asks for no channel secret; one asked for is a fault.
    PromptResult requestCan(const PromptOptions&) override
    {
        ADD_FAILURE() << "no channel secret is asked for";
        return {};
    }
    PromptResult requestMrz(const PromptOptions&) override
    {
        ADD_FAILURE() << "no channel secret is asked for";
        return {};
    }
};

class NullPhaseSink final : public OperationPhaseSink
{
public:
    void setPhase(std::uint32_t) noexcept override {}
};

// The scenario's card behind a held session, and a lease of its own. Every
// operation goes through the agent's own preflight and sign operation.
struct SigningRun
{
    explicit SigningRun(S::CardScenario scenario) : s(std::move(scenario))
    {
        auto factory = [session = s.session](const std::string&)
            -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
            return session;
        };
        auto resolver = [candidates = s.candidates()](std::span<const std::uint8_t>,
                                                      LibreSCRS::SmartCard::CardSession&) { return candidates; };
        holder = std::make_unique<CardSessionHolder>("scripted reader", std::move(factory), std::move(resolver));
    }

    S::CardScenario s;
    std::unique_ptr<CardSessionHolder> holder;
    FakeCardViewSource cardViews;
    CardPinPrompter prompter;
    PromptSerializer serializer;
    CredentialCache cache;
    NullPhaseSink phaseSink;
    LibreSCRS::CancelSource source;
    std::set<std::string> lease;
    std::vector<std::string> cleared;

    [[nodiscard]] std::string keyPinId() const
    {
        return pinIdText(s.pin).value_or("");
    }

    RawCryptoFlow::Result sign(Mechanism mechanism, std::span<const std::uint8_t> input)
    {
        RawCryptoFlowDeps deps{
            .holder = *holder,
            .cardViews = cardViews,
            .credentialManager = stepSeam(),
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .phaseSink = phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .key = s.key,
            .token = source.token(),
            .anyPinVerified = [this] { return !lease.empty(); },
            .isPinVerified = [this](const std::string& pinId) { return lease.contains(pinId); },
            .markPinVerified = [this](const std::string& pinId) { lease.insert(pinId); },
            .clearPinVerified =
                [this](const std::string& pinId) {
                    cleared.push_back(pinId);
                    lease.erase(pinId);
                },
            .allowPrompt = [] { return true; },
            .promptBudgetLeft = [] { return true; },
            .refusalGenerationAtPublish = PublishedRefusalGeneration{cache.refusalGenerationFor("card-A")},
        };
        bindLmRawCrypto(deps);
        RawCryptoFlow flow{std::move(deps)};
        return flow.run(mechanism, input);
    }

    [[nodiscard]] std::size_t signCalls() const
    {
        std::size_t n = 0;
        for (const auto& call : s.card->log.calls()) {
            n += call.entry == CardEntry::Sign ? 1U : 0U;
        }
        return n;
    }
};

const std::vector<std::uint8_t> kDigest(32, 0xA5);

// The first eight hex digits of the key's identity: what a log line may name.
std::string shortIdentity(const LibreSCRS::Plugin::KeyId& key)
{
    return toHex(std::span<const std::uint8_t>{key.bytes}.first(4), '\0', /*upper=*/false);
}

// The error lines the run logged.
std::vector<std::string> errorLines(const FakeLogSink& sink)
{
    std::vector<std::string> out;
    for (const auto& [level, line] : sink.lines) {
        if (level == LibreSCRS::log::Level::Error) {
            out.push_back(line);
        }
    }
    return out;
}

} // namespace

// A plugin that signs with another key and says Ok: the agent's own check
// catches it. The bytes are not returned, the answer is a device error, the
// key's PIN is no longer in the lease, and the log names the key -- by the
// start of its identity, with no signature, input or PIN in it.
TEST(RawSignSecondDefence, SignatureByAnotherKeyIsNotReturned)
{
    SigningRun run{S::pluginSignsWithAnotherKey()};
    FakeLogSink sink;
    sink.install();

    const auto result = run.sign(Mechanism::EcdsaSign, kDigest);

    EXPECT_EQ(result.outcome, RawCryptoFlow::Outcome::CardError);
    EXPECT_TRUE(result.bytes.empty()) << "a signature that does not verify never leaves the agent";
    EXPECT_EQ(run.signCalls(), 1U);
    EXPECT_EQ(run.prompter.pinCalls, 1);
    EXPECT_FALSE(run.lease.contains(run.keyPinId()));
    EXPECT_EQ(run.cleared, std::vector<std::string>{run.keyPinId()});
    EXPECT_FALSE(run.s.plugin().holdsDeposit(*run.s.session, run.s.pin)) << "the PIN is not left with the plugin";
    // At the edge: a device error, the one the wire calls CommunicationError.
    EXPECT_EQ(toSyncError(Pkcs11Broker::CryptoOutcome::CardError), Wire::SyncError::CommunicationError);

    const auto errors = errorLines(sink);
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].find(shortIdentity(run.s.key)), std::string::npos) << errors[0];
    EXPECT_EQ(errors[0].find(toHex(run.s.key.bytes, '\0', false)), std::string::npos) << "the start of it only";
    EXPECT_EQ(errors[0].find(toHex(kDigest, '\0', false)), std::string::npos);
    EXPECT_EQ(errors[0].find(S::kPinValue), std::string::npos);
}

// The key's PIN is verified in the lease, so the operation runs without a
// prompt. A signature that then fails the check is not taken for a lost
// channel: exactly one sign, no prompt after it, no retry. A card that signs
// with the wrong key does not get the PIN again.
TEST(RawSignSecondDefence, FailedVerificationOnALeaseIsNotRetried)
{
    SigningRun run{S::operationalPinActiveKey()};
    ASSERT_EQ(run.sign(Mechanism::EcdsaSign, kDigest).outcome, RawCryptoFlow::Outcome::Ok);
    ASSERT_TRUE(run.lease.contains(run.keyPinId()));
    ASSERT_EQ(run.prompter.pinCalls, 1);

    run.s.card->signFault = SignFault::SignsWithAnotherKey;
    run.s.card->otherKey = testKey(TestKeyAlgorithm::EcP256, 9);
    run.s.card->log.clear();
    const std::size_t readsBefore = run.cardViews.reads.size();
    const auto result = run.sign(Mechanism::EcdsaSign, kDigest);

    EXPECT_EQ(result.outcome, RawCryptoFlow::Outcome::CardError);
    EXPECT_TRUE(result.bytes.empty());
    EXPECT_EQ(run.signCalls(), 1U) << "no second signature";
    EXPECT_EQ(run.prompter.pinCalls, 1) << "no prompt after the failed check";
    EXPECT_EQ(run.cardViews.reads.size(), readsBefore + 1) << "the card is not read again for a recovery";
    EXPECT_FALSE(run.lease.contains(run.keyPinId()));
    EXPECT_EQ(run.cleared, std::vector<std::string>{run.keyPinId()});
    EXPECT_FALSE(run.s.plugin().holdsDeposit(*run.s.session, run.s.pin));
    EXPECT_EQ(run.s.card->pin(run.s.pin).retriesLeft, run.s.card->pin(run.s.pin).retriesMax);
}

// Another application blocks the PIN between two signatures of one lease. The
// lease saves the holder a prompt, never the card a question: the second
// signature is refused with nothing presented.
TEST(RawSignSecondDefence, APinBlockedBetweenTwoSignaturesOfALeaseIsSeen)
{
    SigningRun run{S::blockedPinNoRecovery()};
    run.s.card->pin(run.s.pin).retriesLeft = run.s.card->pin(run.s.pin).retriesMax;
    ASSERT_EQ(run.sign(Mechanism::EcdsaSign, kDigest).outcome, RawCryptoFlow::Outcome::Ok);
    ASSERT_EQ(run.sign(Mechanism::EcdsaSign, kDigest).outcome, RawCryptoFlow::Outcome::Ok);
    ASSERT_TRUE(run.lease.contains(run.keyPinId()));
    ASSERT_EQ(run.s.card->log.count(CardEntry::ReadKeyUse), 2U) << "read before each, the lease notwithstanding";
    ASSERT_EQ(run.s.card->log.count(CardEntry::GetPinList), 0U);

    run.s.card->pin(run.s.pin).retriesLeft = 0;
    const auto result = run.sign(Mechanism::EcdsaSign, kDigest);

    EXPECT_EQ(result.outcome, RawCryptoFlow::Outcome::AuthFailed);
    EXPECT_EQ(run.signCalls(), 2U);
    EXPECT_EQ(run.prompter.pinCalls, 1) << "asked once, before the first";
}

// The key the signature is checked with is the key the request named: a
// record whose public key is another key's is refused even when the
// signature verifies under that public key.
TEST(RawSignSecondDefence, VerifierKeyMustHashToTheRequestedIdentity)
{
    SigningRun run{S::operationalPinActiveKey()};
    const TestKey foreign = testKey(TestKeyAlgorithm::EcP256, 9);
    const auto foreignKey = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(publicKeyOf(foreign));
    ASSERT_TRUE(foreignKey.has_value());
    run.s.card->signFault = SignFault::SignsWithAnotherKey;
    run.s.card->otherKey = foreign;
    run.s.plugin().script.keyView = [spki = foreignKey->spki](LibreSCRS::Plugin::KeyData& key) {
        key.publicKey = spki; // the identity stays the requested key's
        return true;
    };
    // The bytes the card returns would pass a check against that record.
    const auto bytes = ScriptedCardDetail::signWith(foreign, SignMechanism::ECDSA_SHA256, kDigest);
    ASSERT_TRUE(bytes.has_value());
    ASSERT_TRUE(LibreSCRS::Plugin::signatureVerifies(foreignKey->spki, SignMechanism::ECDSA_SHA256, kDigest, *bytes));
    FakeLogSink sink;
    sink.install();

    const auto result = run.sign(Mechanism::EcdsaSign, kDigest);

    EXPECT_EQ(result.outcome, RawCryptoFlow::Outcome::CardError);
    EXPECT_TRUE(result.bytes.empty());
    EXPECT_EQ(run.signCalls(), 1U);
    EXPECT_FALSE(run.lease.contains(run.keyPinId()));
    EXPECT_EQ(run.cleared, std::vector<std::string>{run.keyPinId()});
    EXPECT_EQ(errorLines(sink).size(), 1U);
}

// The signature is checked against the key identity the client sent, as it
// came: the certificate's own record of which key it pairs with plays no part.
// A certificate that names another key, or none, does not stop the signature
// of the named key; a request that named another key is refused although the
// certificate names the card's key.
TEST(RawSignSecondDefence, RawSignVerifiesAgainstTheKeyIdentityTheClientSent)
{
    SigningRun run{S::operationalPinActiveKey()};
    const auto view =
        resolveCardView(*run.s.session, run.s.candidates(), CardViewPurpose::KeyUse, LibreSCRS::CancelToken{});
    ASSERT_NE(view, nullptr);
    const auto resolved = view->resolveByKey(run.s.key);
    ASSERT_TRUE(resolved.has_value());
    const LibreSCRS::Secure::String pin{std::string{S::kPinValue}};
    LibreSCRS::Plugin::KeyId other;
    other.bytes.fill(0x77);
    ASSERT_NE(other, run.s.key);

    ResolvedKey misfiled = *resolved;
    misfiled.certificate.key = other;
    EXPECT_EQ(
        signRaw(run.s.key, misfiled, Mechanism::EcdsaSign, kDigest, &pin, *run.s.session, LibreSCRS::CancelToken{})
            .status,
        RawCryptoStatus::Ok)
        << "a certificate that names another key";
    misfiled.certificate.key.reset();
    EXPECT_EQ(
        signRaw(run.s.key, misfiled, Mechanism::EcdsaSign, kDigest, &pin, *run.s.session, LibreSCRS::CancelToken{})
            .status,
        RawCryptoStatus::Ok)
        << "a certificate that names no key";

    const auto signsBefore = run.signCalls();
    const auto refused =
        signRaw(other, *resolved, Mechanism::EcdsaSign, kDigest, &pin, *run.s.session, LibreSCRS::CancelToken{});
    EXPECT_EQ(refused.status, RawCryptoStatus::KeyMismatch) << "the request named another key";
    EXPECT_TRUE(refused.bytes.empty());
    EXPECT_EQ(run.signCalls(), signsBefore + 1) << "the card signed once, and the result was not returned";
}

// A plugin that notices the mismatch itself and says KeyMismatch gets the
// same answer: a device error, the PIN out of the lease, and on a warm lease
// no retry and no prompt.
TEST(RawSignSecondDefence, PluginReportedKeyMismatchIsTreatedTheSame)
{
    {
        SCOPED_TRACE("a lease that has verified nothing");
        SigningRun run{S::pluginReportsKeyMismatch()};
        const auto result = run.sign(Mechanism::EcdsaSign, kDigest);
        EXPECT_EQ(result.outcome, RawCryptoFlow::Outcome::CardError);
        EXPECT_TRUE(result.bytes.empty());
        EXPECT_EQ(run.signCalls(), 1U);
        EXPECT_EQ(run.prompter.pinCalls, 1);
        EXPECT_EQ(run.cleared, std::vector<std::string>{run.keyPinId()});
        EXPECT_FALSE(run.s.plugin().holdsDeposit(*run.s.session, run.s.pin));
    }
    {
        SCOPED_TRACE("a lease that holds the key's PIN");
        SigningRun run{S::operationalPinActiveKey()};
        ASSERT_EQ(run.sign(Mechanism::EcdsaSign, kDigest).outcome, RawCryptoFlow::Outcome::Ok);
        run.s.card->signFault = SignFault::ReportsKeyMismatch;
        run.s.card->log.clear();
        const auto result = run.sign(Mechanism::EcdsaSign, kDigest);
        EXPECT_EQ(result.outcome, RawCryptoFlow::Outcome::CardError);
        EXPECT_TRUE(result.bytes.empty());
        EXPECT_EQ(run.signCalls(), 1U) << "no second signature";
        EXPECT_EQ(run.prompter.pinCalls, 1) << "no prompt after it";
        EXPECT_FALSE(run.lease.contains(run.keyPinId()));
        EXPECT_EQ(run.cleared, std::vector<std::string>{run.keyPinId()});
        EXPECT_FALSE(run.s.plugin().holdsDeposit(*run.s.session, run.s.pin));
    }
}

// Every mechanism the raw path signs with: the signature is the card key's,
// it is returned as the card gave it, and the PIN stays verified in the lease.
TEST(RawSignSecondDefence, GoodSignaturePasses)
{
    struct Case
    {
        const char* name;
        TestKeyAlgorithm algorithm;
        Mechanism mechanism;
        SignMechanism checkedAs;
        std::vector<std::uint8_t> input;
    };
    const std::vector<Case> cases{
        {"RSA PKCS#1, a block the caller built", TestKeyAlgorithm::Rsa2048, Mechanism::RsaPkcs1Sign,
         SignMechanism::RSA_PKCS, S::sha256DigestInfo(kDigest)},
        {"RSA PKCS#1, hashed by the plugin or the card", TestKeyAlgorithm::Rsa2048, Mechanism::Sha256RsaPkcs1Sign,
         SignMechanism::RSA_SHA256, std::vector<std::uint8_t>(100, 0x42)},
        {"RSA-PSS SHA-256", TestKeyAlgorithm::Rsa2048, Mechanism::RsaPssSha256Sign, SignMechanism::RSA_PSS_SHA256,
         std::vector<std::uint8_t>(32, 0x11)},
        {"RSA-PSS SHA-384", TestKeyAlgorithm::Rsa2048, Mechanism::RsaPssSha384Sign, SignMechanism::RSA_PSS_SHA384,
         std::vector<std::uint8_t>(48, 0x22)},
        {"RSA-PSS SHA-512", TestKeyAlgorithm::Rsa2048, Mechanism::RsaPssSha512Sign, SignMechanism::RSA_PSS_SHA512,
         std::vector<std::uint8_t>(64, 0x33)},
        {"ECDSA SHA-256", TestKeyAlgorithm::EcP256, Mechanism::EcdsaSign, SignMechanism::ECDSA_SHA256,
         std::vector<std::uint8_t>(32, 0x44)},
        {"ECDSA SHA-384", TestKeyAlgorithm::EcP256, Mechanism::EcdsaSign, SignMechanism::ECDSA_SHA384,
         std::vector<std::uint8_t>(48, 0x55)},
        {"ECDSA SHA-512", TestKeyAlgorithm::EcP256, Mechanism::EcdsaSign, SignMechanism::ECDSA_SHA512,
         std::vector<std::uint8_t>(64, 0x66)},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(c.name);
        SigningRun run{c.algorithm == TestKeyAlgorithm::Rsa2048 ? S::operationalPinActiveRsaKey()
                                                                : S::operationalPinActiveKey()};
        FakeLogSink sink;
        sink.install();

        const auto result = run.sign(c.mechanism, c.input);

        ASSERT_EQ(result.outcome, RawCryptoFlow::Outcome::Ok) << result.msgFallback;
        const auto record = run.s.publishedKey(run.s.key);
        ASSERT_TRUE(record.has_value());
        EXPECT_TRUE(LibreSCRS::Plugin::signatureVerifies(record->publicKey, c.checkedAs, c.input, result.bytes));
        EXPECT_EQ(run.signCalls(), 1U);
        EXPECT_TRUE(run.lease.contains(run.keyPinId()));
        EXPECT_TRUE(run.cleared.empty());
        EXPECT_TRUE(errorLines(sink).empty());
    }
}
