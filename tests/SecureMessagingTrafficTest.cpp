// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Secure messaging is a transport: the card session wraps the commands, and
// nothing above it may do another thing because of it.
//
// Every flow is run on every scripted card twice: once with no channel, once
// with a channel that comes up in one of the ways a channel does. What a
// client gets, every plugin call, every dialog with everything it says, and
// what the card is left with have to be the same.
//
// A fault that spoils both runs alike would pass that comparison, so the calls
// of each flow are also held to a written list.
//
// The last part holds the operations with a key to the same standard for the
// short read of that key: the client and the holder are told what they would
// be told were the whole card listed.
//
// Every flow runs through production code: the card view, the preparation
// before the PIN, the steps, the signer and its engine, the raw operations.
#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include <LibreSCRS/Agent/config/ConfigStore.h>
#include <LibreSCRS/Agent/crypto/Mechanism.h>
#include <LibreSCRS/Agent/operations/BatchSignFlow.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/CertReadFlow.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/operations/OperationBase.h> // OperationPhaseSink
#include <LibreSCRS/Agent/operations/PinChangeFlow.h>
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/operations/SignFlow.h>
#include <LibreSCRS/Agent/operations/SigningEngineProvider.h>
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/Agent/value/PinIdText.h>
#include "operations/CardView.h"
#include "operations/CredentialListFlow.h"
#include "operations/KeyActivationFlow.h"
#include "operations/LmRawCrypto.h" // bindLmRawCrypto
#include "operations/RawCryptoFlow.h"
#include "util/Sha256Hex.h"

#include "TestCertMint.h"
#include "fakes/CardScenarios.h"
#include "fakes/FakeCardViewSource.h"
#include "fakes/ScratchDir.h"
#include "fakes/ScriptedCardPlugin.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/AppletAid.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <ostream>
#include <sstream>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
namespace Scenarios = LibreSCRS::Agent::Operations::CardScenarios;
using LibreSCRS::PrompterWire::NoticeKind;
using LibreSCRS::PrompterWire::PromptPurpose;
using LibreSCRS::SmartCard::Testing::installStandInChannel;
using LibreSCRS::SmartCard::Testing::StandInChannel;
using Scenarios::CardScenario;

namespace {

// --- the flows -------------------------------------------------------------------

enum class Flow : std::uint8_t {
    CertificateList,
    Sign,
    Batch,
    RawSign,
    RawDerive,
    RawDecrypt,
    PinList,
    ChangePin,
    UnblockPin,
    ActivatePin,
    ActivatePinAndKey,
    ActivateKey,
};

struct NamedFlow
{
    std::string_view name;
    Flow flow;
};

void PrintTo(const NamedFlow& flow, std::ostream* os)
{
    *os << flow.name;
}

constexpr NamedFlow kEveryFlow[] = {
    {"certificateList", Flow::CertificateList},
    {"sign", Flow::Sign},
    {"batch", Flow::Batch},
    {"rawSign", Flow::RawSign},
    {"rawDerive", Flow::RawDerive},
    {"rawDecrypt", Flow::RawDecrypt},
    {"pinList", Flow::PinList},
    {"changePin", Flow::ChangePin},
    {"unblockPin", Flow::UnblockPin},
    {"activatePin", Flow::ActivatePin},
    {"activatePinAndKey", Flow::ActivatePinAndKey},
    {"activateKey", Flow::ActivateKey},
};

// The two documents of a batch.
constexpr std::size_t kBatchDocuments = 2;

// --- the prompter ----------------------------------------------------------------

template <typename T>
std::string shown(const std::optional<T>& value)
{
    return value ? std::to_string(static_cast<long long>(*value)) : std::string{"-"};
}

// Everything a dialog says, but what differs between two requests of one kind
// (the prompt's id).
std::string told(std::string_view form, const PromptOptions& o)
{
    std::ostringstream out;
    out << form << " purpose=" << shown(o.purpose) << " kind=" << o.pinKind << " id=" << o.pinId << " label='"
        << o.pinLabel << "' key='" << o.keyLabel << "' card='" << o.cardLabel << "' tries=" << shown(o.retriesLeft)
        << "/" << shown(o.retriesMax) << " length=" << o.minLength << ".." << o.maxLength << " new=" << o.newMinLength
        << ".." << o.newMaxLength << " optional=" << o.newPinOptional << " target=" << o.targetPinKind << " '"
        << o.targetPinLabel << "' uses=" << shown(o.usesLeft) << " unblocks=" << shown(o.unblocksLeft)
        << " activation=" << shown(o.keyActivation) << " guidance=" << o.guidanceKey << " recovery=" << o.recovery;
    return out.str();
}

// The holder: knows every value of the card, and signs with the PIN the last
// dialog set.
class Holder final : public PrompterClientBase
{
public:
    // What a window for a channel secret ends with.
    PromptStatus channelWindow = PromptStatus::Error;
    int channelWindows = 0;
    std::vector<std::string> log;
    std::string pin{Scenarios::kPinValue};

    PromptResult requestPin(const PromptOptions& options) override
    {
        log.push_back(told("pin", options));
        const bool code = options.purpose == PromptPurpose::Unblock;
        return {PromptStatus::Ok, LibreSCRS::Secure::String{code ? std::string{Scenarios::kPukValue} : pin}, ""};
    }
    PinChangePromptResult requestPinChange(const PromptOptions& options) override
    {
        log.push_back(told("pin change", options));
        std::string current = pin;
        if (options.purpose == PromptPurpose::Unblock) {
            current = Scenarios::kPukValue;
        } else if (options.purpose == PromptPurpose::ActivatePin) {
            current = Scenarios::kTransportValue;
        }
        pin = Scenarios::kNewPinValue;
        return {PromptStatus::Ok, LibreSCRS::Secure::String{current}, LibreSCRS::Secure::String{pin}, ""};
    }
    PromptStatus showNotice(NoticeKind kind, const PromptOptions& options) override
    {
        log.push_back(told("notice " + std::to_string(static_cast<int>(kind)), options));
        return PromptStatus::Ok;
    }
    PromptResult requestCan(const PromptOptions& options) override
    {
        log.push_back(told("can", options));
        ++channelWindows;
        return {channelWindow, std::nullopt, "no access number here"};
    }
    PromptResult requestMrz(const PromptOptions& options) override
    {
        log.push_back(told("mrz", options));
        ++channelWindows;
        return {channelWindow, std::nullopt, "no MRZ here"};
    }
};

class NullPhaseSink final : public OperationPhaseSink
{
public:
    void setPhase(std::uint32_t) noexcept override {}
};

class AdvisoryTrust final : public TrustVerifier
{
public:
    TrustVerdict verify(std::span<const std::uint8_t>, std::span<const std::vector<std::uint8_t>>) override
    {
        return {CertTrustStatus::Unknown, {}};
    }
};

std::unique_ptr<CardSessionHolder> holderOver(const CardScenario& card)
{
    auto factory = [session = card.session](const std::string&)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return session;
    };
    auto resolver = [candidates = card.candidates()](std::span<const std::uint8_t>,
                                                     LibreSCRS::SmartCard::CardSession&) { return candidates; };
    return std::make_unique<CardSessionHolder>("Scripted reader", std::move(factory), std::move(resolver));
}

// An ECDH peer on the card key's curve.
std::vector<std::uint8_t> peerPoint()
{
    return LibreSCRS::Agent::Test::encodedPublicPoint(LibreSCRS::Agent::Test::ecKey("P-256").get());
}

// A block the RSA key decrypts; a block of no meaning for a key of the other
// family, which refuses it before the card.
std::vector<std::uint8_t> encryptedTo(const TestKey& key)
{
    const std::vector<std::uint8_t> message{'s', 'e', 'c', 'r', 'e', 't'};
    std::vector<std::uint8_t> block(256);
    if (key.algorithm != TestKeyAlgorithm::Rsa2048) {
        return block;
    }
    const std::unique_ptr<EVP_PKEY_CTX, void (*)(EVP_PKEY_CTX*)> ctx{EVP_PKEY_CTX_new(key.pkey.get(), nullptr),
                                                                     &EVP_PKEY_CTX_free};
    std::size_t length = block.size();
    EXPECT_TRUE(ctx && EVP_PKEY_encrypt_init(ctx.get()) > 0 &&
                EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PADDING) > 0 &&
                EVP_PKEY_encrypt(ctx.get(), block.data(), &length, message.data(), message.size()) > 0);
    return block;
}

// --- cards the shared table does not have ----------------------------------------

// A decryption needs a certificate whose key usage permits it.
CardScenario rsaKeyThatDecrypts()
{
    CardScenario s = Scenarios::operationalPinActiveRsaKey();
    auto& certificate = s.card->certificates.front();
    certificate.derBytes =
        certificateOver(s.card->key(s.key).material, "Signature key", "critical,digitalSignature,keyEncipherment");
    s.certificate = certificate.derBytes;
    return s;
}

// The key's certificate names no holder; the certificate of another key under
// the same PIN does, and the dialog shows that name.
CardScenario anotherKeysCertificateNamesTheHolder()
{
    CardScenario s = Scenarios::Detail::signingCard();
    Scenarios::Detail::addSecondKey(s, {0x02}, s.pin);
    auto& certificate = s.card->certificates.front();
    certificate.derBytes = certificateOver(s.card->key(s.key).material, "");
    s.certificate = certificate.derBytes;
    return s;
}

// Two certificates of one key; the operation names the second. A dialog goes
// by the first, which names no holder.
CardScenario secondCertificateOfTheKeyNamesTheHolder()
{
    CardScenario s = anotherKeysCertificateNamesTheHolder();
    auto second = s.card->certificates.front();
    second.derBytes = certificateOver(s.card->key(s.key).material, "Another holder");
    s.certificate = second.derBytes;
    s.card->certificates.push_back(std::move(second));
    return s;
}

template <typename Result>
std::string told(const Result& result)
{
    return "outcome " + std::to_string(static_cast<int>(result.outcome)) + " code " +
           std::to_string(static_cast<int>(result.code)) + " " + result.msgKey + " '" + result.msgFallback + "'";
}

std::string told(const CredentialOpResult& result)
{
    return "outcome " + std::to_string(static_cast<int>(result.outcome)) + " tries " + shown(result.retriesLeft) +
           " blocked " + std::to_string(result.blocked) + " after " + result.pinStateAfter.value_or("-");
}

std::string told(const CredentialRecord& r)
{
    std::ostringstream out;
    out << r.id << " " << r.kind << " '" << r.label << "' " << r.state << " tries=" << shown(r.retriesLeft) << "/"
        << shown(r.retriesMax) << " uses=" << shown(r.usesLeft) << "/" << shown(r.usesMax)
        << " unblocks=" << shown(r.unblocksLeft) << " change=" << r.canChange << " unblock=" << r.unblockable
        << " by=" << r.unblockedBy.value_or("-") << " activate=" << r.activatable << " recovery=" << r.recovery
        << " protects=" << r.protects.size() << " guidance=" << r.blockedGuidanceKey.value_or("-");
    return out.str();
}

// One card and everything a flow runs through, the signing engine included.
class Rig
{
public:
    explicit Rig(CardScenario scenario)
        : card(std::move(scenario)), m_dir(LibreSCRS::Agent::Testing::makeScratchDir("la-sm-traffic")),
          m_config(m_dir / "agent.conf", m_dir / "cache")
    {
        (void)m_config.setTsaUrls(std::vector<std::string>{});
        m_engine = std::make_unique<SigningEngineProvider>(m_config);
        m_signer = std::make_unique<LmSigner>(*m_engine);
    }
    ~Rig()
    {
        m_signer.reset();
        m_engine.reset();
        std::error_code ignored;
        std::filesystem::remove_all(m_dir, ignored);
    }
    Rig(const Rig&) = delete;
    Rig& operator=(const Rig&) = delete;

    CardScenario card;
    FakeCardViewSource cardViews;
    Holder prompter;

    [[nodiscard]] bool engineReady() const
    {
        return m_engine->snapshot().engine != nullptr;
    }

    // Runs @p flow once, as a new request, and says what the client got. A
    // change of a PIN or a key is asked for as a client asks: after a listing.
    std::string run(Flow flow)
    {
        m_holder = holderOver(card);
        switch (flow) {
        case Flow::CertificateList:
            return certificateList();
        case Flow::Sign:
            return sign();
        case Flow::Batch:
            return batch();
        case Flow::RawSign:
            return rawSign(std::vector<std::uint8_t>(32, 0x5A));
        case Flow::RawDerive:
            return raw(Mechanism::EcdhDerive, peerPoint());
        case Flow::RawDecrypt:
            return raw(Mechanism::RsaPkcs1Decrypt, encryptedTo(card.card->key(card.key).material));
        case Flow::PinList:
            return pinList();
        case Flow::ChangePin:
            return manage("change");
        case Flow::UnblockPin:
            return manage("unblock");
        case Flow::ActivatePin:
            return manage("activate_pin");
        case Flow::ActivatePinAndKey:
            return manage("activate_pin", card.key);
        case Flow::ActivateKey:
            return activateKey();
        }
        return "?";
    }

private:
    SignParams params() const
    {
        SignParams p;
        p.certId = sha256Hex(card.certificate);
        p.inputDocument = {'a', ' ', 'd', 'o', 'c', 'u', 'm', 'e', 'n', 't'};
        p.format = "cades";
        p.level = "b-b";
        p.packaging = "enveloped";
        return p;
    }

    std::string certificateList()
    {
        CertReadFlow flow{CertReadFlowDeps{
            .holder = *m_holder,
            .cardViews = cardViews,
            .certReader = m_certReader,
            .trustVerifier = m_trust,
            .prompter = prompter,
            .serializer = m_serializer,
            .cache = m_cache,
            .phaseSink = m_phaseSink,
            .cardKey = "card-A",
            .reader = "Scripted reader",
            .requester = "test-client",
            .artifact = "certificates",
            .token = m_source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
        }};
        const auto result = flow.run();
        std::string out = told(result);
        for (const auto& c : result.certs) {
            out += "; certificate signs=" + std::to_string(c.signingCapable);
        }
        for (const auto& k : result.keys) {
            out += "; key '" + k.label + "' pin=" + k.pinId.value_or("-") +
                   " pending=" + std::to_string(k.activationPending) + " activatable=" + std::to_string(k.activatable);
        }
        return out;
    }

    std::string sign()
    {
        SignFlow flow{SignFlowDeps{
            .holder = *m_holder,
            .cardViews = cardViews,
            .signer = *m_signer,
            .credentialManager = m_credentials,
            .prompter = prompter,
            .serializer = m_serializer,
            .cache = m_cache,
            .phaseSink = m_phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .params = params(),
            .token = m_source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
            .mayManageCredentials = [] { return true; },
            .cardChanged = [] {},
        }};
        return told(flow.run());
    }

    std::string batch()
    {
        std::vector<BatchDocumentInput> documents;
        for (std::size_t i = 0; i < kBatchDocuments; ++i) {
            documents.push_back(BatchDocumentInput{"document-" + std::to_string(i) + ".bin",
                                                   {'d', 'o', 'c', static_cast<std::uint8_t>('0' + i)}});
        }
        BatchSignFlow flow{BatchSignFlowDeps{
            .holder = *m_holder,
            .cardViews = cardViews,
            .signer = *m_signer,
            .credentialManager = m_credentials,
            .prompter = prompter,
            .serializer = m_serializer,
            .cache = m_cache,
            .phaseSink = m_phaseSink,
            .pinHolder = m_pinHolder,
            .cardKey = "card-A",
            .requester = "test-client",
            .params = params(),
            .documents = std::move(documents),
            .token = m_source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
            .mayManageCredentials = [] { return true; },
            .cardChanged = [] {},
        }};
        return told(flow.run());
    }

    // By the mechanism of the key's family.
    std::string rawSign(const std::vector<std::uint8_t>& digest)
    {
        return card.card->key(card.key).material.algorithm == TestKeyAlgorithm::Rsa2048
                   ? raw(Mechanism::RsaPkcs1Sign, Scenarios::sha256DigestInfo(digest))
                   : raw(Mechanism::EcdsaSign, digest);
    }

    std::string raw(Mechanism mechanism, const std::vector<std::uint8_t>& input)
    {
        RawCryptoFlowDeps deps{
            .holder = *m_holder,
            .cardViews = cardViews,
            .credentialManager = m_credentials,
            .prompter = prompter,
            .serializer = m_serializer,
            .cache = m_cache,
            .phaseSink = m_phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .key = card.key,
            .preflight = {},
            .signOp = {},
            .decryptOp = {},
            .deriveOp = {},
            .token = m_source.token(),
            .anyPinVerified = {},
            .isPinVerified = {},
            .markPinVerified = {},
            .clearPinVerified = {},
            .allowPrompt = [] { return true; },
            .promptBudgetLeft = [] { return true; },
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
            .mayManageCredentials = [] { return true; },
            .cardChanged = [] {},
        };
        bindLmRawCrypto(deps);
        RawCryptoFlow flow{std::move(deps)};
        const auto result = flow.run(mechanism, input);
        return "outcome " + std::to_string(static_cast<int>(result.outcome)) + " " + result.msgFallback;
    }

    std::string pinList()
    {
        CredentialListFlow flow{CredentialListFlowDeps{
            .holder = *m_holder,
            .cardViews = cardViews,
            .credentials = m_credentials,
            .prompter = prompter,
            .serializer = m_serializer,
            .cache = m_cache,
            .snapshotCache = m_snapshots,
            .phaseSink = m_phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .artifact = "credentials",
            .token = m_source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
        }};
        const auto result = flow.run();
        std::string out = told(result);
        for (const auto& record : result.snapshot.records) {
            out += "; " + told(record);
        }
        for (const auto& key : result.snapshot.keys) {
            out += "; key activatable=" + std::to_string(key.activatable);
        }
        return out;
    }

    std::string manage(std::string verb, const std::optional<LibreSCRS::Plugin::KeyId>& key = std::nullopt)
    {
        const std::string listed = pinList();
        const auto snapshot = m_snapshots.get("card-A");
        PinManageRequest request;
        request.cardKey = "card-A";
        request.pinId = pinIdText(card.pin).value_or("-");
        request.verb = std::move(verb);
        if (key) {
            request.activateKey = std::vector<std::uint8_t>(key->bytes.begin(), key->bytes.end());
        }
        if (const auto valid = validatePinManageRequest(request, snapshot ? &*snapshot : nullptr); !valid) {
            return listed + "; refused " + std::to_string(static_cast<int>(valid.error()));
        }
        PinManageFlowDeps deps{
            .holder = *m_holder,
            .cardViews = cardViews,
            .credentialManager = m_credentials,
            .prompter = prompter,
            .serializer = m_serializer,
            .cache = m_cache,
            .snapshotCache = m_snapshots,
            .cardReadCache = m_reads,
            .phaseSink = m_phaseSink,
            .snapshot = &*snapshot,
            .cardKey = "card-A",
            .requester = "test-client",
            .reader = "Scripted reader",
            .artifact = "",
            .token = m_source.token(),
            .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
        };
        return listed + "; " + told(runPinManage(deps, request));
    }

    std::string activateKey()
    {
        const std::string listed = pinList();
        return listed + "; " +
               told(runKeyActivation(KeyActivationFlowDeps{
                   .holder = *m_holder,
                   .cardViews = cardViews,
                   .credentials = m_credentials,
                   .prompter = prompter,
                   .serializer = m_serializer,
                   .cache = m_cache,
                   .snapshotCache = m_snapshots,
                   .cardReadCache = m_reads,
                   .phaseSink = m_phaseSink,
                   .snapshot = m_snapshots.get("card-A"),
                   .key = card.key,
                   .cardKey = "card-A",
                   .requester = "test-client",
                   .reader = "Scripted reader",
                   .artifact = "",
                   .token = m_source.token(),
                   .refusalGenerationAtPublish = PublishedRefusalGeneration{0},
                   .mayManageCredentials = [] { return true; },
               }));
    }

    std::filesystem::path m_dir;
    Config::ConfigStore m_config;
    std::unique_ptr<SigningEngineProvider> m_engine;
    std::unique_ptr<LmSigner> m_signer;
    std::unique_ptr<CardSessionHolder> m_holder;
    LmCertificateReader m_certReader;
    AdvisoryTrust m_trust;
    LmCredentialManager m_credentials;
    PromptSerializer m_serializer;
    CredentialCache m_cache;
    CredentialSnapshotCache m_snapshots;
    CardReadCache m_reads;
    NullPhaseSink m_phaseSink;
    LibreSCRS::CancelSource m_source;
    BatchPinHolder m_pinHolder;
};

// --- the ways a card comes to run under secure messaging ---------------------------

struct Way
{
    std::string_view name;
    void (*apply)(CardScenario&);
};

[[nodiscard]] bool isRead(CardEntry entry)
{
    return entry == CardEntry::ReadCertificates || entry == CardEntry::ReadKeys || entry == CardEntry::ReadKeyUse ||
           entry == CardEntry::GetPinList;
}

// The first call of the kind @p in says raises the channel, whichever plugin
// it is made to.
void raiseIn(CardScenario& card, bool (*in)(CardEntry), StandInChannel channel)
{
    auto raised = std::make_shared<bool>(false);
    for (const auto& plugin : card.plugins) {
        plugin->script.onCall = [raised, in, channel](CardEntry entry, LibreSCRS::SmartCard::CardSession& session) {
            if (!*raised && in(entry)) {
                *raised = true;
                installStandInChannel(session, channel);
            }
        };
    }
}

void announce(CardScenario& card)
{
    for (const auto& plugin : card.plugins) {
        plugin->script.preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
    }
}

constexpr Way kEveryWay[] = {
    {"a live channel before the first call",
     [](CardScenario& c) { installStandInChannel(*c.session, StandInChannel::LiveSecureMessaging); }},
    {"a failed channel before the first call",
     [](CardScenario& c) { installStandInChannel(*c.session, StandInChannel::FailedSecureMessaging); }},
    {"announced and never raised", [](CardScenario& c) { announce(c); }},
    {"announced, raised by the first read",
     [](CardScenario& c) {
         announce(c);
         raiseIn(c, &isRead, StandInChannel::LiveSecureMessaging);
     }},
    {"unannounced, raised by the first read",
     [](CardScenario& c) { raiseIn(c, &isRead, StandInChannel::LiveSecureMessaging); }},
    {"raised by the first read, and failed",
     [](CardScenario& c) { raiseIn(c, &isRead, StandInChannel::FailedSecureMessaging); }},
    {"raised in the step",
     [](CardScenario& c) {
         raiseIn(c, [](CardEntry entry) { return !isRead(entry); }, StandInChannel::LiveSecureMessaging);
     }},
};

// --- what is compared ---------------------------------------------------------------

// What the client and the holder were told, and the card after it.
std::string outcomeOf(Rig& rig, Flow flow)
{
    std::ostringstream out;
    out << "client: " << rig.run(flow) << "\ndialogs:\n";
    for (const auto& dialog : rig.prompter.log) {
        out << dialog << "\n";
    }
    out << "card:";
    const auto counters = rig.card.card->counters();
    for (const auto& pin : counters.pins) {
        out << " [" << describe(pin.pin) << " state=" << static_cast<int>(pin.state) << " tries=" << pin.retriesLeft
            << " uses=" << shown(pin.usesLeft) << " unblocks=" << shown(pin.unblocksLeft) << "]";
    }
    for (const bool pending : counters.keysPendingActivation) {
        out << " pending=" << pending;
    }
    return out.str();
}

// All a request left behind that anybody can see.
std::string everythingAfter(Rig& rig, Flow flow)
{
    std::string out = outcomeOf(rig, flow) + "\ncalls:\n" + describe(rig.card.card->log.calls()) + "reads:";
    for (const auto purpose : rig.cardViews.reads) {
        out += " " + std::to_string(static_cast<int>(purpose));
    }
    return out;
}

// Every card of the table that does not come with a channel of its own.
std::vector<Scenarios::NamedScenario> cardsWithoutAChannel()
{
    std::vector<Scenarios::NamedScenario> out;
    for (const auto& scenario : Scenarios::all()) {
        const CardScenario card = scenario.make();
        const bool asks = std::ranges::any_of(card.plugins, [](const auto& plugin) {
            return plugin->script.preReadAuth != LibreSCRS::Auth::PreReadAuthMethod::None ||
                   plugin->script.channel != ChannelOnCertificateRead::None;
        });
        if (!asks && !card.session->carriesSecureMessaging()) {
            out.push_back(scenario);
        }
    }
    return out;
}

class SecureMessagingParity : public ::testing::TestWithParam<NamedFlow>
{};

} // namespace

TEST_P(SecureMessagingParity, TheChannelChangesNothing)
{
    const auto cards = cardsWithoutAChannel();
    ASSERT_GE(cards.size(), 50U);
    for (const auto& scenario : cards) {
        Rig plain{scenario.make()};
        ASSERT_TRUE(plain.engineReady());
        const std::string expected = everythingAfter(plain, GetParam().flow);
        for (const Way& way : kEveryWay) {
            CardScenario card = scenario.make();
            way.apply(card);
            Rig rig{std::move(card)};
            EXPECT_EQ(everythingAfter(rig, GetParam().flow), expected) << scenario.name << ", " << way.name;
        }
    }
}

INSTANTIATE_TEST_SUITE_P(EveryFlow, SecureMessagingParity, ::testing::ValuesIn(kEveryFlow),
                         [](const ::testing::TestParamInfo<NamedFlow>& info) { return std::string{info.param.name}; });

// --- the written list ------------------------------------------------------------------

namespace {

// One call as two characters: which plugin of the card (1, 2) and what it was
// asked. A deposit of an empty value is the erasure of one.
std::string written(const CardScenario& card)
{
    const auto letter = [](const CardCall& call) {
        switch (call.entry) {
        case CardEntry::ReadCertificates:
            return 'C';
        case CardEntry::ReadKeys:
            return 'K';
        case CardEntry::ReadKeyUse:
            return 'Q';
        case CardEntry::GetPinList:
            return 'P';
        case CardEntry::ChangePin:
            return 'H';
        case CardEntry::UnblockPin:
            return 'U';
        case CardEntry::ActivateTransportPin:
            return 'T';
        case CardEntry::ActivateSigningKey:
            return 'A';
        case CardEntry::DepositPin:
            return call.valueLengths.empty() || call.valueLengths.front() == 0 ? 'e' : 'D';
        case CardEntry::Sign:
            return 'S';
        case CardEntry::Decipher:
            return 'X';
        case CardEntry::ClearCredentials:
            return 'c';
        case CardEntry::ReadCard:
        case CardEntry::ReadTokenInfo:
        case CardEntry::SetCredentials:
            return '?';
        }
        return '?';
    };
    std::string out;
    for (const CardCall& call : card.card->log.calls()) {
        const auto plugin = std::ranges::find_if(
            card.plugins, [&](const auto& candidate) { return candidate->pluginId() == call.pluginId; });
        out += out.empty() ? "" : " ";
        out += std::to_string(std::distance(card.plugins.begin(), plugin) + 1);
        out += letter(call);
    }
    return out;
}

struct WrittenFlow
{
    std::string_view name;
    CardScenario (*make)();
    Flow flow;
    std::string_view calls;
};

CardScenario oneActivePlugin()
{
    return Scenarios::operationalPinActiveKey();
}

// A use of a key reads the certificates and then that key with its PIN alone;
// the keys and the PINs are listed when that does not show the key ready, and
// after a step. The management of a PIN reads PINs, certificates, keys; a
// listing of certificates reads no PIN. A client lists before it asks for a
// change, and every step is followed by one read. A PIN a step changed is
// forgotten by every plugin of the card, and every document of a batch is
// signed on a read of its own.
constexpr WrittenFlow kWritten[] = {
    {"one plugin, CertificateList", &oneActivePlugin, Flow::CertificateList, "1C 1K"},
    {"one plugin, Sign", &oneActivePlugin, Flow::Sign, "1C 1Q 1D 1S"},
    {"one plugin, Batch", &oneActivePlugin, Flow::Batch, "1C 1Q 1D 1S 1C 1Q 1D 1S"},
    {"one plugin, RawSign", &oneActivePlugin, Flow::RawSign, "1C 1Q 1D 1S"},
    {"one plugin, RawDerive", &oneActivePlugin, Flow::RawDerive, "1C 1Q 1D 1X"},
    {"one RSA key, Sign", &Scenarios::operationalPinActiveRsaKey, Flow::Sign, "1C 1Q 1D 1S"},
    {"one RSA key, RawSign", &Scenarios::operationalPinActiveRsaKey, Flow::RawSign, "1C 1Q 1D 1S"},
    {"one RSA key, RawDecrypt", &rsaKeyThatDecrypts, Flow::RawDecrypt, "1C 1Q 1D 1X"},
    {"a key without a PIN, RawSign", &Scenarios::keyWithoutPin, Flow::RawSign, "1C 1Q 1S"},
    {"one plugin, PinList", &oneActivePlugin, Flow::PinList, "1P 1C 1K"},
    {"one plugin, ChangePin", &oneActivePlugin, Flow::ChangePin, "1P 1C 1K 1P 1C 1K 1H 1e 1P 1C 1K"},
    {"two plugins, CertificateList", &Scenarios::twoPluginsAgree, Flow::CertificateList, "1C 1K"},
    {"two plugins, Sign", &Scenarios::twoPluginsAgree, Flow::Sign, "1C 1Q 1D 1S"},
    {"two plugins, Batch", &Scenarios::twoPluginsAgree, Flow::Batch, "1C 1Q 1D 1S 1C 1Q 1D 1S"},
    {"two plugins, RawSign", &Scenarios::twoPluginsAgree, Flow::RawSign, "1C 1Q 1D 1S"},
    {"two plugins, RawDerive", &Scenarios::twoPluginsAgree, Flow::RawDerive, "1C 1Q 1D 1X"},
    {"two plugins, PinList", &Scenarios::twoPluginsAgree, Flow::PinList, "1P 1C 1K"},
    {"two plugins, ChangePin", &Scenarios::twoPluginsAgree, Flow::ChangePin, "1P 1C 1K 1P 1C 1K 1H 1e 2e 1P 1C 1K"},
    {"an unblock", &Scenarios::blockedPinHolderRecoveryResetOnly, Flow::UnblockPin, "1P 1C 1K 1P 1C 1K 1U 1e 1P 1C 1K"},
    {"an unblock the second plugin knows", &Scenarios::onlyTheSecondPluginOffersTheUnblock, Flow::UnblockPin,
     "1P 1C 1K 2P 1P 1C 1K 2P 2U 1e 2e 1P 1C 1K"},
    {"a signature with a blocked PIN", &Scenarios::blockedPinHolderRecoveryResetOnly, Flow::Sign,
     "1C 1Q 1K 1P 1U 1e 1C 1K 1P 1D 1S"},
    {"a raw signature with a blocked PIN", &Scenarios::blockedPinHolderRecoveryResetOnly, Flow::RawSign,
     "1C 1Q 1K 1P 1U 1e 1C 1K 1P 1D 1S"},
    {"a signature the second plugin unblocks for", &Scenarios::onlyTheSecondPluginOffersTheUnblock, Flow::Sign,
     "1C 1Q 1K 1P 2P 2U 1e 2e 1C 1K 1P 1D 1S"},
    {"a transport PIN and its key", &Scenarios::transportPinKeyPendingActivatable, Flow::ActivatePinAndKey,
     "1P 1C 1K 1P 1C 1K 1T 1e 1A 1P 1C 1K"},
    {"a transport PIN alone", &Scenarios::transportPinActivatableKeyActive, Flow::ActivatePin,
     "1P 1C 1K 1P 1C 1K 1T 1e 1P 1C 1K"},
    {"a key alone", &Scenarios::operationalPinKeyPendingActivatable, Flow::ActivateKey,
     "1P 1C 1K 1C 1K 1P 1A 1C 1K 1P"},
    {"a signature with a transport PIN", &Scenarios::transportPinKeyPendingActivatable, Flow::Sign,
     "1C 1Q 1K 1P 1T 1e 1A 1C 1K 1P 1D 1S"},
    {"a signature with a key that waits", &Scenarios::operationalPinKeyPendingNotActivatable, Flow::Sign,
     "1C 1Q 1K 1P"},
    {"a signature by a certificate without a name", &anotherKeysCertificateNamesTheHolder, Flow::Sign,
     "1C 1K 1P 1D 1S"},
};

} // namespace

TEST(SecureMessagingTraffic, EveryFlowMakesTheCallsWrittenHere)
{
    for (const WrittenFlow& written : kWritten) {
        for (std::size_t way = 0; way <= std::size(kEveryWay); ++way) {
            CardScenario card = written.make();
            if (way < std::size(kEveryWay)) {
                kEveryWay[way].apply(card);
            }
            Rig rig{std::move(card)};
            static_cast<void>(rig.run(written.flow));
            EXPECT_EQ(::written(rig.card), written.calls)
                << written.name << ", " << (way < std::size(kEveryWay) ? kEveryWay[way].name : "no channel");
        }
    }
}

// --- the key read alone ------------------------------------------------------------------

namespace {

constexpr NamedFlow kKeyFlows[] = {
    {"sign", Flow::Sign},           {"batch", Flow::Batch},           {"rawSign", Flow::RawSign},
    {"rawDerive", Flow::RawDerive}, {"rawDecrypt", Flow::RawDecrypt},
};

class KeyReadAlone : public ::testing::TestWithParam<NamedFlow>
{};

INSTANTIATE_TEST_SUITE_P(EveryKeyFlow, KeyReadAlone, ::testing::ValuesIn(kKeyFlows),
                         [](const ::testing::TestParamInfo<NamedFlow>& info) { return std::string{info.param.name}; });

} // namespace

// Every state of the table ends as it does when the whole card is listed: the
// same answer, the same dialogs word for word, the same card after it. The
// certificates are never read once more than there.
TEST_P(KeyReadAlone, EndsAsWithTheWholeCardListed)
{
    auto cards = Scenarios::all();
    cards.push_back({"rsaKeyThatDecrypts", &rsaKeyThatDecrypts});
    cards.push_back({"anotherKeysCertificateNamesTheHolder", &anotherKeysCertificateNamesTheHolder});
    cards.push_back({"secondCertificateOfTheKeyNamesTheHolder", &secondCertificateOfTheKeyNamesTheHolder});
    std::size_t alone = 0;
    for (const auto& scenario : cards) {
        Rig whole{scenario.make()};
        whole.cardViews.alwaysListsEverything = true;
        ASSERT_TRUE(whole.engineReady());
        const std::string expected = outcomeOf(whole, GetParam().flow);
        ASSERT_EQ(whole.card.card->log.count(CardEntry::ReadKeyUse), 0U);

        Rig rig{scenario.make()};
        EXPECT_EQ(outcomeOf(rig, GetParam().flow), expected) << scenario.name;
        for (const auto& plugin : rig.card.plugins) {
            EXPECT_EQ(rig.card.card->log.count(plugin->pluginId(), CardEntry::ReadCertificates),
                      whole.card.card->log.count(plugin->pluginId(), CardEntry::ReadCertificates))
                << scenario.name << ", " << plugin->pluginId();
        }
        alone += rig.card.card->log.count(CardEntry::ReadKeys) == 0 ? 1U : 0U;
    }
    EXPECT_GE(alone, 20U) << "the cards whose key is ready are read without a listing";
}

// The certificate read asks for the channel secret and the holder closes the
// window. The listing that follows a read of the key without an answer goes on
// from those certificates: no second window.
TEST_P(KeyReadAlone, AClosedChannelWindowIsNotRaisedAgain)
{
    CardScenario card =
        GetParam().flow == Flow::RawDecrypt ? rsaKeyThatDecrypts() : Scenarios::operationalPinActiveKey();
    card.plugin().script.onCall = [](CardEntry entry, LibreSCRS::SmartCard::CardSession& session) {
        if (entry == CardEntry::ReadCertificates) {
            (void)session.activateChannelWithSm(LibreSCRS::SmartCard::AppletAid{0xA0, 0x00, 0x00, 0x02, 0x47},
                                                LibreSCRS::SmartCard::BacRequest{}, LibreSCRS::CancelToken{});
        }
    };
    card.plugin().script.keyUseView = [](LibreSCRS::Plugin::KeyUse&) { return false; };
    Rig rig{std::move(card)};
    rig.prompter.channelWindow = PromptStatus::Cancelled;

    static_cast<void>(rig.run(GetParam().flow));

    EXPECT_EQ(rig.prompter.channelWindows, 1);
    const std::size_t documents = GetParam().flow == Flow::Batch ? kBatchDocuments : 1U;
    EXPECT_EQ(rig.card.card->log.count(CardEntry::ReadKeyUse), documents) << describe(rig.card.card->log.calls());
    EXPECT_EQ(rig.card.card->log.count(CardEntry::ReadCertificates), documents) << describe(rig.card.card->log.calls());
}
