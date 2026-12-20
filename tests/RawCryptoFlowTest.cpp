// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Hermetic exercise of RawCryptoFlow. Every seam is a Fake; the flow runs
// synchronously on the test thread. This covers the orchestration shared with
// SignFlow (open + classify + install the unified PIN/CAN credential provider +
// watchdog-safe phase ordering) plus the raw-crypto-specific status mapping and
// the prompter-as-consent wiring — the terminal LmRawCrypto sign/decrypt op is
// injected as a function seam so no live card is needed.
//
// NOT covered here (they live inside LmRawCrypto, which uses real LM types + a
// live card): the per-family CardPlugin::sign / decipher routing and the
// anti-TOCTOU certId re-assert — those are hardware-validated.
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/OperationBase.h> // Phase enum, OperationPhaseSink
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/operations/RateLimiter.h>
#include "operations/LmRawCrypto.h" // bindLmRawCrypto
#include "operations/RawCryptoFlow.h"
#include "operations/CardView.h"
#include "fakes/FakeCredentialManager.h"
#include "fakes/ListedPin.h"
#include "fakes/ScriptedCardPlugin.h" // BareCardPlugin

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/Auth/PaceSecretKind.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/AppletAid.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <gtest/gtest.h>
#include <algorithm>
#include <cstdint>
#include <chrono>
#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <map>
#include <optional>
#include <set>
#include <string_view>
#include <span>
#include <string>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;

namespace {

class StubPlugin final : public LibreSCRS::Plugin::CardPlugin
{
public:
    StubPlugin(std::string id, LibreSCRS::Plugin::CardCapabilities caps) : m_caps(caps)
    {
        setIdentity(std::move(id), 0);
    }
    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return m_caps;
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
    LibreSCRS::Plugin::CardCapabilities m_caps;
};

inline std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> mkSigning(std::string id)
{
    return std::make_shared<StubPlugin>(std::move(id), LibreSCRS::Plugin::CardCapabilities::PKI |
                                                           LibreSCRS::Plugin::CardCapabilities::PinManagement);
}

inline std::unique_ptr<CardSessionHolder> makeHolder(std::optional<LibreSCRS::SmartCard::OpenError> failWith,
                                                     CandidateList candidates = {}, std::function<void()> onOpen = {})
{
    auto factory = [failWith = std::move(failWith), onOpen = std::move(onOpen)](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        if (onOpen) {
            onOpen();
        }
        if (failWith) {
            return std::unexpected{*failWith};
        }
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [candidates = std::move(candidates)](std::span<const std::uint8_t>,
                                                         LibreSCRS::SmartCard::CardSession&) { return candidates; };
    return std::make_unique<CardSessionHolder>("FakeReader", std::move(factory), std::move(resolver));
}

class FakePrompter final : public PrompterClientBase
{
public:
    int pinCalls = 0;
    PromptResult pinResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1234"}, ""};
    std::function<void()> onPin;           // runs while the human is "typing"
    std::string lastArtifact;              // the category token of the last PIN prompt
    std::vector<PromptOptions> pinOptions; // every PIN dialog, in order
    std::vector<LibreSCRS::PrompterWire::NoticeKind> notices;
    PromptStatus showNotice(LibreSCRS::PrompterWire::NoticeKind kind, const PromptOptions&) override
    {
        notices.push_back(kind);
        return PromptStatus::Ok;
    }
    PromptResult requestPin(const PromptOptions& opts) override
    {
        ++pinCalls;
        lastArtifact = opts.artifact;
        pinOptions.push_back(opts);
        if (onPin) {
            onPin();
        }
        return pinResult;
    }
    // The channel-secret windows (CAN, MRZ). The default answer is the one a
    // prompter that broke gives; a test scripts a dismissed or an expired one.
    int channelSecretCalls = 0;
    PromptResult channelSecretResult{};
    PromptResult requestCan(const PromptOptions&) override
    {
        ++channelSecretCalls;
        return channelSecretResult;
    }
    PromptResult requestMrz(const PromptOptions&) override
    {
        ++channelSecretCalls;
        return channelSecretResult;
    }
};

class RecordingPhaseSink final : public OperationPhaseSink
{
public:
    void setPhase(std::uint32_t phase) noexcept override
    {
        phases.push_back(phase);
    }
    std::vector<std::uint32_t> phases;
};

// The PIN that protects the card's key unless a test says otherwise, and the
// text the lease knows it by.
const LibreSCRS::Plugin::PinId kUserPin{0x81, LibreSCRS::Plugin::PinScope::Global, {}};
const std::string kUserPinId = "0x81";

// The card each read finds: one key, offered through one certificate, under
// keyPin (none: a key the card uses without a PIN) -- the PIN check itself is
// the operation's, modelled by the harness. The key's identity is the same on
// every read, as a card's key is; its card-side iD is the read number (1, 2,
// ...), so a test can tell which read an operation ran on. A test adds more
// keys, each through its own certificate and under its own PIN, in otherKeys.
// The identity of the card's key is filled with it.
constexpr std::uint8_t kCardKeyByte = 0xA1;

// The identity of a key whose bytes are all @p fill.
LibreSCRS::Plugin::KeyId keyFilledWith(std::uint8_t fill)
{
    LibreSCRS::Plugin::KeyId key;
    key.bytes.fill(fill);
    return key;
}

class NumberingCardViewSource final : public CardViewSource
{
public:
    explicit NumberingCardViewSource(const std::vector<std::uint8_t>& certificateDer) : m_der(certificateDer) {}

    int reads = 0;
    std::optional<LibreSCRS::Plugin::PinId> keyPin = kUserPin;
    struct OtherKey
    {
        std::vector<std::uint8_t> certificateDer;
        std::optional<LibreSCRS::Plugin::PinId> pin;
        std::uint8_t keyByte = 0; // the key's identity is filled with it, its card iD is it
    };
    std::vector<OtherKey> otherKeys;
    // The keys, by their byte, whose certificate pairs with them by no proof:
    // the card describes them and offers none.
    std::set<std::uint8_t> unofferedKeyBytes;
    // Read number (1, 2, ...) -> the PIN the primary key is under on that read.
    std::map<int, std::optional<LibreSCRS::Plugin::PinId>> keyPinOnRead;
    // The state the primary key and its PIN are read in, by read number; none:
    // a PIN listed with nothing but its identity.
    std::function<void(int, LibreSCRS::Plugin::PinStatusEntry&, LibreSCRS::Plugin::KeyData&)> shape;
    // The read decides that the rules of secure messaging hold.
    bool underRules = false;
    // The plugin lists no PIN, as one under those rules does.
    bool listsNoPin = false;

    std::shared_ptr<const CardView> read(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&,
                                         const CandidateList&, LibreSCRS::Auth::CredentialProvider,
                                         LibreSCRS::CancelToken) override
    {
        ++reads;
        CardView::PluginView view;
        view.plugin = m_plugin;
        const auto& unoffered = unofferedKeyBytes;
        const auto add = [this, &view, &unoffered](const std::vector<std::uint8_t>& der,
                                                   const std::optional<LibreSCRS::Plugin::PinId>& pin,
                                                   std::uint8_t keyByte, std::uint8_t cardId) {
            LibreSCRS::Plugin::CertificateData cd;
            cd.pairing = unoffered.contains(keyByte) ? LibreSCRS::Plugin::Pairing::KeyMismatch
                                                     : LibreSCRS::Plugin::Pairing::Proven;
            if (!unoffered.contains(keyByte)) {
                cd.key.emplace().bytes.fill(keyByte);
            }
            cd.derBytes = der;
            LibreSCRS::Plugin::KeyData key;
            key.id.bytes.fill(keyByte);
            key.cardId = {cardId};
            key.protection = pin ? LibreSCRS::Plugin::KeyProtection::Pin : LibreSCRS::Plugin::KeyProtection::None;
            key.pin = pin;
            if (pin) {
                // The plugin lists the PIN it names, as a plugin that
                // presents PINs does.
                LibreSCRS::Plugin::PinStatusEntry listed;
                listed.id = *pin;
                listed.protects.push_back(key.id);
                if (shape && keyByte == kCardKeyByte) {
                    shape(reads, listed, key);
                }
                if (!listsNoPin) {
                    view.pins.push_back(std::move(listed));
                }
            }
            view.certificates.push_back(std::move(cd));
            view.keys.push_back(std::move(key));
        };
        const auto onThisRead = keyPinOnRead.find(reads);
        add(m_der, onThisRead != keyPinOnRead.end() ? onThisRead->second : keyPin, kCardKeyByte,
            static_cast<std::uint8_t>(reads));
        for (const auto& other : otherKeys) {
            add(other.certificateDer, other.pin, other.keyByte, other.keyByte);
        }
        return std::make_shared<const CardView>(std::vector{std::move(view)},
                                                CardView::ReadFacts{.underSecureMessagingRules = underRules});
    }
    std::shared_ptr<const CardView> readForCertificateListing(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&,
                                                              const CandidateList&, LibreSCRS::Auth::CredentialProvider,
                                                              LibreSCRS::CancelToken) override
    {
        ADD_FAILURE() << "a raw operation lists no certificates";
        return std::make_shared<const CardView>(std::vector<CardView::PluginView>{}, CardView::ReadFacts{});
    }
    std::shared_ptr<const CardView> readForPinManagement(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&,
                                                         const CandidateList&, LibreSCRS::Auth::CredentialProvider,
                                                         LibreSCRS::CancelToken) override
    {
        ADD_FAILURE() << "a raw operation lists no PINs";
        return std::make_shared<const CardView>(std::vector<CardView::PluginView>{}, CardView::ReadFacts{});
    }

private:
    const std::vector<std::uint8_t>& m_der;
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> m_plugin = std::make_shared<BareCardPlugin>(
        "raw-card", LibreSCRS::Plugin::CardCapabilities::PKI | LibreSCRS::Plugin::CardCapabilities::PinManagement);
};

// The body of the card's certificate when a test names none.
const std::vector<std::uint8_t> kSomeCertificate{0x30, 0x03, 0x02, 0x01, 0x01};

struct Harness
{
    std::optional<LibreSCRS::SmartCard::OpenError> failWith;
    CandidateList candidates;
    std::unique_ptr<CardSessionHolder> holder;
    FakePrompter prompter;
    PromptSerializer serializer;
    CredentialCache cache;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;

    // Injected terminal raw-crypto op. Models the PRODUCTION path: it receives
    // the PIN the flow collected from the prompter (non-null on the first op
    // of a lease and for a key the card marks, null once verified) and models
    // a card that checks the PIN inside the operation — LmRawCrypto::signRaw
    // deposits it with the plugin, which presents it in the same card
    // transaction as the PSO. This pins the consent contract to the real flow
    // path, not to a fake that re-reads the provider.
    RawCryptoResult opResult{RawCryptoStatus::Ok, {'S', 'I', 'G'}};
    std::string cardPin = "1234"; // the PIN the modeled card accepts
    int opCalls = 0;
    int verifyCalls = 0;         // count of ops that received a PIN to verify
    bool sawPin = false;         // last verifying op saw a non-empty PIN
    bool sawNullPinOnce = false; // an op ran with null PIN (already-verified lease)

    // Lease verified state (mirrors LeaseManager's per-lease set): the PINs,
    // by pinId, an operation of the lease has presented with success.
    std::set<std::string> lease;
    // Every pinId the flow asked the lease about, marked or cleared.
    std::vector<std::string> leaseAsked;
    std::vector<std::string> leaseMarked;
    std::vector<std::string> leaseCleared;
    int leaseAnyCalls = 0;

    // Models the on-card channel's verified state — DISTINCT from the lease
    // boolean. The held opensc channel persists the PIN-verified state until the
    // idle-close drops it; after a drop the channel is fresh + unverified even
    // though the lease boolean is still true (the desync). The fake op
    // honours this: a null-PIN op against an UNVERIFIED channel fails CardError
    // (mirrors the on-card PSO returning SECURITY_STATUS, which LM folds to
    // CardError), exactly the wedge condition.
    bool channelVerified = false;

    // When set, the NEXT null-PIN op simulates the holder having silently dropped
    // + reacquired a fresh channel (idle-close): it flips channelVerified to false
    // before evaluating, so the op sees an unverified channel and CardErrors.
    bool dropChannelOnNextNullPinOp = false;

    // The card marks this key for consent per operation: a null-PIN op is
    // answered ConsentRequired without using the key, as LmRawCrypto does.
    bool keyAlwaysAuthenticates = false;
    // The host's prompt gate (the broker's per-caller limiter in production).
    bool promptAllowed = true;
    int allowPromptCalls = 0; // prompts charged
    int budgetCalls = 0;      // budget asked without a charge
    // Set: the gate is this limiter (as the broker's), not promptAllowed.
    RateLimiter* limiter = nullptr;
    bool wireGate = true; // false: the host hands the flow no prompt gate at all
    int sessionOpens = 0; // card-session opens the holder's factory served
    // The injected preflight: refuses a request the key cannot take, the
    // way LmRawCrypto::preflight does, before any prompt.
    RawCryptoStatus preflightStatus = RawCryptoStatus::Ok;
    int preflightCalls = 0;
    std::optional<Mechanism> preflightMechanism;
    std::optional<Mechanism> opMechanism;
    bool wirePreflight = true; // false: the host hands the flow no preflight at all
    // The card iD of the key each operation was handed. Each read of the card
    // finds the key under an iD of its own (1, 2, ...), so a test can tell
    // which resolution reached it.
    std::vector<std::uint8_t> opKeys;
    std::vector<bool> opGotPin; // per operation: it was handed a PIN
    // The certificate the key is offered through.
    std::vector<std::uint8_t> keyCertDer = kSomeCertificate;
    NumberingCardViewSource cardViews{keyCertDer};
    // The steps before the PIN, and the caller's leave to take one.
    FakeCredentialManager credentialManager;
    std::function<bool()> mayManage = [] { return true; };
    int cardChanges = 0;
    // The card's latest listing, as the agent keeps it.
    std::optional<CredentialSnapshot> listing;
    std::string lastOp;    // which terminal the flow called: "sign", "decrypt" or "derive"
    std::string unwiredOp; // "sign", "decrypt" or "derive": the host hands the flow no such op
    // Production LM calls the provider the flow installed from INSIDE the
    // certificate read or the card operation, when the channel needs a CAN or
    // an MRZ. CardSession has no accessor for an installed provider, so a test
    // wires these to RawCryptoFlow::credentialProvider() to model that call.
    std::function<void()> onPreflight;
    std::function<void()> onOp;

    RawCryptoPreflightOp preflightOp()
    {
        return [this](const ResolvedKey&, Mechanism m, std::span<const std::uint8_t>,
                      LibreSCRS::SmartCard::CardSession&) -> RawCryptoStatus {
            ++preflightCalls;
            preflightMechanism = m;
            if (onPreflight) {
                onPreflight();
            }
            return preflightStatus;
        };
    }

    // Set: the key the next flow's request names instead of the card's key.
    std::optional<LibreSCRS::Plugin::KeyId> requestKey;

    // The key the requests name: the card's key.
    [[nodiscard]] static LibreSCRS::Plugin::KeyId cardKeyIdentity()
    {
        return keyFilledWith(kCardKeyByte);
    }

    RawCryptoOp op(std::string name = "sign")
    {
        return [this, name = std::move(name)](const ResolvedKey& key, Mechanism m, std::span<const std::uint8_t>,
                                              const LibreSCRS::Secure::String* pin, LibreSCRS::SmartCard::CardSession&,
                                              LibreSCRS::CancelToken) -> RawCryptoResult {
            lastOp = name;
            opMechanism = m;
            opKeys.push_back(key.record.cardId.front());
            ++opCalls;
            if (onOp) {
                onOp();
            }
            opGotPin.push_back(pin != nullptr);
            if (key.record.protection == LibreSCRS::Plugin::KeyProtection::None) {
                // The card uses the key without a PIN: nothing is verified.
                return opResult;
            }
            if (keyAlwaysAuthenticates && pin == nullptr) {
                return RawCryptoResult{RawCryptoStatus::ConsentRequired, {}, true};
            }
            if (pin != nullptr) {
                ++verifyCalls;
                sawPin = !pin->empty();
                // Model the on-card VERIFY: a wrong PIN is AuthFailed, never the
                // op (mirrors verifyPinOnCard mapping InvalidPin -> AuthFailed).
                if (std::string{pin->view()} != cardPin) {
                    return RawCryptoResult{RawCryptoStatus::AuthFailed, {}};
                }
                channelVerified = true; // a successful verify arms the channel
            } else {
                sawNullPinOnce = true;
                if (dropChannelOnNextNullPinOp) {
                    dropChannelOnNextNullPinOp = false;
                    channelVerified = false; // idle-close dropped the held channel
                }
                if (!channelVerified) {
                    // Fresh/unverified channel + no PIN: the on-card PSO fails
                    // security-status, which LM folds to CardError (NOT AuthFailed).
                    return RawCryptoResult{RawCryptoStatus::CardError, {}};
                }
            }
            RawCryptoResult r = opResult;
            r.alwaysAuthenticate = keyAlwaysAuthenticates;
            return r;
        };
    }

    RawCryptoFlow make()
    {
        return RawCryptoFlow{deps()};
    }

    RawCryptoFlowDeps deps()
    {
        holder = makeHolder(failWith, candidates, [this] { ++sessionOpens; });
        return RawCryptoFlowDeps{
            .holder = *holder,
            .cardViews = cardViews,
            .credentialManager = credentialManager,
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .phaseSink = phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .key = requestKey.value_or(cardKeyIdentity()),
            .preflight = wirePreflight ? preflightOp() : RawCryptoPreflightOp{},
            .signOp = unwiredOp == "sign" ? RawCryptoOp{} : op("sign"),
            .decryptOp = unwiredOp == "decrypt" ? RawCryptoOp{} : op("decrypt"),
            .deriveOp = unwiredOp == "derive" ? RawCryptoOp{} : op("derive"),
            .token = source.token(),
            .anyPinVerified =
                [this]() {
                    ++leaseAnyCalls;
                    return !lease.empty();
                },
            .isPinVerified =
                [this](const std::string& pinId) {
                    leaseAsked.push_back(pinId);
                    return lease.contains(pinId);
                },
            .markPinVerified =
                [this](const std::string& pinId) {
                    leaseMarked.push_back(pinId);
                    lease.insert(pinId);
                },
            .clearPinVerified =
                [this](const std::string& pinId) {
                    leaseCleared.push_back(pinId);
                    lease.erase(pinId);
                },
            .allowPrompt = wireGate ? std::function<bool()>{[this]() {
                ++allowPromptCalls;
                return limiter != nullptr ? limiter->allow(LibreSCRS::Agent::CallerToken{"test-client"})
                                          : promptAllowed;
            }}
                                    : std::function<bool()>{},
            .promptBudgetLeft = wireGate ? std::function<bool()>{[this]() {
                ++budgetCalls;
                return limiter != nullptr ? limiter->wouldAllow(LibreSCRS::Agent::CallerToken{"test-client"})
                                          : promptAllowed;
            }}
                                         : std::function<bool()>{},
            // Read from the cache here, the way OperationLauncher::depsFor does at publish.
            .refusalGenerationAtPublish =
                LibreSCRS::Agent::PublishedRefusalGeneration{cache.refusalGenerationFor("card-A")},
            .mayManageCredentials = mayManage,
            .cardChanged = [this] { ++cardChanges; },
            .listing = [this] { return listing; },
        };
    }
};

constexpr auto kAwaiting = static_cast<std::uint32_t>(OperationPhase::AwaitingConsent);
constexpr auto kSigning = static_cast<std::uint32_t>(OperationPhase::Signing);

bool contains(const std::vector<std::uint32_t>& v, std::uint32_t p)
{
    for (const auto x : v) {
        if (x == p) {
            return true;
        }
    }
    return false;
}

const std::vector<std::uint8_t> kInput{0x01, 0x02, 0x03, 0x04};

constexpr LibreSCRS::Auth::PaceSecretKind kChannelSecrets[] = {LibreSCRS::Auth::PaceSecretKind::Can,
                                                               LibreSCRS::Auth::PaceSecretKind::Mrz};

// Asks the provider the flow installed for a channel secret, the way LM does
// when a channel needs one.
void askForChannelSecret(const RawCryptoFlow& flow, LibreSCRS::Auth::PaceSecretKind kind)
{
    static_cast<void>(
        flow.credentialProvider()(LibreSCRS::Auth::AuthRequirement::forPaceSecret(kind, LibreSCRS::LocalizedText{})));
}

} // namespace

TEST(RawCryptoFlow, SignSuccessReturnsBytes)
{
    Harness h;
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(r.bytes, (std::vector<std::uint8_t>{'S', 'I', 'G'}));
    auto acq = h.holder->acquire();
    ASSERT_TRUE(acq.has_value());
    EXPECT_TRUE(acq->session->hasCredentialProvider())
        << "the flow installs its provider on the held session (reset to a stateless no-op on exit) so the "
           "holder-owned session never re-invokes the dangling flow-scoped lambda";
    EXPECT_EQ(h.opCalls, 1);
}

TEST(RawCryptoFlow, PinIsCollectedViaThePrompterAndVerifiedOnTheRealPath)
{
    // The PIN-as-consent flow must collect the signing PIN from the agent
    // prompter (uncached, never off the wire) and hand it to the terminal op,
    // which verifies it on-card BEFORE the PSO. This drives the REAL verify->op
    // path (the op only succeeds because it received the right PIN), not a fake
    // that re-reads the provider.
    Harness h;
    h.cardPin = "1234"; // matches FakePrompter's default
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 1) << "the PIN came from the agent prompter";
    EXPECT_EQ(h.verifyCalls, 1) << "the terminal op received the PIN to verify on the first op";
    EXPECT_TRUE(h.sawPin);
    EXPECT_TRUE(contains(h.phaseSink.phases, kAwaiting));
    EXPECT_TRUE(contains(h.phaseSink.phases, kSigning));
}

TEST(RawCryptoFlow, WrongPinFromTheCardMapsAuthFailed)
{
    // The prompter returns a PIN the modeled card rejects: the op's verify step
    // returns AuthFailed, which must surface as AuthFailed (the host revokes the
    // lease + the next op re-prompts).
    Harness h;
    h.cardPin = "9999"; // prompter returns "1234" -> mismatch
    h.cache.noteRefusal("card-A", CredentialCache::RefusalKind::Cancelled);
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::AuthFailed);
    EXPECT_EQ(h.cache.refusalGenerationFor("card-A"), 1U) << "evicting the secrets keeps the card's refusal history";
    EXPECT_EQ(h.verifyCalls, 1) << "the verify ran on the real path";
    EXPECT_FALSE(h.lease.contains(kUserPinId)) << "a failed verify must NOT mark the lease verified";
}

TEST(RawCryptoFlow, FirstOpVerifiesThenSubsequentOpsSkipTheReprompt)
{
    // First op of a lease: prompt + verify, mark verified (which arms the modeled
    // on-card channel). Second op: skip the prompt (isPinVerified() true) and run
    // with a null PIN against the STILL-verified channel -> success. The PIN is
    // NEVER cached — only the boolean is. The fake op models the held channel's
    // verified state (a null-PIN op succeeds only because the channel stayed
    // verified), not a fake that ignores session state.
    Harness h;
    h.cardPin = "1234";
    auto flow1 = h.make();
    EXPECT_EQ(flow1.runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 1);
    EXPECT_EQ(h.verifyCalls, 1);
    EXPECT_TRUE(h.lease.contains(kUserPinId)) << "a successful verify+op marks the lease verified";
    EXPECT_TRUE(h.channelVerified) << "the verify armed the held channel";

    auto flow2 = h.make(); // new flow object, SAME lease state (the PIN verified)
    EXPECT_EQ(flow2.runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 1) << "no re-prompt on a verified lease";
    EXPECT_EQ(h.verifyCalls, 1) << "no re-verify on a verified lease";
    EXPECT_TRUE(h.sawNullPinOnce) << "the subsequent op ran with a null (already-verified) PIN";
}

TEST(RawCryptoFlow, RecoversWhenTheHeldChannelDropsUnderAVerifiedLease)
{
    // The desync wedge + recovery: the lease idle-timeout (10 min) is much
    // longer than the holder's idle-close (45s), so a held channel can be silently
    // dropped + reacquired FRESH (unverified) while the lease boolean still says
    // the PIN verified. The next op skips the verify (null PIN), the fresh channel's
    // on-card PSO fails security-status -> LM folds it to CardError (NOT
    // AuthFailed). Without recovery this wedges forever (the lease stays verified,
    // the host revokes only on AuthFailed). The flow must instead treat a
    // CardError on a verify-SKIPPED op as verify-state-loss: clear the lease,
    // re-prompt, re-verify, retry ONCE -> success.
    Harness h;
    h.cardPin = "1234";

    // First op: prompt + verify + mark verified (arms the channel + the lease).
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 1);
    EXPECT_TRUE(h.lease.contains(kUserPinId));
    EXPECT_TRUE(h.channelVerified);

    // The holder idle-closes between ops: the NEXT null-PIN op sees a fresh,
    // unverified channel. The lease boolean is STILL true (the wedge condition).
    h.dropChannelOnNextNullPinOp = true;

    // Second op: skips the verify (lease still verified), the dropped channel
    // CardErrors, the flow recovers by re-prompting + re-verifying + retrying once.
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok) << "the flow recovered from the dropped channel";
    EXPECT_EQ(r.bytes, (std::vector<std::uint8_t>{'S', 'I', 'G'}));
    EXPECT_EQ(h.prompter.pinCalls, 2) << "recovery raised exactly one fresh PIN prompt";
    EXPECT_GE(h.verifyCalls, 2) << "the retry re-verified the PIN on-card";
    EXPECT_TRUE(h.lease.contains(kUserPinId)) << "the successful retry re-marks the lease verified";
}

TEST(RawCryptoFlow, RecoveryRetryThatStillFailsSurfacesTheError)
{
    // If the recovery retry (now with a real verify) STILL CardErrors, the flow
    // must surface CardError — never loop. Model a channel that stays dropped:
    // the first null-PIN op CardErrors (dropped), and even the re-verified retry
    // hits a card that fails the op (channel never re-arms). Exactly one extra
    // prompt at worst, then the error is surfaced.
    Harness h;
    h.cardPin = "1234";
    // Prime a verified lease (no on-card op yet — set the lease boolean directly).
    h.lease.insert(kUserPinId);
    h.channelVerified = false;                                    // channel already dropped (idle-close)
    h.opResult = RawCryptoResult{RawCryptoStatus::CardError, {}}; // a card that keeps failing

    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::CardError);
    EXPECT_EQ(h.prompter.pinCalls, 1) << "exactly one recovery prompt, then give up";
    EXPECT_FALSE(h.lease.contains(kUserPinId)) << "the lease was cleared on the verify-state-loss path";
}

TEST(RawCryptoFlow, AKeyTheCardMarksAsksForThePinOnEverySignature)
{
    // The card wants the PIN before every use of this key. The first signature
    // presents it and must NOT warm the lease; the second asks again.
    Harness h;
    h.keyAlwaysAuthenticates = true;
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_FALSE(h.lease.contains(kUserPinId)) << "a per-operation key must not mark the lease verified";
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 2) << "two signatures, two prompts";
    EXPECT_EQ(h.verifyCalls, 2);
}

TEST(RawCryptoFlow, AKeyTheCardMarksAsksEvenUnderAWarmLease)
{
    // Another key of the card warmed the lease. The marked key still asks, and
    // the lease stays warm for the others: nothing about it was wrong.
    Harness h;
    h.lease.insert(kUserPinId);
    h.channelVerified = true;
    h.keyAlwaysAuthenticates = true;
    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 1);
    EXPECT_EQ(h.verifyCalls, 1) << "the retry carried this operation's PIN";
    EXPECT_TRUE(h.lease.contains(kUserPinId)) << "consent for one key is not a lost channel";
}

TEST(RawCryptoFlow, AMarkedKeyNeverReArmsALeaseResetDuringItsConsent)
{
    // The lease is reset while the human sits in the marked key's consent
    // prompt (a re-grant, a context-specific login). The marked key's
    // successful retry must not arm it again: the next ordinary-key op would
    // otherwise run with no prompt after an explicit reset.
    Harness h;
    h.lease.insert(kUserPinId);
    h.channelVerified = true;
    h.keyAlwaysAuthenticates = true;
    h.prompter.onPin = [&h] { h.lease.erase(kUserPinId); };
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 1);
    EXPECT_FALSE(h.lease.contains(kUserPinId)) << "a marked key never arms the lease, not even on the retry";
}

TEST(RawCryptoFlow, EveryPromptAsksTheHostFirst)
{
    // Charged per prompt, wherever it is raised.
    Harness marked; // a marked key under a warm lease prompts
    marked.lease.insert(kUserPinId);
    marked.channelVerified = true;
    marked.keyAlwaysAuthenticates = true;
    EXPECT_EQ(marked.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(marked.allowPromptCalls, 1);

    Harness ordinary; // an ordinary key under the same lease prompts for nothing
    ordinary.lease.insert(kUserPinId);
    ordinary.channelVerified = true;
    EXPECT_EQ(ordinary.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(ordinary.allowPromptCalls, 0);

    Harness lost; // the recovery re-prompt is a prompt too
    lost.lease.insert(kUserPinId);
    lost.channelVerified = false;
    EXPECT_EQ(lost.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(lost.allowPromptCalls, 1);

    Harness cold; // and so is the first prompt of a lease
    EXPECT_EQ(cold.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(cold.allowPromptCalls, 1);
}

TEST(RawCryptoFlow, ARefusedPromptRaisesNothingAndSaysRateLimited)
{
    Harness h;
    h.promptAllowed = false;
    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::RateLimited);
    EXPECT_EQ(h.prompter.pinCalls, 0) << "a refused prompt is never shown";
    EXPECT_EQ(h.opCalls, 0) << "and the card is never touched";
    EXPECT_EQ(h.sessionOpens, 0) << "a refused cold prompt does not even open the card session";
    EXPECT_EQ(h.preflightCalls, 0) << "a caller over its budget is not even checked against the key";

    // A refused re-prompt under a warm lease: the marked key is never used.
    Harness warm;
    warm.lease.insert(kUserPinId);
    warm.channelVerified = true;
    warm.keyAlwaysAuthenticates = true;
    warm.promptAllowed = false;
    EXPECT_EQ(warm.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::RateLimited);
    EXPECT_EQ(warm.prompter.pinCalls, 0);
    EXPECT_EQ(warm.verifyCalls, 0) << "no PIN reached the card";
}

TEST(RawCryptoFlow, AFlowHandedNoPromptGateRaisesNoPrompt)
{
    // A host that forgets to wire its per-caller budget must not get free
    // prompts: no gate is a refusal, never an unlimited budget.
    Harness h;
    h.wireGate = false;
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::RateLimited);
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.sessionOpens, 0);
    EXPECT_EQ(h.preflightCalls, 0) << "a caller over its budget is not even checked against the key";

    Harness warm; // the re-prompt for a marked key is refused the same way
    warm.wireGate = false;
    warm.lease.insert(kUserPinId);
    warm.channelVerified = true;
    warm.keyAlwaysAuthenticates = true;
    EXPECT_EQ(warm.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::RateLimited);
    EXPECT_EQ(warm.prompter.pinCalls, 0);
    EXPECT_EQ(warm.verifyCalls, 0);
}

TEST(RawCryptoFlow, AnEmptyPinIsADismissedPromptNotAPin)
{
    // A prompter that answers Ok with nothing typed. An empty PIN handed to the
    // plugin erases its deposit, and the card would then run the operation on
    // whatever state the held session already carries. It must stop here, as a
    // dismissed prompt does: nothing reaches the card, the lease stays cold, and
    // the one prompt it cost is charged once.
    Harness h;
    h.prompter.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{}, ""};
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Cancelled);
    EXPECT_EQ(h.opCalls, 0) << "no operation without a PIN";
    EXPECT_FALSE(h.lease.contains(kUserPinId)) << "an empty answer never warms the lease";
    EXPECT_EQ(h.allowPromptCalls, 1);
    EXPECT_FALSE(contains(h.phaseSink.phases, kSigning));

    // A marked key under a warm lease: the consent re-prompt answered empty.
    Harness warm;
    warm.lease.insert(kUserPinId);
    warm.channelVerified = true;
    warm.keyAlwaysAuthenticates = true;
    warm.prompter.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{}, ""};
    EXPECT_EQ(warm.make().runDecrypt(Mechanism::RsaPkcs1Decrypt, kInput).outcome, RawCryptoFlow::Outcome::Cancelled);
    EXPECT_EQ(warm.opCalls, 1) << "only the PIN-less probe that asked for consent";
    EXPECT_EQ(warm.verifyCalls, 0) << "no PIN, empty or not, reached the card";
    EXPECT_EQ(warm.allowPromptCalls, 1);
}

TEST(RawCryptoFlow, AMarkedKeyThenAnOrdinaryKeyCostsAtMostOnePrompt)
{
    // A hash-on-card plugin holds no PIN after a marked key's operation. The
    // ordinary key's next op under the warm lease then fails on the card, and
    // the recovery asks once: one extra prompt, never a failed signature.
    Harness h;
    ASSERT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome,
              RawCryptoFlow::Outcome::Ok); // ordinary key: prompt, lease warm
    ASSERT_TRUE(h.lease.contains(kUserPinId));
    h.keyAlwaysAuthenticates = true;
    ASSERT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome,
              RawCryptoFlow::Outcome::Ok); // marked key: its own prompt
    h.keyAlwaysAuthenticates = false;
    h.dropChannelOnNextNullPinOp = true; // the erased deposit, as the card sees it
    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 3) << "first, marked, and exactly one recovery";
    EXPECT_TRUE(h.lease.contains(kUserPinId)) << "the recovered ordinary key re-arms the lease";
}

TEST(RawCryptoFlow, DecryptRoutesToDecryptOp)
{
    Harness h;
    h.cardPin = "1234";
    h.opResult = RawCryptoResult{RawCryptoStatus::Ok, {'P', 'T'}};
    auto r = h.make().runDecrypt(Mechanism::RsaPkcs1Decrypt, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(r.bytes, (std::vector<std::uint8_t>{'P', 'T'}));
    EXPECT_EQ(h.verifyCalls, 1) << "decrypt also verifies the PIN on the real path";
}

TEST(RawCryptoFlow, KeyNotFoundMaps)
{
    Harness h;
    h.cardPin = "1234";
    h.opResult = RawCryptoResult{RawCryptoStatus::KeyNotFound, {}};
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::KeyNotFound);
}

TEST(RawCryptoFlow, NotSupportedMaps)
{
    // The NAM-sign / NAM-decrypt degraded path: the resolving plugin has no raw
    // primitive -> NotSupported -> the host returns CKR_FUNCTION_NOT_SUPPORTED.
    Harness h;
    h.cardPin = "1234";
    h.opResult = RawCryptoResult{RawCryptoStatus::NotSupported, {}};
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::NotSupported);
}

TEST(RawCryptoFlow, CardErrorMaps)
{
    Harness h;
    h.cardPin = "1234";
    h.opResult = RawCryptoResult{RawCryptoStatus::CardError, {}};
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::CardError);
}

TEST(RawCryptoFlow, PrompterCancelMapsCancelled)
{
    // The user declines the PIN prompt. The flow detects PromptStatus::Cancelled
    // BEFORE the terminal op and remaps to Cancelled (a user-declined consent is
    // never a card fault). The op never runs.
    Harness h;
    h.prompter.pinResult = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Cancelled);
    EXPECT_EQ(h.opCalls, 0) << "no card op attempted when consent was declined";
}

TEST(RawCryptoFlow, AnEntryWindowTheClockClosedMapsCancelled)
{
    // Nobody typed a PIN before the entry window's deadline. Nothing reached
    // the card and nothing broke, so the caller is told what a dismissed prompt
    // tells it: a device error makes a client reconnect and ask again, and the
    // person who walked away comes back to one window after another.
    Harness h;
    h.prompter.pinResult = PromptResult{PromptStatus::Timeout, std::nullopt, ""};
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Cancelled);
    EXPECT_EQ(h.prompter.pinCalls, 1);
    EXPECT_EQ(h.opCalls, 0) << "no card op attempted when the entry window expired";
}

// The same flow raises a second kind of window: the CAN or MRZ a card behind
// PACE needs before its certificates can be read. Closed without a secret, it
// leaves the key unresolved, and the request must end the way a PIN window
// closed without a PIN ends it -- not as the card or the key being at fault.
TEST(RawCryptoFlow, AChannelSecretWindowTheHolderDismissedMapsCancelled)
{
    for (const auto kind : kChannelSecrets) {
        Harness h;
        h.prompter.channelSecretResult = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};
        h.preflightStatus = RawCryptoStatus::KeyNotFound; // no channel, so no certificate to find the key by
        auto flow = h.make();
        h.onPreflight = [&] { askForChannelSecret(flow, kind); };
        auto r = flow.runSign(Mechanism::EcdsaSign, kInput);
        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Cancelled);
        EXPECT_EQ(h.prompter.channelSecretCalls, 1);
        EXPECT_EQ(h.prompter.pinCalls, 0) << "no PIN window after the holder said no";
        EXPECT_EQ(h.opCalls, 0);
    }
}

TEST(RawCryptoFlow, AChannelSecretWindowTheClockClosedMapsCancelled)
{
    for (const auto kind : kChannelSecrets) {
        Harness h;
        h.prompter.channelSecretResult = PromptResult{PromptStatus::Timeout, std::nullopt, ""};
        h.preflightStatus = RawCryptoStatus::KeyNotFound;
        auto flow = h.make();
        h.onPreflight = [&] { askForChannelSecret(flow, kind); };
        auto r = flow.runSign(Mechanism::EcdsaSign, kInput);
        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Cancelled);
        EXPECT_EQ(h.prompter.channelSecretCalls, 1);
        EXPECT_EQ(h.prompter.pinCalls, 0) << "no PIN window after the entry window expired";
        EXPECT_EQ(h.opCalls, 0);
    }
}

TEST(RawCryptoFlow, AChannelSecretWindowClosedDuringTheOperationMapsCancelled)
{
    // A verified lease runs the operation with no PIN window; the channel is
    // gone, the card wants its CAN again, and the holder closes that window or
    // lets it run out. Without the PIN that failure reads as a lost channel,
    // whose remedy is a PIN window and a second try: two more windows for a
    // person who has just declined one.
    for (const auto status : {PromptStatus::Cancelled, PromptStatus::Timeout}) {
        Harness h;
        h.lease.insert(kUserPinId);
        h.channelVerified = true;
        h.prompter.channelSecretResult = PromptResult{status, std::nullopt, ""};
        h.opResult = RawCryptoResult{RawCryptoStatus::CardError, {}};
        auto flow = h.make();
        h.onOp = [&] { askForChannelSecret(flow, LibreSCRS::Auth::PaceSecretKind::Can); };
        auto r = flow.runSign(Mechanism::EcdsaSign, kInput);
        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Cancelled);
        EXPECT_EQ(h.opCalls, 1) << "no second try";
        EXPECT_EQ(h.prompter.pinCalls, 0) << "no PIN window after a channel-secret window closed empty";
        EXPECT_TRUE(h.lease.contains(kUserPinId)) << "a window nobody answered says nothing about the lease";
    }
}

TEST(RawCryptoFlow, AChannelSecretWindowClosedOnTheRecoveryReadMapsCancelled)
{
    // A verified lease, a channel that really was lost: the first try fails,
    // the key is resolved again on the fresh channel, and it is that read which
    // wants the CAN. The holder closes the window or lets it run out.
    for (const auto status : {PromptStatus::Cancelled, PromptStatus::Timeout}) {
        Harness h;
        h.lease.insert(kUserPinId); // the lease says verified, the channel is not
        h.prompter.channelSecretResult = PromptResult{status, std::nullopt, ""};
        auto flow = h.make();
        h.onPreflight = [&] {
            if (h.preflightCalls == 2) {
                askForChannelSecret(flow, LibreSCRS::Auth::PaceSecretKind::Can);
                h.preflightStatus = RawCryptoStatus::KeyNotFound; // no channel, so no certificate
            }
        };
        auto r = flow.runSign(Mechanism::EcdsaSign, kInput);
        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Cancelled);
        EXPECT_EQ(h.preflightCalls, 2);
        EXPECT_EQ(h.prompter.channelSecretCalls, 1);
        EXPECT_EQ(h.prompter.pinCalls, 0) << "no PIN window after a channel-secret window closed empty";
        EXPECT_EQ(h.opCalls, 1) << "no second try";
    }
}

TEST(RawCryptoFlow, AChannelSecretWindowClosedDuringTheRecoveryRetryMapsCancelled)
{
    // The same lost channel, but the key resolves and the PIN is given; it is
    // the second try that loses the channel and has its CAN window closed.
    for (const auto status : {PromptStatus::Cancelled, PromptStatus::Timeout}) {
        Harness h;
        h.lease.insert(kUserPinId);
        h.prompter.channelSecretResult = PromptResult{status, std::nullopt, ""};
        h.opResult = RawCryptoResult{RawCryptoStatus::CardError, {}};
        auto flow = h.make();
        h.onOp = [&] {
            if (h.opCalls == 2) {
                askForChannelSecret(flow, LibreSCRS::Auth::PaceSecretKind::Can);
            }
        };
        auto r = flow.runSign(Mechanism::EcdsaSign, kInput);
        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Cancelled);
        EXPECT_EQ(h.opCalls, 2);
        EXPECT_EQ(h.prompter.pinCalls, 1);
        EXPECT_EQ(h.prompter.channelSecretCalls, 1);
        EXPECT_FALSE(h.lease.contains(kUserPinId)) << "nothing was signed, so the lease is not armed again";
    }
}

// A prompter that broke, never answered or is too old to show the window is a
// fault, not a refusal by the holder -- and not a missing key either. The
// request ends the way the same fault on the PIN window ends it.
TEST(RawCryptoFlow, AChannelSecretPrompterFailureIsNotACancellation)
{
    for (const auto status : {PromptStatus::Error, PromptStatus::HelperTooOld}) {
        Harness h;
        h.prompter.channelSecretResult = PromptResult{status, std::nullopt, "prompter gone"};
        h.preflightStatus = RawCryptoStatus::KeyNotFound; // no channel, so no certificate to find the key by
        auto flow = h.make();
        h.onPreflight = [&] { askForChannelSecret(flow, LibreSCRS::Auth::PaceSecretKind::Can); };
        auto r = flow.runSign(Mechanism::EcdsaSign, kInput);
        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::CardError) << "the key is there; the prompter is what failed";
        EXPECT_EQ(h.prompter.channelSecretCalls, 1);
        EXPECT_EQ(h.prompter.pinCalls, 0);
        EXPECT_EQ(h.opCalls, 0);
    }
}

TEST(RawCryptoFlow, AChannelSecretPrompterFailureDuringTheOperationKeepsTheLease)
{
    // Under a verified lease the failed operation looks like a lost channel,
    // whose remedy clears the lease, reads the key again and asks for the PIN.
    // The channel was not lost: the prompter failed. The lease stays, and the
    // prompter that just failed is not asked for anything else.
    for (const auto status : {PromptStatus::Error, PromptStatus::HelperTooOld}) {
        Harness h;
        h.lease.insert(kUserPinId);
        h.channelVerified = true;
        h.prompter.channelSecretResult = PromptResult{status, std::nullopt, "prompter gone"};
        h.opResult = RawCryptoResult{RawCryptoStatus::CardError, {}};
        auto flow = h.make();
        h.onOp = [&] { askForChannelSecret(flow, LibreSCRS::Auth::PaceSecretKind::Can); };
        h.onPreflight = [&] {
            if (h.preflightCalls > 1) {
                askForChannelSecret(flow, LibreSCRS::Auth::PaceSecretKind::Can);
            }
        };
        auto r = flow.runSign(Mechanism::EcdsaSign, kInput);
        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::CardError);
        EXPECT_EQ(h.opCalls, 1) << "no second try";
        EXPECT_EQ(h.preflightCalls, 1) << "no second read of the key";
        EXPECT_EQ(h.prompter.channelSecretCalls, 1) << "no second channel-secret window";
        EXPECT_EQ(h.prompter.pinCalls, 0) << "no PIN window";
        EXPECT_TRUE(h.lease.contains(kUserPinId)) << "a prompter that failed says nothing about the lease";
    }
}

TEST(RawCryptoFlow, AFailedChannelSecretPrompterIsAskedOncePerOperation)
{
    // One read can need the channel more than once (a second candidate, the
    // MRZ after the CAN). A prompter that takes the request and never answers
    // costs its whole deadline each time it is asked, with the reader held.
    for (const auto status : {PromptStatus::Error, PromptStatus::HelperTooOld}) {
        Harness h;
        h.prompter.channelSecretResult = PromptResult{status, std::nullopt, "prompter gone"};
        h.preflightStatus = RawCryptoStatus::KeyNotFound;
        auto flow = h.make();
        h.onPreflight = [&] {
            for (const auto kind : kChannelSecrets) {
                askForChannelSecret(flow, kind);
                askForChannelSecret(flow, kind);
            }
        };
        auto r = flow.runSign(Mechanism::EcdsaSign, kInput);
        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::CardError);
        EXPECT_EQ(h.prompter.channelSecretCalls, 1);
    }
}

TEST(RawCryptoFlow, AFailedChannelSecretPrompterIsNotAskedForThePin)
{
    // The key resolved without the channel the prompter failed on (another
    // candidate carried it). The PIN window would go to the same prompter.
    Harness h;
    h.prompter.channelSecretResult = PromptResult{PromptStatus::Error, std::nullopt, "prompter gone"};
    auto flow = h.make();
    h.onPreflight = [&] { askForChannelSecret(flow, LibreSCRS::Auth::PaceSecretKind::Can); };
    auto r = flow.runSign(Mechanism::EcdsaSign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::CardError);
    EXPECT_EQ(h.prompter.channelSecretCalls, 1);
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.opCalls, 0);

    // A prompter too old for the channel-secret window answered at once and
    // can still show the PIN window.
    Harness old;
    old.prompter.channelSecretResult = PromptResult{PromptStatus::HelperTooOld, std::nullopt, ""};
    auto oldFlow = old.make();
    old.onPreflight = [&] { askForChannelSecret(oldFlow, LibreSCRS::Auth::PaceSecretKind::Can); };
    EXPECT_EQ(oldFlow.runSign(Mechanism::EcdsaSign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(old.prompter.pinCalls, 1);
}

TEST(RawCryptoFlow, PrompterErrorMapsCardError)
{
    // The prompter UI broke (Error, no secret): no PIN to verify, surface
    // CardError, never reach the card op.
    Harness h;
    h.prompter.pinResult = PromptResult{PromptStatus::Error, std::nullopt, "prompter gone"};
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::CardError);
    EXPECT_EQ(h.opCalls, 0);
}

TEST(RawCryptoFlow, OpenFailedMapsCardError)
{
    Harness h;
    h.failWith = LibreSCRS::SmartCard::OpenError{LibreSCRS::SmartCard::OpenError::Kind::ReaderUnavailable,
                                                 LibreSCRS::LocalizedText{}};
    auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::CardError);
    EXPECT_EQ(h.opCalls, 0) << "no card op attempted when the session never opened";
}

// A request the key refuses (wrong family, wrong length, a point off the
// curve) never asks for a PIN and never reaches the key. A cold lease's
// budget was asked when the request arrived, before the card session was
// opened, but nothing is charged for a prompt never raised; a verified lease
// stays verified.
TEST(RawCryptoFlow, ARequestTheKeyRefusesRaisesNoPinPrompt)
{
    Harness cold;
    cold.preflightStatus = RawCryptoStatus::InvalidInput;
    EXPECT_EQ(cold.make().runSign(Mechanism::EcdsaSign, kInput).outcome, RawCryptoFlow::Outcome::InvalidInput);
    EXPECT_EQ(cold.budgetCalls, 1) << "the cold budget is asked on entry, before the session opens";
    EXPECT_EQ(cold.allowPromptCalls, 0) << "and nothing is charged: no prompt was raised";
    EXPECT_EQ(cold.sessionOpens, 1);
    EXPECT_EQ(cold.preflightCalls, 1);
    EXPECT_EQ(cold.prompter.pinCalls, 0) << "no PIN prompt for a request the key refuses";
    EXPECT_EQ(cold.opCalls, 0);

    Harness warm;
    warm.lease.insert(kUserPinId);
    warm.channelVerified = true;
    warm.preflightStatus = RawCryptoStatus::InvalidInput;
    EXPECT_EQ(warm.make().runSign(Mechanism::EcdsaSign, kInput).outcome, RawCryptoFlow::Outcome::InvalidInput);
    EXPECT_EQ(warm.prompter.pinCalls, 0);
    EXPECT_EQ(warm.allowPromptCalls, 0) << "a verified lease is never charged";
    EXPECT_TRUE(warm.lease.contains(kUserPinId)) << "a refusal before the card never resets the lease";
}

// KeyNotFound and NotSupported decided before the prompt ask for nothing either.
TEST(RawCryptoFlow, ARefusalFromThePreflightAsksForNothing)
{
    for (const auto s : {RawCryptoStatus::KeyNotFound, RawCryptoStatus::NotSupported}) {
        Harness h;
        h.preflightStatus = s;
        const auto r = h.make().runDecrypt(Mechanism::RsaPkcs1Decrypt, kInput);
        EXPECT_NE(r.outcome, RawCryptoFlow::Outcome::Ok);
        EXPECT_EQ(h.prompter.pinCalls, 0);
        EXPECT_EQ(h.opCalls, 0);
    }
}

// The mechanism the caller named reaches both the check and the operation.
TEST(RawCryptoFlow, TheMechanismReachesThePreflightAndTheOperation)
{
    Harness h;
    EXPECT_EQ(h.make().runSign(Mechanism::EcdsaSign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.preflightMechanism, Mechanism::EcdsaSign);
    EXPECT_EQ(h.opMechanism, Mechanism::EcdsaSign);
}

// After a dropped channel the key is resolved again on the fresh one; a
// consent re-prompt for a marked key reuses the key already resolved.
TEST(RawCryptoFlow, ARecoveryRetryResolvesTheKeyAgain)
{
    Harness lost;
    lost.lease.insert(kUserPinId);
    lost.channelVerified = true;
    lost.dropChannelOnNextNullPinOp = true;
    EXPECT_EQ(lost.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(lost.preflightCalls, 2);

    Harness marked;
    marked.lease.insert(kUserPinId);
    marked.channelVerified = true;
    marked.keyAlwaysAuthenticates = true;
    EXPECT_EQ(marked.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(marked.preflightCalls, 1);
}

// The operation runs with exactly the key the preflight resolved -- on a
// recovery retry, the one resolved again on the fresh channel, not the first.
TEST(RawCryptoFlow, TheOperationUsesTheKeyThePreflightResolved)
{
    Harness h;
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.opKeys, (std::vector<std::uint8_t>{1}));

    Harness lost;
    lost.lease.insert(kUserPinId);
    lost.channelVerified = true;
    lost.dropChannelOnNextNullPinOp = true;
    EXPECT_EQ(lost.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(lost.opKeys, (std::vector<std::uint8_t>{1, 2}));
}

// A flow handed no preflight refuses as a card error before any prompt and
// before the key is used.
TEST(RawCryptoFlow, AFlowHandedNoPreflightRefusesBeforeAnyPrompt)
{
    Harness h;
    h.wirePreflight = false;
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::CardError);
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.opCalls, 0);
}

// An operation the host did not wire is refused like a missing preflight: a
// card error before any PIN prompt, never a throw on the reader's worker.
TEST(RawCryptoFlow, AFlowHandedNoOperationRefusesBeforeAnyPrompt)
{
    for (const std::string missing : {"sign", "decrypt", "derive"}) {
        Harness h;
        h.unwiredOp = missing;
        auto flow = h.make();
        const auto r = missing == "sign"      ? flow.runSign(Mechanism::RsaPkcs1Sign, kInput)
                       : missing == "decrypt" ? flow.runDecrypt(Mechanism::RsaPkcs1Decrypt, kInput)
                                              : flow.runDerive(kInput);
        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::CardError) << missing;
        EXPECT_EQ(h.prompter.pinCalls, 0) << missing;
    }
}

// The operation's own InvalidInput (a mechanism the terminal cannot map) is
// surfaced, never read as a dropped channel.
TEST(RawCryptoFlow, AnInvalidInputFromTheOperationIsNotAChannelLoss)
{
    Harness h;
    h.lease.insert(kUserPinId);
    h.channelVerified = true;
    h.opResult = RawCryptoResult{RawCryptoStatus::InvalidInput, {}};
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::InvalidInput);
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_TRUE(h.lease.contains(kUserPinId));
}

// A key agreement is named apart from a signature in the prompt.
TEST(RawCryptoFlow, ADeriveAsksWithItsOwnPromptToken)
{
    Harness derive;
    EXPECT_EQ(derive.make().runDerive(kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(derive.prompter.lastArtifact, "pkcs11-derive");
    Harness sign;
    EXPECT_EQ(sign.make().runSign(Mechanism::EcdsaSign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(sign.prompter.lastArtifact, "pkcs11");
}

// Synthetic self-signed P-256 certificates. The first carries QcCompliance,
// QcSSCD and QcType esign with nonRepudiation (the layout of a real qualified
// signing certificate); the second has the same statements and no
// nonRepudiation. The rule itself is tested in LibreMiddleware.
const std::vector<std::uint8_t> kQualifiedSigningCert = {
    0x30, 0x82, 0x02, 0x3a, 0x30, 0x82, 0x01, 0xdf, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x3e, 0xe2, 0xa2, 0x09,
    0x55, 0x8d, 0x04, 0x5e, 0xbb, 0xf8, 0x11, 0x99, 0x55, 0xc3, 0x26, 0x5c, 0xdc, 0x93, 0xfc, 0x86, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x40, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04,
    0x06, 0x13, 0x02, 0x52, 0x53, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x0e, 0x4c, 0x69, 0x62,
    0x72, 0x65, 0x53, 0x43, 0x52, 0x53, 0x20, 0x54, 0x65, 0x73, 0x74, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x0f, 0x71, 0x63, 0x2d, 0x65, 0x73, 0x69, 0x67, 0x6e, 0x2d, 0x6e, 0x6f, 0x6e, 0x72, 0x65, 0x70, 0x30,
    0x20, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x33, 0x31, 0x30, 0x30, 0x37, 0x32, 0x32, 0x5a, 0x18, 0x0f, 0x32,
    0x31, 0x32, 0x36, 0x31, 0x31, 0x30, 0x39, 0x31, 0x30, 0x30, 0x37, 0x32, 0x32, 0x5a, 0x30, 0x40, 0x31, 0x0b, 0x30,
    0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x52, 0x53, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55, 0x04, 0x0a,
    0x0c, 0x0e, 0x4c, 0x69, 0x62, 0x72, 0x65, 0x53, 0x43, 0x52, 0x53, 0x20, 0x54, 0x65, 0x73, 0x74, 0x31, 0x18, 0x30,
    0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x71, 0x63, 0x2d, 0x65, 0x73, 0x69, 0x67, 0x6e, 0x2d, 0x6e, 0x6f,
    0x6e, 0x72, 0x65, 0x70, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x7f, 0x1a, 0xc9, 0x15, 0xcd, 0x2f, 0x18,
    0xab, 0xea, 0xa2, 0x26, 0x0b, 0x0a, 0xed, 0x6a, 0x95, 0x08, 0xeb, 0x80, 0xe5, 0x02, 0x0c, 0xf2, 0x08, 0x54, 0xef,
    0x26, 0x15, 0x6b, 0xb7, 0x8b, 0x52, 0xa9, 0x4a, 0x21, 0x51, 0x36, 0x75, 0xf0, 0xe2, 0x6a, 0x23, 0x8b, 0x5c, 0xcb,
    0xc6, 0x6d, 0x87, 0x1b, 0xbd, 0x74, 0xc1, 0x58, 0xe2, 0x8c, 0xc7, 0x2b, 0xd6, 0x73, 0xb8, 0x90, 0x7d, 0x99, 0x4b,
    0xa3, 0x81, 0xb4, 0x30, 0x81, 0xb1, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xe5, 0x74,
    0x89, 0xf4, 0x76, 0x21, 0xca, 0x56, 0xa5, 0x08, 0x09, 0xa1, 0x6b, 0xd3, 0x94, 0x72, 0x8b, 0xe3, 0xca, 0xd6, 0x30,
    0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xe5, 0x74, 0x89, 0xf4, 0x76, 0x21, 0xca,
    0x56, 0xa5, 0x08, 0x09, 0xa1, 0x6b, 0xd3, 0x94, 0x72, 0x8b, 0xe3, 0xca, 0xd6, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d,
    0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x06, 0xc0, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01,
    0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x51, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x03, 0x01, 0x01,
    0xff, 0x04, 0x42, 0x30, 0x40, 0x30, 0x15, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x0b, 0x02, 0x30, 0x09,
    0x06, 0x07, 0x04, 0x00, 0x8b, 0xec, 0x49, 0x01, 0x01, 0x30, 0x08, 0x06, 0x06, 0x04, 0x00, 0x8e, 0x46, 0x01, 0x01,
    0x30, 0x08, 0x06, 0x06, 0x04, 0x00, 0x8e, 0x46, 0x01, 0x04, 0x30, 0x13, 0x06, 0x06, 0x04, 0x00, 0x8e, 0x46, 0x01,
    0x06, 0x30, 0x09, 0x06, 0x07, 0x04, 0x00, 0x8e, 0x46, 0x01, 0x06, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0x91, 0xb8, 0xbe, 0x15, 0xdc, 0x2b,
    0xef, 0x56, 0x78, 0x64, 0x12, 0x04, 0x2b, 0xd1, 0x06, 0xe4, 0x21, 0x1f, 0xcb, 0x05, 0xfd, 0xe1, 0xae, 0x54, 0x85,
    0x77, 0x1c, 0x2b, 0x84, 0x9c, 0x97, 0xef, 0x02, 0x21, 0x00, 0xbd, 0xde, 0x6b, 0xea, 0x0b, 0x8d, 0x9f, 0xdd, 0x6b,
    0xa8, 0x19, 0x3c, 0xf7, 0x76, 0x02, 0xe8, 0xec, 0xa6, 0x12, 0x40, 0xcf, 0x45, 0x01, 0x23, 0x64, 0xf6, 0xb0, 0x17,
    0xbc, 0x85, 0x4a, 0xac};
const std::vector<std::uint8_t> kQcWithoutNonRepudiationCert = {
    0x30, 0x82, 0x02, 0x29, 0x30, 0x82, 0x01, 0xce, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x30, 0xef, 0xf1, 0x30,
    0xd3, 0x76, 0x0a, 0xbd, 0xe4, 0x1f, 0x09, 0x26, 0x6e, 0x4f, 0x32, 0xa4, 0xdd, 0x6c, 0x45, 0x68, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x43, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04,
    0x06, 0x13, 0x02, 0x52, 0x53, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x0e, 0x4c, 0x69, 0x62,
    0x72, 0x65, 0x53, 0x43, 0x52, 0x53, 0x20, 0x54, 0x65, 0x73, 0x74, 0x31, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04,
    0x03, 0x0c, 0x12, 0x71, 0x63, 0x2d, 0x65, 0x73, 0x69, 0x67, 0x6e, 0x2d, 0x6e, 0x6f, 0x2d, 0x6e, 0x6f, 0x6e, 0x72,
    0x65, 0x70, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x30, 0x33, 0x31, 0x30, 0x30, 0x37, 0x30, 0x30, 0x5a,
    0x18, 0x0f, 0x32, 0x31, 0x32, 0x36, 0x31, 0x31, 0x30, 0x39, 0x31, 0x30, 0x30, 0x37, 0x30, 0x30, 0x5a, 0x30, 0x43,
    0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x52, 0x53, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03,
    0x55, 0x04, 0x0a, 0x0c, 0x0e, 0x4c, 0x69, 0x62, 0x72, 0x65, 0x53, 0x43, 0x52, 0x53, 0x20, 0x54, 0x65, 0x73, 0x74,
    0x31, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x12, 0x71, 0x63, 0x2d, 0x65, 0x73, 0x69, 0x67, 0x6e,
    0x2d, 0x6e, 0x6f, 0x2d, 0x6e, 0x6f, 0x6e, 0x72, 0x65, 0x70, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x98,
    0xf0, 0x50, 0x20, 0x7c, 0x2c, 0x6d, 0xf9, 0x5b, 0x02, 0xc2, 0xd1, 0xf6, 0x39, 0x07, 0x5e, 0x6c, 0x3c, 0xbd, 0x40,
    0x96, 0xfc, 0xea, 0xbd, 0x02, 0xd3, 0xed, 0xbf, 0xd6, 0x14, 0x9d, 0xcd, 0x51, 0x9d, 0x42, 0x70, 0xd1, 0x44, 0x7f,
    0x4c, 0xc1, 0xfc, 0x21, 0xf4, 0xd7, 0x43, 0x32, 0xb5, 0x0c, 0x2b, 0xb2, 0x27, 0x2c, 0x9c, 0x51, 0xbf, 0x23, 0x37,
    0xf4, 0xf1, 0x79, 0x95, 0x60, 0x95, 0xa3, 0x81, 0x9d, 0x30, 0x81, 0x9a, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e,
    0x04, 0x16, 0x04, 0x14, 0x54, 0xdc, 0xbc, 0x89, 0x85, 0xfc, 0x36, 0x88, 0x86, 0x62, 0x7c, 0xe2, 0xfa, 0x69, 0xae,
    0x3b, 0xb8, 0xbe, 0x23, 0x1d, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x54,
    0xdc, 0xbc, 0x89, 0x85, 0xfc, 0x36, 0x88, 0x86, 0x62, 0x7c, 0xe2, 0xfa, 0x69, 0xae, 0x3b, 0xb8, 0xbe, 0x23, 0x1d,
    0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x0c, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x3a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05,
    0x05, 0x07, 0x01, 0x03, 0x01, 0x01, 0xff, 0x04, 0x2b, 0x30, 0x29, 0x30, 0x08, 0x06, 0x06, 0x04, 0x00, 0x8e, 0x46,
    0x01, 0x01, 0x30, 0x08, 0x06, 0x06, 0x04, 0x00, 0x8e, 0x46, 0x01, 0x04, 0x30, 0x13, 0x06, 0x06, 0x04, 0x00, 0x8e,
    0x46, 0x01, 0x06, 0x30, 0x09, 0x06, 0x07, 0x04, 0x00, 0x8e, 0x46, 0x01, 0x06, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0xeb, 0xc1, 0xfc, 0x27,
    0x6f, 0x48, 0x69, 0x7b, 0xc4, 0xd9, 0xb1, 0x19, 0x01, 0x5f, 0x03, 0x4b, 0xc8, 0xe5, 0x4b, 0x75, 0xc1, 0x44, 0x93,
    0x75, 0x7b, 0xe8, 0x07, 0xa5, 0x9c, 0x14, 0xf3, 0xc3, 0x02, 0x21, 0x00, 0xf8, 0xd4, 0x1a, 0xb9, 0xb5, 0xbc, 0x18,
    0x35, 0xc7, 0x90, 0x7b, 0x51, 0x15, 0x97, 0x0a, 0x51, 0x9c, 0x96, 0x38, 0x13, 0x26, 0x97, 0xf1, 0x69, 0x19, 0x07,
    0x8f, 0x25, 0x78, 0x07, 0x3d, 0x81};

// A signature with a key whose certificate is qualified for electronic
// signatures says so in the PIN prompt; any other use of that key, and a
// signature with any other key, keeps its usual token.
TEST(RawCryptoFlow, ASignatureWithAQualifiedKeyAsksWithTheQualifiedToken)
{
    Harness qualified;
    qualified.keyCertDer = kQualifiedSigningCert;
    EXPECT_EQ(qualified.make().runSign(Mechanism::EcdsaSign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(qualified.prompter.lastArtifact, "pkcs11-qualified");

    Harness derive;
    derive.keyCertDer = kQualifiedSigningCert;
    EXPECT_EQ(derive.make().runDerive(kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(derive.prompter.lastArtifact, "pkcs11-derive");

    Harness notQualified;
    notQualified.keyCertDer = kQcWithoutNonRepudiationCert;
    EXPECT_EQ(notQualified.make().runSign(Mechanism::EcdsaSign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(notQualified.prompter.lastArtifact, "pkcs11");
}

// A derive is charged, checked and consented exactly like a signature.
TEST(RawCryptoFlow, ADeriveRunsTheDeriveOpWithEcdh)
{
    Harness h;
    h.opResult = RawCryptoResult{RawCryptoStatus::Ok, std::vector<std::uint8_t>(32, 0x5A)};
    const auto r = h.make().runDerive(kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(r.bytes, std::vector<std::uint8_t>(32, 0x5A));
    EXPECT_EQ(h.lastOp, "derive");
    EXPECT_EQ(h.preflightMechanism, Mechanism::EcdhDerive);
    EXPECT_EQ(h.opMechanism, Mechanism::EcdhDerive);
    EXPECT_EQ(h.allowPromptCalls, 1);
    EXPECT_TRUE(h.lease.contains(kUserPinId));
}

TEST(RawCryptoFlow, ADeriveWithAMarkedKeyAsksEveryTime)
{
    Harness h;
    h.lease.insert(kUserPinId);
    h.channelVerified = true;
    h.keyAlwaysAuthenticates = true;
    EXPECT_EQ(h.make().runDerive(kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 1);
    EXPECT_EQ(h.lastOp, "derive");
    EXPECT_TRUE(h.lease.contains(kUserPinId)) << "the lease's state is right for the card's other keys";
}

// The agent's PKCS#11 calls reach the flow through run(): a key agreement
// derives (and is named so in the prompt), an RSA decryption decrypts, every
// signature signs.
TEST(RawCryptoFlow, EachMechanismReachesItsOwnOperation)
{
    struct Case
    {
        Mechanism mechanism;
        const char* op;
        const char* artifact;
    };
    for (const Case& c :
         {Case{Mechanism::EcdhDerive, "derive", "pkcs11-derive"}, Case{Mechanism::RsaPkcs1Decrypt, "decrypt", "pkcs11"},
          Case{Mechanism::RsaPkcs1Sign, "sign", "pkcs11"}, Case{Mechanism::Sha256RsaPkcs1Sign, "sign", "pkcs11"},
          Case{Mechanism::EcdsaSign, "sign", "pkcs11"}}) {
        Harness h;
        EXPECT_EQ(h.make().run(c.mechanism, kInput).outcome, RawCryptoFlow::Outcome::Ok) << c.op;
        EXPECT_EQ(h.lastOp, c.op) << static_cast<int>(c.mechanism);
        EXPECT_EQ(h.opMechanism, c.mechanism) << c.op;
        EXPECT_EQ(h.prompter.lastArtifact, c.artifact) << c.op;
    }
}

// What the agent runs: its own preflight and the three card operations, each
// in its own slot. A decryption bound where the key agreement belongs, or no
// preflight at all, is caught here rather than on a card.
TEST(RawCryptoFlow, TheAgentBindsEachOperationToItsOwnSlot)
{
    using OpFn = RawCryptoResult (*)(const ResolvedKey&, Mechanism, std::span<const std::uint8_t>,
                                     const LibreSCRS::Secure::String*, LibreSCRS::SmartCard::CardSession&,
                                     LibreSCRS::CancelToken);
    using PreflightFn = RawCryptoStatus (*)(const ResolvedKey&, Mechanism, std::span<const std::uint8_t>,
                                            LibreSCRS::SmartCard::CardSession&);
    Harness h;
    RawCryptoFlowDeps deps = h.deps();
    bindLmRawCrypto(deps);
    const auto target = [](const RawCryptoOp& f) { return f.target<OpFn>() ? *f.target<OpFn>() : nullptr; };
    ASSERT_NE(deps.preflight.target<PreflightFn>(), nullptr);
    EXPECT_EQ(*deps.preflight.target<PreflightFn>(), &preflight);
    // The sign slot closes over the key the request named (the identity the
    // signature is checked against), so it is a closure, not the bare
    // function; RawSignSecondDefenceTest holds what it checks.
    ASSERT_TRUE(static_cast<bool>(deps.signOp));
    EXPECT_EQ(target(deps.signOp), nullptr);
    EXPECT_NE(target(deps.signOp), &decryptRaw);
    EXPECT_EQ(target(deps.decryptOp), &decryptRaw);
    EXPECT_EQ(target(deps.deriveOp), &deriveRaw);
    EXPECT_EQ(deps.key, Harness::cardKeyIdentity()) << "the binding touches nothing but the four seams";
    EXPECT_TRUE(deps.allowPrompt);
}

// The key is the one the read of the card resolves the request's key identity
// to. A key the card does not have is KeyNotFound before the check and before
// any prompt; the card is read once and nothing more is asked of it.
TEST(RawCryptoFlow, AKeyTheCardDoesNotHaveIsKeyNotFoundWithoutAPrompt)
{
    Harness h;
    RawCryptoFlowDeps deps = h.deps();
    deps.key = keyFilledWith(0x00);
    RawCryptoFlow flow{std::move(deps)};

    const auto r = flow.runSign(Mechanism::EcdsaSign, kInput);

    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::KeyNotFound);
    EXPECT_EQ(h.cardViews.reads, 1);
    EXPECT_EQ(h.preflightCalls, 0) << "no key to check";
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.opCalls, 0);
}

// A key the card describes but offers through no certificate -- its only
// certificate pairs with it by no proof -- is not one a raw request can name:
// KeyNotFound before the check and before any prompt, for every operation.
TEST(RawCryptoFlow, UnofferedKeyIsKeyNotFoundBeforeAnyPrompt)
{
    constexpr std::uint8_t kUnofferedKey = 0xC3;
    for (const char* op : {"sign", "decrypt", "derive"}) {
        Harness h;
        h.cardViews.otherKeys.push_back(
            {.certificateDer = {0x30, 0x03, 0x02, 0x01, 0x03}, .pin = kUserPin, .keyByte = kUnofferedKey});
        h.cardViews.unofferedKeyBytes.insert(kUnofferedKey);
        h.requestKey = keyFilledWith(kUnofferedKey);
        auto flow = h.make();

        const auto r = std::string_view{op} == "sign"      ? flow.runSign(Mechanism::RsaPkcs1Sign, kInput)
                       : std::string_view{op} == "decrypt" ? flow.runDecrypt(Mechanism::RsaPkcs1Decrypt, kInput)
                                                           : flow.runDerive(kInput);

        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::KeyNotFound) << op;
        EXPECT_EQ(h.cardViews.reads, 1) << op;
        EXPECT_EQ(h.preflightCalls, 0) << op << ": no key to check";
        EXPECT_EQ(h.prompter.pinCalls, 0) << op;
        EXPECT_EQ(h.allowPromptCalls, 0) << op << ": no prompt charged";
        EXPECT_EQ(h.opCalls, 0) << op;
    }
}

// The check and the operation are handed the key of one read: the one the
// key identity resolved to.
TEST(RawCryptoFlow, TheOperationRunsOnTheKeyTheReadResolved)
{
    Harness h;
    ASSERT_EQ(h.make().runSign(Mechanism::EcdsaSign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.cardViews.reads, 1);
    EXPECT_EQ(h.opKeys, std::vector<std::uint8_t>{1});
}

// Two keys of one card, each under its own PIN. A lease that has verified the
// first PIN still opens the prompt for the key under the second; once both are
// verified, neither prompts again.
TEST(RawCryptoFlow, LeaseForOnePinDoesNotCoverAKeyUnderAnotherPin)
{
    const LibreSCRS::Plugin::PinId signPin{0x82, LibreSCRS::Plugin::PinScope::Application, {}};
    const std::string signPinId = "0x82@app";
    const std::vector<std::uint8_t> signCertificate{0x30, 0x03, 0x02, 0x01, 0x02};
    constexpr std::uint8_t kSignKey = 0xB0;
    Harness h;
    h.cardViews.otherKeys.push_back({.certificateDer = signCertificate, .pin = signPin, .keyByte = kSignKey});

    ASSERT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    ASSERT_EQ(h.prompter.pinCalls, 1);
    ASSERT_EQ(h.lease, (std::set<std::string>{kUserPinId}));

    h.requestKey = keyFilledWith(kSignKey);
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 2) << "the user PIN verified in the lease does not stand for the signature PIN";
    EXPECT_EQ(h.allowPromptCalls, 2) << "the second prompt is charged too, once the key's PIN is known";
    EXPECT_EQ(h.opKeys.back(), kSignKey) << "the key under the second PIN ran";
    EXPECT_EQ(h.opGotPin, (std::vector<bool>{true, true})) << "each key's operation was handed its PIN";
    EXPECT_EQ(h.leaseAsked, (std::vector<std::string>{kUserPinId, signPinId}))
        << "the lease is asked about each key's own PIN";
    EXPECT_EQ(h.leaseMarked, (std::vector<std::string>{kUserPinId, signPinId}));
    EXPECT_TRUE(h.leaseCleared.empty());

    // Both PINs verified: neither key prompts.
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    h.requestKey.reset();
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 2);
    EXPECT_EQ(h.opGotPin, (std::vector<bool>{true, true, false, false}));
}

// A key the card uses without a PIN: no prompt, nothing asked of the lease,
// nothing written to it -- not on success, and not when the operation fails.
TEST(RawCryptoFlow, KeyWithoutPinTouchesNoLease)
{
    Harness h;
    h.cardViews.keyPin.reset();
    h.lease = {kUserPinId}; // another key's PIN, verified earlier in the lease

    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.opGotPin, (std::vector<bool>{false})) << "the operation was handed no PIN";

    h.opResult = RawCryptoResult{RawCryptoStatus::CardError, {}};
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::CardError);
    EXPECT_EQ(h.prompter.pinCalls, 0) << "a failure is no lost channel to recover with a PIN";
    EXPECT_EQ(h.opCalls, 2) << "and is not retried";

    EXPECT_TRUE(h.leaseAsked.empty());
    EXPECT_TRUE(h.leaseMarked.empty());
    EXPECT_TRUE(h.leaseCleared.empty());
    EXPECT_EQ(h.lease, (std::set<std::string>{kUserPinId}));
}

// A key under a PIN that has no name is refused before any prompt -- the card
// view does not offer it -- and the lease is not asked about it.
TEST(RawCryptoFlow, AKeyUnderAPinWithoutANameIsRefusedBeforeAnyPrompt)
{
    Harness h;
    h.cardViews.keyPin = LibreSCRS::Plugin::PinId{0x81, LibreSCRS::Plugin::PinScope::Df, {}}; // Df without a path
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::KeyNotFound);
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.opCalls, 0);
    EXPECT_TRUE(h.leaseAsked.empty());
}

// A verified PIN whose channel was lost is forgotten by its own name: the
// other PIN of the card stays verified.
TEST(RawCryptoFlow, ALostChannelForgetsOnlyTheKeysOwnPin)
{
    Harness h;
    const std::string signPinId = "0x82@app";
    h.lease = {kUserPinId, signPinId};
    h.channelVerified = true;
    h.dropChannelOnNextNullPinOp = true;
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(h.prompter.pinCalls, 1) << "the recovery asks for the key's PIN once";
    EXPECT_EQ(h.leaseCleared, (std::vector<std::string>{kUserPinId}));
    EXPECT_EQ(h.lease, (std::set<std::string>{kUserPinId, signPinId}));
    EXPECT_EQ(h.leaseMarked, (std::vector<std::string>{kUserPinId}));
}

// A cold lease and a key the card uses without a PIN: no prompt is ever
// raised, so none is charged. More operations than one window's budget all
// run, and the budget is whole afterwards.
TEST(RawCryptoFlow, AKeyWithoutAPinIsNeverChargedAPrompt)
{
    RateLimiter limiter([] { return std::chrono::steady_clock::time_point{}; });
    Harness h;
    h.limiter = &limiter;
    h.cardViews.keyPin.reset();
    for (std::size_t i = 0; i < 2 * RateLimiter::kMaxPerWindow + 1; ++i) {
        EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok) << "op " << i;
    }
    EXPECT_EQ(h.allowPromptCalls, 0) << "nothing charged";
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_TRUE(h.lease.empty()) << "the lease stays cold";
    for (std::size_t i = 0; i < RateLimiter::kMaxPerWindow; ++i) {
        EXPECT_TRUE(limiter.allow(CallerToken{"test-client"})) << "the whole budget is left, attempt " << i;
    }
}

// A caller already over its budget on a cold lease is refused before the card
// session is opened: no card I/O, no prompt, nothing charged.
TEST(RawCryptoFlow, ACallerOverItsBudgetIsRefusedBeforeAnyCardIo)
{
    RateLimiter limiter([] { return std::chrono::steady_clock::time_point{}; });
    for (std::size_t i = 0; i < RateLimiter::kMaxPerWindow; ++i) {
        ASSERT_TRUE(limiter.allow(CallerToken{"test-client"}));
    }
    Harness h;
    h.limiter = &limiter;
    EXPECT_EQ(h.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::RateLimited);
    EXPECT_EQ(h.sessionOpens, 0);
    EXPECT_EQ(h.cardViews.reads, 0);
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.allowPromptCalls, 0) << "the refusal at entry charges nothing";
}

// The recovery re-reads the card; a key that then names no PIN is not the key
// the lease verified, and nothing is asked for it.
TEST(RawCryptoFlow, AKeyReadAgainWithoutAPinEndsTheRecoveryAsKeyNotFound)
{
    Harness h;
    h.lease = {kUserPinId};
    h.channelVerified = true;
    h.dropChannelOnNextNullPinOp = true;
    h.cardViews.keyPinOnRead[2] = std::nullopt; // the second read finds the key without a PIN
    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);
    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::KeyNotFound);
    EXPECT_EQ(r.msgFallback, "pkcs11: the key read again names no PIN to ask for");
    EXPECT_EQ(h.cardViews.reads, 2);
    EXPECT_EQ(h.opCalls, 1) << "the key is not used again";
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.allowPromptCalls, 0);
}

// The lease's name for a key's PIN, and the keys that have none to give.
TEST(RawCryptoFlow, TheLeaseNamesAKeysPinOrRefusesAKeyItCannotName)
{
    using LibreSCRS::Plugin::KeyProtection;
    LibreSCRS::Plugin::KeyData key;
    const auto refused = [&key] {
        const auto named = leasePinOf(key);
        return !named.has_value() && named.error() == RawCryptoStatus::KeyNotFound;
    };
    const auto named = [&key]() -> std::optional<std::string> {
        const auto pin = leasePinOf(key);
        return pin.has_value() ? *pin : std::optional<std::string>{"<refused>"};
    };
    key.protection = KeyProtection::None;
    EXPECT_EQ(named(), std::nullopt) << "a key without a PIN has no PIN to name";
    key.protection = KeyProtection::Pin;
    key.pin = kUserPin;
    EXPECT_EQ(named(), kUserPinId);
    key.pin = LibreSCRS::Plugin::PinId{0x81, LibreSCRS::Plugin::PinScope::Df, {}}; // a Df without a path
    EXPECT_TRUE(refused()) << "a PIN without a name";
    key.pin.reset();
    EXPECT_TRUE(refused()) << "a key under a PIN its record does not name";
    key.protection = KeyProtection::Unknown;
    EXPECT_TRUE(refused()) << "a key whose protection is not known";
}

// --- before the PIN: the state of the PIN and of the key ---------------------

namespace {

using LibreSCRS::Plugin::PinState;

// The key's PIN as a card that reads its state lists it.
void signPin(LibreSCRS::Plugin::PinStatusEntry& pin, PinState state)
{
    pin.kind = LibreSCRS::Plugin::PinKind::SignPin;
    pin.label = "Signature PIN";
    pin.state = state;
    pin.retriesLeft = state == PinState::Blocked ? 0 : 2;
    pin.retriesMax = 3;
    pin.minLength = 4;
    pin.maxLength = 8;
}

bool activatedTheKey(const FakeCredentialManager& seam)
{
    return std::ranges::find(seam.calls, FakeCredentialManager::Call::ActivateSigningKey) != seam.calls.end();
}

} // namespace

TEST(RawCryptoFlow, PromptNamesThePinTheKeyTheCardAndRetries)
{
    Harness h;
    h.keyCertDer = certificateOver(testKey(TestKeyAlgorithm::EcP256, 0), "Raw key");
    h.cardViews.shape = [](int, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData& key) {
        signPin(pin, PinState::Operational);
        key.label = "Raw key";
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    ASSERT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    ASSERT_EQ(h.prompter.pinOptions.size(), 1U);
    const auto& o = h.prompter.pinOptions.front();
    EXPECT_EQ(o.purpose, LibreSCRS::PrompterWire::PromptPurpose::Use);
    EXPECT_EQ(o.pinKind, "sign");
    EXPECT_EQ(o.pinId, kUserPinId);
    EXPECT_EQ(o.pinLabel, "Signature PIN");
    EXPECT_EQ(o.keyLabel, "Raw key");
    EXPECT_EQ(o.cardLabel, "Raw key") << "the holder's name, never the reader's";
    EXPECT_EQ(o.retriesLeft, std::optional<std::uint32_t>{2});
    EXPECT_EQ(o.retriesMax, std::optional<std::uint32_t>{3});
    EXPECT_EQ(o.minLength, 4U);
    EXPECT_EQ(o.maxLength, 8U);
}

TEST(RawCryptoFlow, ActivatesTheKeyThenAsksToUse)
{
    Harness h;
    h.credentialManager.activateSigningKeyResult = {.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok};
    h.cardViews.shape = [](int read, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData& key) {
        signPin(pin, PinState::Operational);
        key.activationPending = read == 1;
        key.activatable = true;
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    ASSERT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_TRUE(activatedTheKey(h.credentialManager));
    ASSERT_EQ(h.prompter.pinOptions.size(), 2U);
    EXPECT_EQ(h.prompter.pinOptions[0].purpose, LibreSCRS::PrompterWire::PromptPurpose::ActivateKey);
    EXPECT_EQ(h.prompter.pinOptions[1].purpose, LibreSCRS::PrompterWire::PromptPurpose::Use);
    EXPECT_EQ(h.opCalls, 1);
    EXPECT_EQ(h.cardChanges, 1);
    EXPECT_EQ(h.allowPromptCalls, 1) << "one unit for the request";
}

TEST(RawCryptoFlow, InactiveKeyEndsWithTheChannelsOwnRefusal)
{
    Harness h;
    h.cardViews.shape = [](int, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData& key) {
        signPin(pin, PinState::Operational);
        key.activationPending = true;
        key.activatable = false;
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::NotSupported);
    EXPECT_EQ(h.prompter.notices, (std::vector{LibreSCRS::PrompterWire::NoticeKind::KeyNotActive}));
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.opCalls, 0);
}

TEST(RawCryptoFlow, PinAndKeyStateAreJudgedOnEveryOperationEvenUnderALease)
{
    Harness h;
    h.lease.insert(kUserPinId);
    h.cardViews.shape = [](int, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData&) {
        signPin(pin, PinState::Blocked);
        pin.recovery = LibreSCRS::Plugin::PinRecovery::None;
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::AuthFailed);
    EXPECT_EQ(h.prompter.notices, (std::vector{LibreSCRS::PrompterWire::NoticeKind::PinBlocked}));
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.opCalls, 0) << "zero sign calls";
}

TEST(RawCryptoFlow, LeaseOnlyDecidesWhetherThePromptOpens)
{
    const auto shape = [](int, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData&) {
        signPin(pin, PinState::Operational);
    };
    Harness warm;
    warm.lease.insert(kUserPinId);
    warm.channelVerified = true; // the held channel still has the PIN the lease verified
    warm.cardViews.shape = shape;
    EXPECT_EQ(warm.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(warm.prompter.pinCalls, 0);
    EXPECT_EQ(warm.opCalls, 1);
    EXPECT_EQ(warm.cardViews.reads, 1);

    Harness cold;
    cold.cardViews.shape = shape;
    EXPECT_EQ(cold.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_EQ(cold.prompter.pinCalls, 1);
    EXPECT_EQ(cold.opCalls, 1);
}

TEST(RawCryptoFlow, PreparationIsNeverOfferedUnderTheRulesOfTheRead)
{
    Harness h;
    h.cardViews.underRules = true;
    h.cardViews.shape = [](int, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData& key) {
        signPin(pin, PinState::Operational);
        key.activationPending = true; // a step that is never offered under the rules
        key.activatable = true;
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::NotSupported);
    EXPECT_FALSE(activatedTheKey(h.credentialManager));
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.cardViews.reads, 1) << "nothing is read again under the rules";
}

TEST(RawCryptoFlow, PromptReadsTheSecureMessagingDecisionFromTheCardView)
{
    Harness h;
    h.cardViews.underRules = true;
    h.cardViews.shape = [](int, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData&) {
        signPin(pin, PinState::Operational);
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    ASSERT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    ASSERT_EQ(h.prompter.pinOptions.size(), 1U);
    EXPECT_EQ(h.prompter.pinOptions.front().pinId, kUserPinId);
    EXPECT_EQ(h.prompter.pinOptions.front().retriesLeft, std::nullopt);
    EXPECT_EQ(h.prompter.pinOptions.front().retriesMax, std::nullopt);
}

TEST(RawCryptoFlow, BlockedPinIsAuthFailedOnTheRawPath)
{
    Harness h;
    h.cardViews.shape = [](int, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData&) {
        signPin(pin, PinState::Blocked);
        pin.recovery = LibreSCRS::Plugin::PinRecovery::IssuerProcess;
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::AuthFailed);
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.opCalls, 0);
}

TEST(RawCryptoFlow, PinThatCannotBePreparedIsNotSupportedOnTheRawPath)
{
    for (const auto state : {PinState::NeedsChange, PinState::Transport}) {
        Harness h;
        h.cardViews.shape = [state](int, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData&) {
            signPin(pin, state);
            pin.canChange = false;
            pin.activatable = false;
        };

        const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

        EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::NotSupported);
        EXPECT_EQ(h.prompter.pinCalls, 0);
        EXPECT_EQ(h.opCalls, 0);
        EXPECT_EQ(h.prompter.notices.size(), 1U);
    }
}

TEST(RawCryptoFlow, ManageDeniedOffersNoPreparation)
{
    Harness h;
    h.mayManage = [] { return false; };
    h.credentialManager.activateSigningKeyResult = {.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok};
    h.cardViews.shape = [](int, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData& key) {
        signPin(pin, PinState::Operational);
        key.activationPending = true;
        key.activatable = true;
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::NotSupported);
    EXPECT_FALSE(activatedTheKey(h.credentialManager));
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.opCalls, 0);
}

TEST(RawCryptoFlow, PromptUnderSecureMessagingNamesThePinAsTheListingDid)
{
    Harness h;
    h.cardViews.underRules = true;
    h.cardViews.listsNoPin = true;
    h.listing = ListedPin::listing(kUserPin, Harness::cardKeyIdentity());

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    ASSERT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    ASSERT_EQ(h.prompter.pinOptions.size(), 1U);
    const auto& o = h.prompter.pinOptions.front();
    EXPECT_EQ(o.pinKind, "sign");
    EXPECT_EQ(o.pinId, kUserPinId);
    EXPECT_EQ(o.pinLabel, ListedPin::kLabel);
    EXPECT_EQ(o.minLength, static_cast<std::uint32_t>(ListedPin::kMinLength));
    EXPECT_EQ(o.maxLength, static_cast<std::uint32_t>(ListedPin::kMaxLength));
    EXPECT_EQ(o.retriesLeft, std::nullopt);
    EXPECT_EQ(o.retriesMax, std::nullopt);

    Harness unlisted;
    unlisted.cardViews.underRules = true;
    unlisted.cardViews.listsNoPin = true;
    ASSERT_EQ(unlisted.make().runSign(Mechanism::RsaPkcs1Sign, kInput).outcome, RawCryptoFlow::Outcome::Ok);
    ASSERT_EQ(unlisted.prompter.pinOptions.size(), 1U);
    EXPECT_EQ(unlisted.prompter.pinOptions.front().pinKind, "unknown") << "no listing: the kind is not known";
}

// A lease outlives the channel it verified the PIN on; the fresh read after
// the loss shows the PIN blocked. That read is judged as the first was: the
// notice, AuthFailed, and no second operation with the key.
TEST(RawCryptoFlow, AStateTheReadAfterALostChannelShowsIsJudgedAsTheFirstReads)
{
    Harness h;
    h.lease.insert(kUserPinId);
    h.channelVerified = true;
    h.dropChannelOnNextNullPinOp = true;
    h.cardViews.shape = [](int read, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData&) {
        signPin(pin, read == 1 ? PinState::Operational : PinState::Blocked);
        pin.recovery = LibreSCRS::Plugin::PinRecovery::IssuerProcess;
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::AuthFailed);
    EXPECT_EQ(h.prompter.notices, (std::vector{LibreSCRS::PrompterWire::NoticeKind::PinBlocked}));
    EXPECT_EQ(h.prompter.pinCalls, 0);
    EXPECT_EQ(h.opCalls, 1) << "no second sign";
    EXPECT_EQ(h.cardViews.reads, 2);
}

// The PIN dialog after a lost channel names the PIN as the read after the
// loss does, not as the first read did.
TEST(RawCryptoFlow, PromptAfterALostChannelNamesThePinAsTheReadAfterIt)
{
    Harness h;
    h.lease.insert(kUserPinId);
    h.channelVerified = true;
    h.dropChannelOnNextNullPinOp = true;
    h.cardViews.shape = [](int read, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData&) {
        signPin(pin, PinState::Operational);
        pin.retriesLeft = read == 1 ? 3 : 1;
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    ASSERT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    ASSERT_EQ(h.prompter.pinOptions.size(), 1U);
    EXPECT_EQ(h.prompter.pinOptions.front().retriesLeft, std::optional<std::uint32_t>{1})
        << "the count of the read after the loss";
    EXPECT_EQ(h.opCalls, 2);
}

// A step the read after a lost channel calls for is taken through the same
// preparation: it charges the request, and the PIN dialog after it is not
// charged again.
TEST(RawCryptoFlow, AStepAfterALostChannelChargesTheRequestOnce)
{
    Harness h;
    h.lease.insert(kUserPinId);
    h.channelVerified = true;
    h.dropChannelOnNextNullPinOp = true;
    h.credentialManager.activateSigningKeyResult = {.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok};
    h.cardViews.shape = [](int read, LibreSCRS::Plugin::PinStatusEntry& pin, LibreSCRS::Plugin::KeyData& key) {
        signPin(pin, PinState::Operational);
        key.activationPending = read == 2;
        key.activatable = true;
    };

    const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

    ASSERT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
    EXPECT_TRUE(activatedTheKey(h.credentialManager));
    ASSERT_EQ(h.prompter.pinOptions.size(), 2U);
    EXPECT_EQ(h.prompter.pinOptions[0].purpose, LibreSCRS::PrompterWire::PromptPurpose::ActivateKey);
    EXPECT_EQ(h.prompter.pinOptions[1].purpose, LibreSCRS::PrompterWire::PromptPurpose::Use);
    EXPECT_EQ(h.allowPromptCalls, 1) << "one unit for the request";
    EXPECT_EQ(h.cardChanges, 1);
    EXPECT_EQ(h.opCalls, 2);
}

// Under the rules of secure messaging a lost channel is recovered as it was
// before any preparation: the key is resolved again on the fresh read and the
// PIN asked for once more. No step is taken there, and nothing is read but
// that one read -- not even when it shows a key that waits for activation,
// and also when the read under those rules lists the key's PIN.
// listsPin=true, keyWaits=true is the variant that guards the rule in the
// preparation; without a listed PIN the key that waits ends in a notice first.
TEST(RawCryptoFlow, ALostChannelUnderSecureMessagingTakesNoStepAndReadsOnlyOnceMore)
{
    for (const bool listsPin : {false, true}) {
        for (const bool keyWaits : {false, true}) {
            SCOPED_TRACE(testing::Message() << "listsPin=" << listsPin << " keyWaits=" << keyWaits);
            Harness h;
            h.lease.insert(kUserPinId);
            h.channelVerified = true;
            h.dropChannelOnNextNullPinOp = true;
            h.cardViews.underRules = true;
            h.cardViews.listsNoPin = !listsPin;
            h.credentialManager.activateSigningKeyResult = {.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok};
            h.cardViews.shape = [keyWaits](int read, LibreSCRS::Plugin::PinStatusEntry& pin,
                                           LibreSCRS::Plugin::KeyData& key) {
                signPin(pin, PinState::Operational);
                key.activationPending = keyWaits && read == 2;
                key.activatable = true;
            };

            const auto r = h.make().runSign(Mechanism::RsaPkcs1Sign, kInput);

            EXPECT_EQ(h.cardViews.reads, 2) << "the first read and the one after the loss";
            EXPECT_TRUE(h.credentialManager.calls.empty()) << "no step under secure messaging";
            EXPECT_EQ(h.cardChanges, 0);
            if (keyWaits) {
                EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::NotSupported);
                EXPECT_EQ(h.prompter.notices, (std::vector{LibreSCRS::PrompterWire::NoticeKind::KeyNotActive}));
                EXPECT_EQ(h.prompter.pinCalls, 0) << "a key that waits is not tried";
                EXPECT_EQ(h.opCalls, 1);
            } else {
                EXPECT_EQ(r.outcome, RawCryptoFlow::Outcome::Ok);
                EXPECT_EQ(h.prompter.pinCalls, 1) << "the PIN, asked for once more";
                EXPECT_EQ(h.opCalls, 2);
            }
        }
    }
}
