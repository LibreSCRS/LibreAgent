// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/crypto/Mechanism.h>
#include <LibreSCRS/Agent/operations/CardPluginRouting.h> // CandidateList
#include "operations/LmRawCrypto.h"                       // RawCryptoResult
#include <LibreSCRS/Agent/operations/Seams.h>
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/Auth/CredentialProvider.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace LibreSCRS::Agent {
class CredentialCache;
}

namespace LibreSCRS::Agent::Operations {

class PrompterClientBase;
class PromptSerializer;
class CardSessionHolder;

// The terminal raw-crypto op, injected so the flow's orchestration (open +
// PIN-as-consent collection + status mapping) is unit-testable against fakes
// with no live card. Production binds Operations::signRaw / decryptRaw /
// deriveRaw (and preflight) with bindLmRawCrypto; tests inject a fake that
// models the PIN check + the on-card op. Same signature for sign, decrypt and derive — the bytes are
// input/ciphertext/peer point. The op receives the key the preflight resolved -- it reads
// nothing off the card itself -- and the mechanism the caller named.
//
// @p pin carries the PIN-as-consent secret the flow just collected from the
// agent prompter:
//   * non-null  -> the op hands it to the resolving plugin
//                  (depositPin, under the key's PIN), which presents it to the card and
//                  uses the key in ONE card transaction — never a separate
//                  VERIFY, across which a key the card wants the PIN for on
//                  every operation loses its verified state. A refused PIN
//                  surfaces RawCryptoStatus::AuthFailed. This is the FIRST op
//                  of a lease with a key under that PIN (or after a prior
//                  auth fail / recovery), and
//                  every op with a key the card marks for consent per
//                  operation. Never empty: an empty answer arrives as a
//                  dismissed prompt (SerializingPrompter), and the op refuses
//                  one as AuthFailed.
//   * null      -> the key's PIN is already verified for this held
//                  channel (a subsequent op within the same lease), or the
//                  card uses the key without a PIN; the op signs /
//                  deciphers directly — or, for a key the card marks for
//                  consent per operation, answers RawCryptoStatus::
//                  ConsentRequired without using the key (only the card's
//                  certificates are read, to find it).
// The flow itself never caches the PIN, only which PINs the lease has
// verified (see RawCryptoFlowDeps); the plugin holds the deposit: for an ordinary key it
// stays after a successful op to serve the lease's null-PIN ops (the
// hash-on-card pkcs15/IAS-ECC family signs only with it) and is wiped when the
// holder ends the session's use (clearCredentials: on card removal, on idle
// close, and when the idle session is demoted into the power hold); after a
// failed op, and after every op with a key the card marks, the op erases it
// itself. The PIN bytes the flow passes are owned by its Secure::String for the
// duration of the call and cleansed when it drops.
using RawCryptoOp = std::function<RawCryptoResult(
    const ResolvedKey& key, Mechanism mechanism, std::span<const std::uint8_t> bytes,
    const LibreSCRS::Secure::String* pin, LibreSCRS::SmartCard::CardSession& session, LibreSCRS::CancelToken token)>;

// The check before any prompt (production: Operations::preflight): refuses a
// request the key cannot take. The key is the one the flow resolved from its
// read of the card, and the one handed to the RawCryptoOp.
using RawCryptoPreflightOp =
    std::function<RawCryptoStatus(const ResolvedKey& key, Mechanism mechanism, std::span<const std::uint8_t> input,
                                  LibreSCRS::SmartCard::CardSession& session)>;

// References-only dependency bundle, mirroring SignFlowDeps minus the AdES
// signer/params (the raw path has no SigningEngineProvider, no document
// vocabulary — just the key identity + the terminal op). Same front-half seams so the
// shared FlowPrelude + the unified PIN/CAN credential provider are reused.
struct RawCryptoFlowDeps
{
    CardSessionHolder& holder;
    // Reads the card and resolves the key `key` names; the key it gives is
    // the one checked and the one used.
    CardViewSource& cardViews;
    // Takes the steps the state of the card calls for before the PIN is
    // asked for, through the plugin that decides for each.
    CredentialManager& credentialManager;
    PrompterClientBase& prompter;
    PromptSerializer& serializer;
    CredentialCache& cache;
    OperationPhaseSink& phaseSink;
    std::string cardKey;
    std::string requester;
    // The key the request names, by identity: resolved on the card read, and
    // the identity a signature is checked against.
    LibreSCRS::Plugin::KeyId key;
    // Checks the request against the resolved key before any prompt (see
    // LmRawCrypto::preflight).
    // No preflight or no op wired for the request is a refusal (CardError)
    // before any prompt.
    RawCryptoPreflightOp preflight;
    RawCryptoOp signOp;
    RawCryptoOp decryptOp;
    RawCryptoOp deriveOp; // ECDH; the flow names it `pkcs11-derive` in the prompt
    LibreSCRS::CancelToken token;
    // Lease-scoped PIN state (NEVER the PIN itself — only which PINs, by the
    // pinId they go by on the wire, see pinIdText):
    //   anyPinVerified()        -> true iff the lease holds any verified PIN.
    //                              false: the lease is cold, and a caller
    //                              over its prompt budget is refused before
    //                              the card is touched (promptBudgetLeft).
    //   isPinVerified(pinId)    -> true iff an op that presented THAT PIN
    //                              succeeded for this held channel/lease, so
    //                              an op with a key under it may run without a
    //                              prompt (on the card's verified state on the
    //                              held session, or the PIN the plugin keeps
    //                              deposited). A PIN verified in the lease
    //                              does not stand for another PIN of the card.
    //   markPinVerified(pinId)  -> called by the flow after an op that
    //                              presented the PIN succeeded, so the lease's
    //                              subsequent ops with a key under it skip the
    //                              prompt.
    //   clearPinVerified(pinId) -> called by the flow when an op run without
    //                              the PIN fails because the held channel
    //                              silently dropped (the lease idle-timeout
    //                              outlives the holder's idle-close, so a fresh
    //                              channel can be reacquired under a still-
    //                              "verified" lease). Forgets that PIN so the
    //                              recovery path prompts and retries with it.
    //                              Also called when a signature is not the
    //                              named key's (RawCryptoStatus::KeyMismatch):
    //                              then nothing is retried and nothing asked.
    // A key the card uses without a PIN asks the lease nothing and writes
    // nothing to it. A success with a key the card marks for consent per
    // operation (RawCryptoResult::alwaysAuthenticate) never marks its PIN
    // verified, and the consent it asks for under a verified PIN never clears
    // it: that state is right for the card's other keys under the same PIN.
    // With no lease state wired every op with a key under a PIN prompts —
    // fail-safe.
    std::function<bool()> anyPinVerified;
    std::function<bool(const std::string& pinId)> isPinVerified;
    std::function<void(const std::string& pinId)> markPinVerified;
    std::function<void(const std::string& pinId)> clearPinVerified;
    // Asked immediately before EVERY PIN prompt this flow raises, and only
    // there: the first for a key under a PIN the lease has not verified, a key
    // the card marks for consent per operation, and the recovery re-prompt
    // alike. It counts the prompt. false = the caller is over its prompt
    // budget: nothing is raised and the op ends RateLimited. Empty = no prompt
    // is allowed (fail closed), so a host that does not wire its budget gets
    // no prompts rather than unlimited ones.
    std::function<bool()> allowPrompt;
    // allowPrompt's answer now, counting nothing. Asked once, at the very top
    // of the run, when the lease has verified no PIN: a caller already over
    // its budget is refused RateLimited before the card session is opened.
    // An operation that then raises no prompt (a key the card uses without a
    // PIN) is never charged. Empty = refused, as an unwired allowPrompt. Only
    // that cold refusal is free of card I/O: whether a warm lease needs a
    // prompt is known only after the card is read.
    std::function<bool()> promptBudgetLeft;
    // The card's refusal generation as read when the operation was published,
    // not when it started: it seeds this operation's AttemptContext.
    PublishedRefusalGeneration refusalGenerationAtPublish;
    // Whether the caller may also manage the card's PINs: a step before the
    // PIN is asked for is taken only then. Asked at most once, and only when
    // a step would be offered. Unwired: no.
    std::function<bool()> mayManageCredentials;
    // Called once a step before the PIN reached the card: what the agent
    // keeps of the card's lists is stale. Unwired: nothing is kept.
    std::function<void()> cardChanged;
    // The card's latest listing, for the PIN dialog under the rules of secure
    // messaging (KeyUsePreparationDeps::listing). Unwired: none.
    std::function<std::optional<CredentialSnapshot>()> listing;
};

// Agent-thread flow the Pkcs11_1.SignRaw / Decrypt methods call. Mirrors
// SignFlow::run (open the held session via FlowPrelude::openSession, install ONE
// unified credential provider that routes PIN (purpose == Signing) uncached to
// the agent prompter and CAN/MRZ through the cache), then calls the injected
// terminal raw-crypto op. PIN/CAN are collected ONLY by the agent prompter —
// never off the wire (CKF_PROTECTED_AUTHENTICATION_PATH on the module side).
//
// Watchdog discipline matches SignFlow: AwaitingConsent (unbounded human PIN
// entry, never armed) then Authenticating + Signing AFTER the PIN is collected,
// so the per-op watchdog covers the on-card PSO but never times the human.
// The name the lease knows the PIN of @p key by: std::nullopt for a key the
// card uses without a PIN (KeyProtection::None), the PIN's pinId for a key
// under a PIN (pinIdText). Any other key -- protection not known, or a PIN
// that has no name -- is std::unexpected(RawCryptoStatus::KeyNotFound): it
// would run on whatever the held session is verified for, so it is refused
// before any prompt.
[[nodiscard]] std::expected<std::optional<std::string>, RawCryptoStatus>
leasePinOf(const LibreSCRS::Plugin::KeyData& key);

class RawCryptoFlow
{
public:
    enum class Outcome { Ok, Cancelled, KeyNotFound, AuthFailed, NotSupported, CardError, RateLimited, InvalidInput };
    struct Result
    {
        Outcome outcome{Outcome::CardError}; // default fails closed
        std::vector<std::uint8_t> bytes;     // signature, plaintext or secret on Ok
        std::string msgFallback;
    };

    explicit RawCryptoFlow(RawCryptoFlowDeps deps);

    [[nodiscard]] Result runSign(Mechanism mechanism, std::span<const std::uint8_t> input);
    [[nodiscard]] Result runDecrypt(Mechanism mechanism, std::span<const std::uint8_t> ciphertext);
    [[nodiscard]] Result runDerive(std::span<const std::uint8_t> peerPoint);
    // The entry for @p mechanism, as the agent's PKCS#11 calls reach it:
    // EcdhDerive derives, RsaPkcs1Decrypt decrypts, anything else is a
    // signature (whose preflight refuses what is not one).
    [[nodiscard]] Result run(Mechanism mechanism, std::span<const std::uint8_t> bytes);

    // Observation seam (no production consumer): the credential provider this
    // flow installs on the held session for the channel's CAN or MRZ. LM's
    // CardSession has no accessor for an installed provider, so a hermetic
    // test can reach it only here -- as CertReadFlow::credentialProvider()
    // does, for the same reason. Bound for the length of a run and empty
    // outside it (FlowPrelude::ProviderResetGuard).
    [[nodiscard]] const LibreSCRS::Auth::CredentialProvider& credentialProvider() const noexcept
    {
        return m_provider;
    }

private:
    enum class Op { Sign, Decrypt, Derive };
    [[nodiscard]] Result runOp(Op op, Mechanism mechanism, std::span<const std::uint8_t> bytes);

    RawCryptoFlowDeps m_deps;
    LibreSCRS::Auth::CredentialProvider m_provider;
};

} // namespace LibreSCRS::Agent::Operations
