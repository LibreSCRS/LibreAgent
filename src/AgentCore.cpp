// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include <LibreSCRS/Agent/AgentCore.h>
#include <LibreSCRS/Agent/SecureZero.h>
#include "cache/FullScrubCaches.h"
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/LmSeams.h> // LmCardViewSource
#include "operations/CertDerExport.h"
#include "operations/LmRawCrypto.h"
#include "operations/RawCryptoFlow.h"
#include <LibreSCRS/Agent/operations/RsaPublicKey.h>
#include <LibreSCRS/Agent/operations/Seams.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Logging.h>
#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace LibreSCRS::Agent {

namespace {

// No-op phase sink for the off-Operation raw-crypto flow: the deferred-async
// PKCS#11 methods have no Operation wire phases to drive, so the flow's internal
// phase transitions are discarded.
class NullPhaseSink final : public Operations::OperationPhaseSink
{
public:
    void setPhase(std::uint32_t) noexcept override {}
};

// Run one RawCryptoFlow op (sign, decrypt or derive) on the worker thread with @p holder
// and translate RawCryptoFlow::Outcome -> the broker's CryptoOutcome.
// @p mechanism picks the flow's entry (RawCryptoFlow::run) and is the one the op runs. The credential provider
// raised inside the flow collects the PIN via the agent prompter (PIN-as-consent,
// uncached) — never off the wire.
Pkcs11Broker::CryptoResult
runRawCrypto(Mechanism mechanism, Operations::CardSessionHolder& holder, Operations::PrompterClientBase& prompter,
             Operations::PromptSerializer& serializer, CredentialCache& cache, const std::string& cardKey,
             const std::string& requester, const KeyIdentityBytes& key, std::span<const std::uint8_t> bytes,
             const Pkcs11Broker::LeasePinState& pinState, LibreSCRS::CancelToken token,
             PublishedRefusalGeneration refusalGenerationAtPublish, std::function<void()> cardChanged,
             std::function<std::optional<CredentialSnapshot>()> listing)
{
    const LibreSCRS::CancelToken shutdown = token;
    NullPhaseSink phaseSink;
    // Stateless: the one resolution of the card, as every other flow reads it.
    Operations::LmCardViewSource cardViews;
    // Stateless: the steps before the PIN go through the plugin that decides.
    Operations::LmCredentialManager credentialManager;

    // The token is the aggregate's shutdown-cancel token: on the normal path it
    // is never cancelled, but at teardown it trips so this flow returns Cancelled
    // at its post-prompt gate BEFORE touching the credential cache / lease /
    // terminal op — none of which the abandoned worker may safely reach once the
    // aggregate is gone.
    Operations::RawCryptoFlowDeps deps{
        .holder = holder,
        .cardViews = cardViews,
        .credentialManager = credentialManager,
        .prompter = prompter,
        .serializer = serializer,
        .cache = cache,
        .phaseSink = phaseSink,
        .cardKey = cardKey,
        .requester = requester,
        .key = LibreSCRS::Plugin::KeyId{key},
        // Empty here: bindLmRawCrypto fills the four slots below.
        .preflight = {},
        .signOp = {},
        .decryptOp = {},
        .deriveOp = {},
        .token = std::move(token),
        .anyPinVerified = pinState.anyVerified,
        .isPinVerified = pinState.isVerified,
        .markPinVerified = pinState.markVerified,
        .clearPinVerified = pinState.clearVerified,
        .allowPrompt = pinState.allowPrompt,
        .promptBudgetLeft = pinState.promptBudgetLeft,
        .refusalGenerationAtPublish = refusalGenerationAtPublish,
        // Asked on the worker, after the card was read: a teardown that began
        // meanwhile takes no step.
        .mayManageCredentials = [gate = pinState.mayManageCredentials,
                                 shutdown] { return !shutdown.isCancelled() && gate && gate(); },
        .cardChanged = std::move(cardChanged),
        .listing = std::move(listing),
    };
    // The preflight and the three card operations, each in its own slot.
    Operations::bindLmRawCrypto(deps);
    Operations::RawCryptoFlow flow{std::move(deps)};
    // Not const: the bytes (a plaintext or a derived secret) are moved out,
    // never copied.
    auto r = flow.run(mechanism, bytes);
    using FO = Operations::RawCryptoFlow::Outcome;
    using HO = Pkcs11Broker::CryptoOutcome;
    HO outcome = HO::CardError;
    switch (r.outcome) {
    case FO::Ok:
        outcome = HO::Ok;
        break;
    case FO::Cancelled:
        outcome = HO::Cancelled;
        break;
    case FO::KeyNotFound:
        outcome = HO::KeyNotFound;
        break;
    case FO::AuthFailed:
        outcome = HO::AuthFailed;
        break;
    case FO::NotSupported:
        outcome = HO::NotSupported;
        break;
    case FO::CardError:
        outcome = HO::CardError;
        break;
    case FO::RateLimited:
        outcome = HO::RateLimited;
        break;
    case FO::InvalidInput:
        outcome = HO::InvalidInput;
        break;
    }
    return Pkcs11Broker::CryptoResult{.outcome = outcome, .bytes = std::move(r.bytes)};
}

} // namespace

AgentCore::AgentCore(CapabilityResolver& resolver, Authorizer& authorizer,
                     std::shared_ptr<Operations::PrompterClientBase> prompter, std::filesystem::path configFile,
                     std::filesystem::path cacheRoot, ResolveReaderCard resolveReaderCard,
                     Pkcs11Broker::ResolveCardKeySeam resolveCardKey)
    : m_resolver(resolver), m_authorizer(authorizer), m_resolveReaderCard(std::move(resolveReaderCard)),
      m_model(m_registry, m_resolver),
      m_config(std::make_shared<Config::ConfigStore>(std::move(configFile), std::move(cacheRoot))),
      m_signingEngine(std::make_shared<Operations::SigningEngineProvider>(*m_config)),
      // The single crypto-worker keep-alive context: the injected prompter plus a
      // fresh prompt gate, credential cache, and lease manager, the shutdown token,
      // and shares of the config + signing engine above. Every worker closure that
      // can outlive this aggregate captures this WHOLE, so an abandoned worker
      // touches only co-owned memory on unblock — including an abandoned
      // qualified-sign worker whose seam unblocks into the engine's snapshot() +
      // recordLastTsaUrlUsed (through *config). The login-lease bounds are a
      // file-only security policy read from the config; capture them once here into
      // the lease manager.
      m_cryptoCtx(std::make_shared<CryptoWorkerContext>(CryptoWorkerContext{
          .prompter = std::move(prompter),
          .serializer = std::make_shared<Operations::PromptSerializer>(),
          .credentials = std::make_shared<CredentialCache>(),
          .lease = std::make_shared<Pkcs11::LeaseManager>(
              Pkcs11::LeaseConfig{.idleTimeout = std::chrono::seconds{m_config->pkcs11IdleTimeoutSecs()},
                                  .maxLifetime = std::chrono::seconds{m_config->pkcs11MaxLifetimeSecs()}}),
          .shutdown = m_shutdownCancel.token(),
          .config = m_config,
          .signingEngine = m_signingEngine,
          // The read + snapshot caches are co-owned here (not direct members) so an
          // abandoned credential worker keeps them alive on unblock — see the
          // AgentCore member note. Both are leaf caches (no dependencies).
          .snapshotCache = std::make_shared<CredentialSnapshotCache>(),
          // Card-lifetime residency: eID identity + certs are immutable while the
          // card is seated (a change is a physical re-issue = card removal, which
          // invalidates the cache), so a still-seated card never re-reads on a
          // reader switch, however long it has sat idle. PIN/credential metadata
          // — the only volatile surface — lives in the snapshotCache above and is
          // fetched fresh, so this does not stale it.
          .readCache = std::make_shared<CardReadCache>(CardReadCache::kNoIdleExpiry),
      })),
      // The broker's seams only CAPTURE `this` at construction (they read the
      // scheduler lazily, at op time), so it is built before the scheduler below.
      m_pkcs11(makeBrokerDeps(std::move(resolveCardKey))),
      // The scheduler is the LAST member — destroyed FIRST — so its worker
      // join/abandon runs while every member its workers touch is still alive. It
      // resolves each per-reader holder's candidate list through the borrowed
      // capability resolver.
      m_opManager(&m_resolver)
{}

void AgentCore::exportCertDerOnWorker(const std::string& reader, const std::string& certId,
                                      std::function<void(std::optional<std::vector<std::uint8_t>>)> done)
{
    const auto rc = m_resolveReaderCard(reader);
    if (!rc) {
        done(std::nullopt);
        return;
    }
    // The certificate read of this card kept each cert's DER: answer from it,
    // inline, without the card and without waiting behind the reader's queue.
    // Same match rule as the card path below (SHA-256 of the DER == certId).
    if (auto der = cardReadCache().certificateDer(rc->cardKey, certId)) {
        log::infof("certder: served from the certificate read cert={}", certId.substr(0, 8));
        done(std::move(der));
        return;
    }
    // Miss -- async hop: enqueue the read on the worker and return the caller thread
    // immediately. The closure runs the export ON THE WORKER THREAD and invokes
    // @p done there; it value-captures certId + owns @p done, so both stay valid
    // after the enqueuing frame is gone. A backpressure rejection drops the
    // closure and the deferred reply's fail-closed destructor replies. It also
    // value-captures the crypto-worker context: the wedge here is the uncancellable
    // holder.acquire(); a worker abandoned in it and unblocked at teardown skips its
    // completion (the reply channel is gone) rather than driving into a torn-down
    // wire. This is the no-consent public-data path (CertDer + the PublicKey caller
    // below route through it), so nothing else in the context is dereferenced — the
    // whole-context capture keeps the skip uniform across every worker closure.
    auto ctx = m_cryptoCtx;
    static_cast<void>(m_opManager.enqueueOnReaderWorker(
        rc->readerId, rc->readerName, [certId, done = std::move(done), ctx](Operations::CardSessionHolder& holder) {
            auto acquired = holder.acquire();
            if (ctx->shutdown.isCancelled()) {
                // teardown: skip the completion (reply channel gone). @p done's
                // deferred reply still fires fail-closed when this closure is
                // destroyed at zombie drain, so the client is never left hanging.
                return;
            }
            if (!acquired) {
                done(std::nullopt);
                return;
            }
            done(Operations::exportCertDer(acquired->candidates, certId, *acquired->session));
        }));
}

void AgentCore::exportKeyCertDerOnWorker(const std::string& reader, const KeyIdentityBytes& key,
                                         std::function<void(std::optional<std::vector<std::uint8_t>>)> done)
{
    const auto rc = m_resolveReaderCard(reader);
    if (!rc) {
        done(std::nullopt);
        return;
    }
    const LibreSCRS::Plugin::KeyId named{key};
    // The certificate read of this card named the key of each certificate
    // and kept its DER: answer from it, inline, without the card.
    if (const auto listing = cardReadCache().getCertificateListing(rc->cardKey)) {
        for (const auto& cert : listing->certs) {
            if (cert.keyIdentity != key) {
                continue;
            }
            if (auto der = cardReadCache().certificateDer(rc->cardKey, cert.certId);
                der && Operations::certificateIsOverKey(*der, named)) {
                done(std::move(der));
                return;
            }
        }
    }
    // Miss: the same reads as the certificate path, on the reader's worker,
    // under the same teardown rule (see exportCertDerOnWorker).
    auto ctx = m_cryptoCtx;
    static_cast<void>(m_opManager.enqueueOnReaderWorker(
        rc->readerId, rc->readerName, [named, done = std::move(done), ctx](Operations::CardSessionHolder& holder) {
            auto acquired = holder.acquire();
            if (ctx->shutdown.isCancelled()) {
                return;
            }
            if (!acquired) {
                done(std::nullopt);
                return;
            }
            done(Operations::exportKeyCertDer(acquired->candidates, named, *acquired->session));
        }));
}

void AgentCore::runRawCryptoOnWorker(Mechanism mechanism, const std::string& reader, const KeyIdentityBytes& key,
                                     std::span<const std::uint8_t> bytes, const std::string& requester,
                                     const Pkcs11Broker::LeasePinState& pinState,
                                     std::function<void(Pkcs11Broker::CryptoResult)> done)
{
    const auto rc = m_resolveReaderCard(reader);
    if (!rc) {
        done(Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::CardError, {}});
        return;
    }
    // The worker closure must OWN everything it touches: the hop returns (caller
    // thread released) while the worker still runs this closure, so a by-reference
    // capture of the caller-frame bytes would be a use-after-free. Copy the input
    // into a shared_ptr and value-capture the rest.
    auto input = std::make_shared<std::vector<std::uint8_t>>(bytes.begin(), bytes.end());
    // Shutdown keep-alive: value-capture the single crypto-worker context WHOLE, so a
    // worker abandoned while blocked in the consent prompt keeps every member it may
    // touch on unblock alive through its captured share even after this aggregate is
    // gone:
    //   * prompter  — the blocking call itself (and its backing connection);
    //   * serializer — the SlotGuard unwind that locks + notifies the gate
    //                  unconditionally on any live-process unblock;
    //   * credentials — a nested CAN/MRZ prompt writes putCan/putMrz to the cache,
    //                  and the AuthFailed unwind evicts its secrets, BOTH past the
    //                  flow's post-prompt gate (so the shutdown token cannot always
    //                  bail before the cache is touched);
    //   * lease      — reached both through pinState (captured by value below, whose
    //                  callbacks co-own the same lease share) and directly by the
    //                  broker's login continuation; markPinVerified on a successful
    //                  terminal op and clearPinVerified on the recovery path both run
    //                  past the gate too;
    //   * shutdown   — wired into the flow (its post-prompt gate) and the completion
    //                  skip: on teardown the worker returns Cancelled — where it can
    //                  — without driving its completion into the being-torn-down
    //                  reply channel + broker. Skipping @p done does NOT strand the
    //                  client: @p done owns the deferred D-Bus reply (a Reply bound
    //                  over a shared sdbus::Result), whose fail-closed destructor
    //                  fires the error reply when this closure is destroyed at zombie
    //                  drain, so the client learns the outcome rather than hanging.
    //                  Where the wedge is past the gate (a terminal op / nested
    //                  prompt), the co-owned context keeps the touched members alive.
    auto ctx = m_cryptoCtx;
    // Read here, on the calling thread, before the op is queued: what the card
    // had refused by the time this request was made, not by the time the worker
    // gets to it.
    const PublishedRefusalGeneration refusalGenerationAtPublish{ctx->credentials->refusalGenerationFor(rc->cardKey)};
    const bool queued = m_opManager.enqueueOnReaderWorker(
        rc->readerId, rc->readerName,
        [done, input, cardKey = rc->cardKey, requester, key, pinState, ctx, mechanism,
         refusalGenerationAtPublish](Operations::CardSessionHolder& holder) {
            auto result = runRawCrypto(
                mechanism, holder, *ctx->prompter, *ctx->serializer, *ctx->credentials, cardKey, requester, key, *input,
                pinState, ctx->shutdown, refusalGenerationAtPublish,
                [ctx, cardKey] {
                    ctx->snapshotCache->invalidate(cardKey);
                    ctx->readCache->invalidate(cardKey);
                },
                [ctx, cardKey] { return ctx->snapshotCache->get(cardKey); });
            // A plaintext or a derived secret: wiped on every way out, the
            // teardown skip included. Handed on, it is moved and leaves nothing.
            const SecureZeroOnExit wipe{result.bytes};
            if (ctx->shutdown.isCancelled()) {
                // teardown: skip the completion (broker + reply channel gone). @p
                // done's deferred reply still fires fail-closed at zombie drain via
                // its destructor, so the client is never left hanging. A cancel
                // landing AFTER this check, with the completion already in flight,
                // is caught by the broker wrapper's own re-check of its co-owned
                // token copy immediately before its lease revoke — the wrapper's
                // only raw broker deref on this path.
                return;
            }
            done(std::move(result));
        });
    if (!queued) {
        done(Pkcs11Broker::CryptoResult{Pkcs11Broker::CryptoOutcome::CardError, {}});
    }
}

Pkcs11Broker::Deps AgentCore::makeBrokerDeps(Pkcs11Broker::ResolveCardKeySeam resolveCardKey)
{
    return Pkcs11Broker::Deps{
        .lease = m_cryptoCtx->lease,
        .authorizer = m_authorizer,
        .certDer =
            [this](const std::string& reader, const std::string& certId,
                   std::function<void(std::optional<std::vector<std::uint8_t>>)> done) {
                exportCertDerOnWorker(reader, certId, std::move(done));
            },
        .publicKey =
            [this](const std::string& reader, const KeyIdentityBytes& key,
                   std::function<void(std::expected<Pkcs11Broker::PublicKey, Pkcs11Broker::CryptoOutcome>)> done) {
                // Public data: export the DER of a certificate the card offers
                // the key through (from the certificate read when it kept it,
                // else on the worker), then read the key off its
                // SubjectPublicKeyInfo -- RSA (rsaEncryption) or EC on a NIST
                // curve. Any other key has no public key on this surface.
                exportKeyCertDerOnWorker(reader, key,
                                         [done = std::move(done)](std::optional<std::vector<std::uint8_t>> der) {
                                             if (!der) {
                                                 done(std::unexpected(Pkcs11Broker::CryptoOutcome::KeyNotFound));
                                                 return;
                                             }
                                             if (auto pk = Operations::publicKeyFromCertDer(*der)) {
                                                 done(std::move(*pk));
                                                 return;
                                             }
                                             done(std::unexpected(Pkcs11Broker::CryptoOutcome::NotSupported));
                                         });
            },
        .login =
            [this](const std::string& reader, std::function<void(Pkcs11Broker::LoginOutcome)> done) {
                // Login = optimistic grant: open the card channel only (no PIN
                // prompt, no crypto op) and grant the lease on success. The first
                // SignRaw/Decrypt raises the PIN prompter (PIN-as-consent) and
                // verifies on-card.
                const auto rc = m_resolveReaderCard(reader);
                if (!rc) {
                    done(Pkcs11Broker::LoginOutcome::CardError);
                    return;
                }
                // The wedge here is the uncancellable holder.acquire(). The worker
                // value-captures the crypto-worker context WHOLE so, if abandoned and
                // unblocked at teardown, it skips its completion (@p done runs the
                // broker's login continuation, which grants the lease) rather than
                // driving into a torn-down composition; where the completion DOES run
                // it touches only the co-owned lease the continuation captured.
                auto ctx = m_cryptoCtx;
                const bool queued = m_opManager.enqueueOnReaderWorker(
                    rc->readerId, rc->readerName, [done, ctx](Operations::CardSessionHolder& holder) {
                        auto acquired = holder.acquire();
                        if (ctx->shutdown.isCancelled()) {
                            // teardown: skip the completion (broker + lease gone).
                            // @p done's deferred reply still fires fail-closed at
                            // zombie drain via its destructor, so the client learns
                            // the outcome rather than hanging.
                            return;
                        }
                        done(acquired ? Pkcs11Broker::LoginOutcome::Ok : Pkcs11Broker::LoginOutcome::CardError);
                    });
                if (!queued) {
                    done(Pkcs11Broker::LoginOutcome::CardError); // backpressure -> fail closed
                }
            },
        .signRaw =
            [this](const std::string& reader, const KeyIdentityBytes& key, Mechanism mechanism,
                   const MechanismParams& /*params*/, std::span<const std::uint8_t> bytes, const std::string& requester,
                   const Pkcs11Broker::LeasePinState& pinState, std::function<void(Pkcs11Broker::CryptoResult)> done) {
                runRawCryptoOnWorker(mechanism, reader, key, bytes, requester, pinState, std::move(done));
            },
        .decrypt =
            [this](const std::string& reader, const KeyIdentityBytes& key, Mechanism mechanism,
                   const MechanismParams& /*params*/, std::span<const std::uint8_t> bytes, const std::string& requester,
                   const Pkcs11Broker::LeasePinState& pinState, std::function<void(Pkcs11Broker::CryptoResult)> done) {
                runRawCryptoOnWorker(mechanism, reader, key, bytes, requester, pinState, std::move(done));
            },
        .derive =
            [this](const std::string& reader, const KeyIdentityBytes& key, Mechanism mechanism,
                   const MechanismParams& /*params*/, std::span<const std::uint8_t> bytes, const std::string& requester,
                   const Pkcs11Broker::LeasePinState& pinState, std::function<void(Pkcs11Broker::CryptoResult)> done) {
                runRawCryptoOnWorker(mechanism, reader, key, bytes, requester, pinState, std::move(done));
            },
        .resolveCardKey = std::move(resolveCardKey),
        // The broker's runCrypto completion wrapper re-checks this token (a
        // value-captured copy) immediately before its AuthFailed lease revoke —
        // its only raw broker deref — narrowing the window between the worker's
        // pre-completion skip and that deref at teardown.
        .shutdown = m_cryptoCtx->shutdown,
        .now = {}, // steady_clock::now
        // The same budget every change of a credential is counted against.
        // Asked on a worker only while the aggregate stands: the flow asks
        // its shutdown token first.
        .allowCredentialChange = [this](const CallerToken& caller) { return m_rateLimiter.allow(caller); },
    };
}

void AgentCore::quiesce(QuiesceReason reason)
{
    if (reason == QuiesceReason::ScreenLocked) {
        revokeLeases();
        return;
    }
    clearFullScrubCaches(credentialCache(), credentialSnapshotCache());
    if (reason == QuiesceReason::SystemSleep) {
        // Before the invalidates: a worker that handles one must already see
        // the suspension, or its next sweep would reopen the connection the
        // system is about to power down.
        m_opManager.setHoldsSuspended(true);
    }
    for (const auto& reader : m_registry.readers()) {
        m_opManager.invalidateReaderSession(reader.id);
    }
    revokeLeases();
}

void AgentCore::resume()
{
    // A wake can be reported twice (power-on and the workspace notification).
    // Only the first lifts anything; the second must not drop a session, or a
    // secret, that the first operation after the wake has just made.
    if (!m_opManager.holdsSuspended()) {
        return;
    }
    // Invalidate first, lift second: a worker that sees the lift has already
    // been told to drop whatever it opened while the system slept, so the
    // hold is taken back exactly once, on a fresh connection.
    for (const auto& reader : m_registry.readers()) {
        m_opManager.invalidateReaderSession(reader.id);
    }
    m_opManager.setHoldsSuspended(false);
}

void AgentCore::revokeLeases()
{
    for (const auto& card : m_registry.cards()) {
        m_pkcs11.onCardRemoved(card.id);
    }
}

} // namespace LibreSCRS::Agent
