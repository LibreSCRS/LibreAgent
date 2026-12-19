// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/operations/CardPluginRouting.h> // CandidateList
#include <LibreSCRS/Agent/operations/Seams.h>             // CredentialManager, OperationPhaseSink
#include <LibreSCRS/Agent/value/CredentialRecord.h>       // CredentialRecord, CredentialOpResult
#include <LibreSCRS/CancelToken.h>
#include <optional>
#include <string>

namespace LibreSCRS::Agent {
class CredentialCache;
class CredentialSnapshotCache;
class CardReadCache;
} // namespace LibreSCRS::Agent

namespace LibreSCRS::Agent::Operations {

class PrompterClientBase;
class PromptSerializer;
class CardSessionHolder;

// References-only dependency bundle for the standalone signing-key activation
// flow. Mirrors the sibling flows' deps bundles (see CertReadFlowDeps): the flow
// acquires the reused held session + resolved candidate plugin list from the
// holder, prompts the operational SIGN PIN as a single secret, and drives the
// CredentialManager::activateSigningKey seam. The references must outlive the
// runKeyActivation() call; the value members (record/cardKey/...)
// are copied in.
struct KeyActivationFlowDeps
{
    CardSessionHolder& holder;
    // The one read of the card for the sake of a key or a PIN: the flow
    // hands it every plugin of the card, the resolution decides the rest.
    CardViewSource& cardViews;
    CredentialManager& credentials;
    PrompterClientBase& prompter;
    PromptSerializer& serializer;
    CredentialCache& cache;
    // Caches invalidated when the activation reaches the card: the per-card
    // credential snapshot and the identity/cert read cache. The CAN/MRZ secret cache (`cache`) is never among
    // them — an activation must not evict a still-valid pre-read secret.
    CredentialSnapshotCache& snapshotCache;
    CardReadCache& cardReadCache;
    OperationPhaseSink& phaseSink;
    // The latest listing of the card (none: never listed) and the key the
    // request names. The flow finds the key and the PIN that protects it there
    // and gates on the key's activatable BEFORE prompting: a key the listing
    // does not know, or cannot activate, answers Unsupported without ever
    // raising a PIN dialog and without reading the card.
    std::optional<CredentialSnapshot> snapshot;
    LibreSCRS::Plugin::KeyId key;
    std::string cardKey;
    std::string requester; // resolved, sanitized caller id (audit line only)
    std::string reader;    // human reader name (audit line only)
    std::string artifact;  // trusted, agent-owned operation category
    LibreSCRS::CancelToken token;
    // The card's refusal generation as read when the operation was published,
    // not when it started: it seeds this operation's AttemptContext.
    PublishedRefusalGeneration refusalGenerationAtPublish;
};

// Pure orchestration, no LM types in the public result: gate on the listed
// key's activatable capability and the PIN that protects it -> open the
// held session + install the channel credential provider -> prompt the SIGN PIN
// once (single secret, never cached, never an fd) ->
// activateSigningKey(session, key, signPin) -> map PINResult onto a
// wire-facing CredentialOpResult (the LM outcome —
// including KeyActivationFailed — is preserved verbatim, its wire ErrorCode
// mapping being a later task's job). No bus, no threading.
//
// Increment #1: no LM plugin overrides activateSigningKey yet, so the real seam
// answers Unsupported and this flow passes that valid outcome through.
[[nodiscard]] CredentialOpResult runKeyActivation(KeyActivationFlowDeps deps);

} // namespace LibreSCRS::Agent::Operations
