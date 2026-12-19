// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/operations/FlowOutcome.h>
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/value/CertSnapshot.h>
#include <LibreSCRS/Agent/value/KeyRecord.h>
#include <LibreSCRS/Agent/value/ErrorTaxonomy.h>
#include <LibreSCRS/Agent/operations/CardPluginRouting.h>
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/operations/Seams.h>
#include <LibreSCRS/Auth/CredentialProvider.h>
#include <LibreSCRS/CancelToken.h>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace LibreSCRS::Agent {
class CredentialCache;
}

namespace LibreSCRS::Agent::Operations {

class PromptSerializer;
class CardSessionHolder;

// References-only dependency bundle. Mirrors IdentityReadFlowDeps; the open +
// install-credential-provider prelude shared with the sibling read and sign
// flows lives in the FlowPrelude helper.
struct CertReadFlowDeps
{
    // Per-reader shared-session holder: the flow acquires the (reused) session +
    // resolved candidate plugin list from it instead of opening fresh each run.
    CardSessionHolder& holder;
    // The one read of the card for the sake of a key or a PIN: the flow
    // hands it every plugin of the card, the resolution decides the rest.
    CardViewSource& cardViews;
    CertificateReader& certReader;
    // Computes each cert's trust verdict from its DER (certReader.read()'s
    // outcome.derBytes, index-aligned with outcome.certs). Called once per
    // returned cert, after a successful read, before the result reaches the
    // wire.
    TrustVerifier& trustVerifier;
    PrompterClientBase& prompter;
    PromptSerializer& serializer;
    CredentialCache& cache;
    OperationPhaseSink& phaseSink;
    std::string cardKey;
    // Human reader name, used only for the per-request audit line (a cert read
    // is PIN-free, so it never reaches the consent prompt that would otherwise
    // record the requester).
    std::string reader;
    std::string requester;
    std::string artifact;
    LibreSCRS::CancelToken token;
    // The card's refusal generation as read when the operation was published,
    // not when it started: it seeds this operation's AttemptContext.
    PublishedRefusalGeneration refusalGenerationAtPublish;
};

// Pure orchestration: open the held session -> install the CAN/PACE credential
// provider unconditionally (the plugin self-activates inside readCertificates and
// only then invokes it on a cache miss) -> read + parse certs. No LM types in the
// public Result; no bus, no threading.
class CertReadFlow
{
public:
    using Outcome = FlowOutcome;
    struct Result
    {
        Outcome outcome{Outcome::Error};
        ErrorCode code{ErrorCode::CommunicationError};
        std::vector<CertSnapshot> certs;
        // The DER each cert was read as, index-aligned with `certs` (as
        // CertReadOutcome::derBytes). Agent-internal: kept in the read cache so
        // a later request for a cert's DER does not read the card again; never
        // the wire.
        std::vector<std::vector<std::uint8_t>> derBytes;
        // The keys of the card the same read lists.
        std::vector<KeyRecord> keys;
        // Candidate plugin list resolved for the held session. Threaded for
        // capability-aware routing; not consumed by the current single-seam read.
        CandidateList candidates;
        std::string msgKey;
        std::string msgFallback;
    };

    explicit CertReadFlow(CertReadFlowDeps deps);
    [[nodiscard]] Result run();

    // --- Observation seam (no production consumer) -------------------------
    //
    // The credential provider this flow installs on the held session.
    // Production drives it through LM: readCertificates invokes it on a
    // channel cache miss — nothing outside this class reaches for it.
    //
    // It is exposed because LM's CardSession offers no accessor for an
    // installed credential provider, so a hermetic CertificateReader double
    // cannot model that on-cache-miss callback at all. Without this seam the
    // provider's re-key signal could only be asserted against a provider the
    // TEST built — which is exactly the dead-wiring such assertions exist to
    // rule out. Bound at the top of run() and EMPTY outside it (it closes over
    // run()-bounded references — see FlowPrelude::ProviderResetGuard), so it is
    // callable only from within a seam the live run drives.
    [[nodiscard]] const LibreSCRS::Auth::CredentialProvider& credentialProvider() const noexcept
    {
        return m_provider;
    }
    // This operation's own retry context (attempts belong to the operation,
    // not the card -- see AttemptContext, and IdentityReadFlow's identical
    // accessor for the full rationale). Never emptied at run() exit: it holds
    // no run-scoped references, so it stays safely observable after the run
    // completes.
    [[nodiscard]] const AttemptContext& attemptContext() const noexcept
    {
        return *m_attempts;
    }

private:
    CertReadFlowDeps m_deps;
    LibreSCRS::Auth::CredentialProvider m_provider;
    // Built in the constructor from the generation read at publish, so
    // attemptContext() is safe to call before run() and on every early-return
    // path; run() rebuilds it from the same value at its top (a clean
    // allowance per run).
    std::shared_ptr<AttemptContext> m_attempts;
};

} // namespace LibreSCRS::Agent::Operations
