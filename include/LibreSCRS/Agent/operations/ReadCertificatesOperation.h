// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/value/CertSnapshot.h>
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/operations/CertReadFlow.h>
#include <LibreSCRS/Agent/operations/OperationBase.h>
#include <LibreSCRS/Agent/operations/Seams.h>
#include <memory>
#include <string>
#include <vector>

namespace LibreSCRS::Agent::Operations {

class CardSessionHolder;

class ReadCertificatesOperation final : public OperationBase
{
public:
    struct Deps
    {
        // Per-reader shared-session holder, injected by OperationManager from the
        // worker that serialises this reader's ops (single-threaded; no locking).
        CardSessionHolder* holder{nullptr};
        // Reads the card for the sake of a key or a PIN (one resolution).
        CardViewSource& cardViews;
        CertificateReader& certReader;
        TrustVerifier& trustVerifier;
        PrompterClientBase& prompter;
        PromptSerializer& serializer;
        CredentialCache& credentials;
        // Per-insertion cache: a hot entry serves the certs from RAM.
        CardReadCache& readCache;
        std::string cardKey;
        // Human reader name, used by the OperationManager to lazily build this
        // reader's CardSessionHolder and threaded into the flow's per-request
        // audit line.
        std::string readerName;
        // Caller-identity chrome for the consent prompt (only reached if the card
        // demands a CAN to read its CDF). Resolved at the host's method entry.
        std::string requester;
        std::string artifact;
        // The card's refusal generation as read when the operation was published,
        // not when it started: it seeds this operation's AttemptContext.
        PublishedRefusalGeneration refusalGenerationAtPublish;
    };

    ReadCertificatesOperation(std::unique_ptr<OperationChannel> channel, Deps deps,
                              std::shared_ptr<OperationState> state);

protected:
    void doWork() override;

private:
    Deps m_deps;
};

} // namespace LibreSCRS::Agent::Operations
