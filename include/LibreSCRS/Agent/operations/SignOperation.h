// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/operations/OperationBase.h>
#include <LibreSCRS/Agent/operations/Seams.h>
#include <LibreSCRS/Agent/operations/SignFlow.h>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace LibreSCRS::Agent::Operations {

class CardSessionHolder;

class SignOperation final : public OperationBase
{
public:
    struct Deps
    {
        // Per-reader shared-session holder, injected by OperationManager from the
        // worker that serialises this reader's ops (single-threaded; no locking).
        CardSessionHolder* holder{nullptr};
        // Reads the card for the sake of a key or a PIN (one resolution).
        CardViewSource& cardViews;
        Signer& signer;
        // The steps before the PIN is asked for (SignFlowDeps::credentialManager).
        CredentialManager& credentialManager;
        PrompterClientBase& prompter;
        PromptSerializer& serializer;
        CredentialCache& credentials;
        std::string cardKey;
        // Human reader name, used by the OperationManager to lazily build this
        // reader's CardSessionHolder. Not consumed by the flow.
        std::string readerName;
        std::string requester;
        // Fully-resolved signing parameters (format/level/packaging concrete,
        // document bytes read off the input fd) — assembled at the host's sign
        // method entry.
        SignParams params;
        // The card's refusal generation as read when the operation was published,
        // not when it started: it seeds this operation's AttemptContext.
        PublishedRefusalGeneration refusalGenerationAtPublish;
        // Whether the requesting client may also manage the card's PINs, and
        // what to call once a step before the PIN reached the card
        // (SignFlowDeps::mayManageCredentials, ::cardChanged), and the
        // card's latest listing (SignFlowDeps::listing).
        std::function<bool()> mayManageCredentials;
        std::function<void()> cardChanged;
        std::function<std::optional<CredentialSnapshot>()> listing;
    };

    SignOperation(std::unique_ptr<OperationChannel> channel, Deps deps, std::shared_ptr<OperationState> state);

protected:
    void doWork() override;

private:
    Deps m_deps;
};

} // namespace LibreSCRS::Agent::Operations
