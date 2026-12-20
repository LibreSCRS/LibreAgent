// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include <LibreSCRS/Agent/operations/ActivateSigningKeyOperation.h>
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include "operations/KeyActivationFlow.h"
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/Agent/value/ErrorTaxonomy.h> // errorCodeFor(CredentialOutcome)
#include <optional>
#include <utility>

namespace LibreSCRS::Agent::Operations {

ActivateSigningKeyOperation::ActivateSigningKeyOperation(std::unique_ptr<OperationChannel> channel, Deps deps,
                                                         std::shared_ptr<OperationState> state)
    : OperationBase(std::move(channel), std::move(state),
                    [prompter = &deps.prompter, serializer = &deps.serializer, cardKey = deps.cardKey]() noexcept {
                        // Dismiss THIS card's live prompt: more than one window
                        // can stand, and the gate is the only thing that knows
                        // which id is outstanding for this card.
                        for (const auto& id : serializer->liveIdsFor(cardKey)) {
                            prompter->cancel(id);
                        }
                    }),
      m_deps(std::move(deps))
{}

void ActivateSigningKeyOperation::doWork()
{
    if (m_deps.holder == nullptr) {
        finish(OperationStatus::Error, ErrorCode::CommunicationError, "op.internal", "operation has no session holder");
        return;
    }
    setPhase(static_cast<std::uint32_t>(OperationPhase::Connecting));

    // The latest listing: the flow finds the named key and its PIN there. A
    // key it does not know -- or no listing at all -- answers Unsupported
    // without a prompt (a valid result, not an entry error).
    std::optional<CredentialSnapshot> snapshot = m_deps.snapshotCache.get(m_deps.cardKey);

    const CredentialOpResult result = runKeyActivation(KeyActivationFlowDeps{
        .holder = *m_deps.holder,
        .cardViews = m_deps.cardViews,
        .credentials = m_deps.credentials,
        .prompter = m_deps.prompter,
        .serializer = m_deps.serializer,
        .cache = m_deps.credCache,
        .snapshotCache = m_deps.snapshotCache,
        .cardReadCache = m_deps.readCache,
        .phaseSink = *this,
        .snapshot = std::move(snapshot),
        .key = m_deps.key,
        .cardKey = m_deps.cardKey,
        .requester = m_deps.requester,
        .reader = m_deps.readerName,
        .artifact = m_deps.artifact,
        .token = token(),
        .refusalGenerationAtPublish = m_deps.refusalGenerationAtPublish,
        .mayManageCredentials = m_deps.mayManageCredentials,
    });

    if (shutdownRequested()) {
        return;
    }

    // Emit the typed credential result BEFORE Finished. An undeliverable Result
    // fails the op CLOSED (contract: ordering holds modulo channel allocation
    // failure) — never Finished(Ok) with a silently-missing payload.
    if (!emitResult(ResultPayload{CredentialResult{.op = result, .records = {}}})) {
        finish(OperationStatus::Error, ErrorCode::CommunicationError, "op.result_failed",
               "Failed to deliver the operation result");
        return;
    }

    const auto finishState = errorCodeFor(result.outcome);
    finish(finishState.status, finishState.code, {}, {});
}

} // namespace LibreSCRS::Agent::Operations
