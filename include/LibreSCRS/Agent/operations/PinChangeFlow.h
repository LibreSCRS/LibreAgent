// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/cache/AttemptContext.h>
#include <LibreSCRS/Agent/value/CredentialRecord.h> // CredentialSnapshot, CredentialOpResult, EntryError
#include <LibreSCRS/Agent/operations/Seams.h>       // CredentialManager, OperationPhaseSink, PrompterClientBase
#include <LibreSCRS/CancelToken.h>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <vector>

namespace LibreSCRS::Agent {
class CredentialCache;
class CredentialSnapshotCache;
class CardReadCache;
} // namespace LibreSCRS::Agent

namespace LibreSCRS::Agent::Operations {

class PromptSerializer;
class CardSessionHolder;

// Client-issued credential-mutation request. `pinId` addresses one record from
// the latest ListCredentials snapshot (CredentialRecord.id); `verb` selects the
// mutation; `activateKey` is only meaningful with the "activate_pin" verb.
struct PinManageRequest
{
    std::string cardKey;
    std::string pinId; // CredentialRecord.id from the latest snapshot
    std::string verb;  // "change" | "unblock" | "activate_pin"
    // The identity of the key to activate with the PIN, as the client sent it;
    // legal only with "activate_pin", 32 bytes, and only for a key the
    // record protects (validatePinManageRequest).
    std::optional<std::vector<std::uint8_t>> activateKey;
};

// References-only dependency bundle, mirroring CertReadFlowDeps. `snapshot` is
// the latest per-card ListCredentials snapshot the client produced (a null /
// id-less snapshot is rejected by validatePinManageRequest before any Operation
// runs); runPinManage resolves the addressed record — its label, length bounds
// and capability flags — from it. The seams (holder / credentialManager /
// prompter / serializer / cache / phaseSink) must outlive the call.
struct PinManageFlowDeps
{
    CardSessionHolder& holder;
    // The one read of the card for the sake of a key or a PIN: the flow
    // hands it every plugin of the card, the resolution decides the rest.
    CardViewSource& cardViews;
    CredentialManager& credentialManager;
    PrompterClientBase& prompter;
    PromptSerializer& serializer;
    CredentialCache& cache;
    // Caches invalidated when the mutation reaches the card: the per-card
    // credential snapshot and the identity/cert read cache. The CAN/MRZ secret cache (`cache`) is NOT among
    // them — a mutation must not evict a still-valid pre-read secret.
    CredentialSnapshotCache& snapshotCache;
    CardReadCache& cardReadCache;
    OperationPhaseSink& phaseSink;
    const CredentialSnapshot* snapshot = nullptr;
    std::string cardKey;
    std::string requester;
    // Human reader name. A dialog never shows it as the card: the card is
    // named by the holder on its certificate.
    std::string reader;
    std::string artifact;
    LibreSCRS::CancelToken token;
    // The card's refusal generation as read when the operation was published,
    // not when it started: it seeds this operation's AttemptContext.
    PublishedRefusalGeneration refusalGenerationAtPublish;
};

// Entry validation: a typed error is produced BEFORE any Operation exists, so a
// malformed request never spins up a worker. Rejects an unknown verb
// (UnknownVerb), `activateKey` paired with a verb other than "activate_pin"
// (InvalidCombination), a pinId that resolves to no record — including the
// null-snapshot case, i.e. a client that never listed (UnknownCredential; the
// flow never auto-runs an implicit list, which could prompt for CAN inside a
// call the user did not frame as a read). Labels play no part: the card is
// addressed by the record's PinId, so two PINs sharing a label are both valid.
// The undefined-options-key case is constructed at the adaptor layer and maps
// to UnknownOption there.
[[nodiscard]] std::expected<void, EntryError> validatePinManageRequest(const PinManageRequest& r,
                                                                       const CredentialSnapshot* snapshot);

// The mutation flow: the change of a PIN, its unblock with the code that
// unblocks it, and the activation of a transport PIN -- alone, or with the key
// `activateKey` names. The flow opens the card and hands the one step to the
// plugin that decides for the PIN; the step checks the state it needs, raises
// its one dialog, makes its call or calls and reports the outcome, and, where
// the card is read without secure messaging, the state the PIN was left in.
// Under the rules of secure messaging no state is read, so only a change is
// taken there. Assumes the request already passed validatePinManageRequest.
[[nodiscard]] CredentialOpResult runPinManage(PinManageFlowDeps& deps, const PinManageRequest& request);

} // namespace LibreSCRS::Agent::Operations
