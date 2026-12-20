// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include "operations/CardView.h"
#include "operations/PinMutationSteps.h"
#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <LibreSCRS/Agent/value/CredentialRecord.h>

#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>

// What comes before the PIN dialog of an operation with a key.
//
// The card was read for the operation. Before its PIN is asked for, the state
// of that PIN and of the key decides what happens, by the first of these that
// holds:
//   1. the PIN is blocked and the holder can unblock it with a code that is
//      itself usable: the unblock is offered;
//   2. the PIN is blocked otherwise: a notice says so, and the operation ends;
//   3. the PIN has to be changed first: the change is offered when the holder
//      can make it, else a notice ends the operation;
//   4. the PIN is in transport mode: its activation is offered when it can be
//      activated (the key with it, when the key waits and can be activated),
//      else a notice ends the operation;
//   5. the key waits for activation and can be activated: its activation is
//      offered;
//   6. the key waits for activation and cannot be: a notice ends the
//      operation;
//   7. anything else, an unknown state included: the PIN is asked for as
//      usual.
// After a step the card is read again and the list is judged anew from the
// top. A request takes at most two steps and no step twice; one that would
// need a third, or a step it may not take, ends with the notice of that row.
// Under the rules of secure messaging no step is offered at all: no state is
// read there, and a step taken on a state not read is a guess.
//
// A step is taken only with the client's leave to manage the card's PINs,
// asked once, the first time a step would be offered. A dialog of the request
// -- a step's, a notice, the PIN dialog of the operation -- is charged to the
// request once, before the first of them is raised; a request over its budget
// raises none.
namespace LibreSCRS::Agent::Operations {

// What the operation's own PIN dialog names: the PIN, the key and the card.
struct KeyUsePrompt
{
    std::string pinKind = "unknown";
    std::string pinId;
    std::string pinLabel;
    std::string keyLabel;
    std::string cardLabel;
    std::optional<std::uint32_t> retriesLeft;
    std::optional<std::uint32_t> retriesMax;
    std::uint32_t minLength = 0;
    std::uint32_t maxLength = 0;

    // Fills @p options for the dialog that asks for the PIN to use the key.
    // A bound the PIN's record does not give stays as @p options had it.
    void applyTo(PromptOptions& options) const;
};

// How the preparation ended.
enum class KeyUseEnd : std::uint8_t {
    // The PIN may be asked for: KeyUseVerdict::key and ::prompt are set.
    Ready,
    // The key does not resolve on the card read last.
    KeyRefused,
    // The PIN is blocked and no unblock is offered; a notice said so.
    PinBlocked,
    // The key cannot be used until a step this request does not take; a
    // notice said which.
    KeyNotActive,
    // A step was taken and did not succeed: KeyUseVerdict::step says how.
    StepFailed,
    // A dialog of a step was dismissed, or the request was cancelled.
    Cancelled,
    // The entry time of a step's dialog ran out.
    EntryExpired,
    // The request is over its budget of dialogs: nothing was raised.
    RateLimited,
};

struct KeyUseVerdict
{
    KeyUseEnd end = KeyUseEnd::KeyRefused;
    // The card as it was read last.
    std::shared_ptr<const CardView> view;
    // Ready: the key of the operation, from that read.
    std::optional<ResolvedKey> key;
    // KeyRefused: why.
    KeyRefusal refusal = KeyRefusal::NotFound;
    // Ready: what the PIN dialog names.
    KeyUsePrompt prompt;
    // StepFailed: what the step came to. Also set, Ok, when a step of this
    // request activated the operation's key.
    CredentialOpResult step;
    // A step of this request activated the operation's key.
    bool keyActivated = false;
    // PinBlocked, KeyNotActive: the notice that said why.
    std::optional<LibreSCRS::PrompterWire::NoticeKind> notice;
};

// The message key and the words an operation ends with when a notice of
// @p kind ended it before its PIN dialog: each state names its own cause.
struct KeyUseMessage
{
    const char* key;
    const char* fallback;
};
[[nodiscard]] KeyUseMessage keyUseMessage(LibreSCRS::PrompterWire::NoticeKind kind);

// The record of @p listing that is the PIN @p pin and lists @p key among the
// keys it protects; none when no record is, or more than one. A record of
// another PIN that lists the key, or one of the same PIN that does not, lends
// a dialog about the key nothing.
[[nodiscard]] const CredentialRecord* listedRecordOf(const std::optional<CredentialSnapshot>& listing,
                                                     const LibreSCRS::Plugin::PinId& pin,
                                                     const LibreSCRS::Plugin::KeyId& key);

struct KeyUsePreparationDeps
{
    // Where the steps run. readAgain reads the card after a step;
    // underSecureMessaging is set by the preparation for each step.
    PinStepEnv steps;
    // The key of the operation in a read of the card.
    std::function<std::expected<ResolvedKey, KeyRefusal>(const CardView&)> resolve;
    // Whether the client may manage the card's PINs, asked for this request
    // at most once and only when a step would be offered. Unwired: no.
    std::function<bool()> mayManageCredentials;
    // Charges the request its one unit of the budget of dialogs; false: over
    // the budget. Asked once, before the first dialog of the preparation; the
    // answer stands for every later one. Unwired: the request is not limited.
    std::function<bool()> chargeRequest;
    // The operation is the activation of its key: a key that waits for
    // activation and can be activated is Ready rather than a step.
    bool operationActivatesTheKey = false;
    // The card's latest listing. Under the rules of secure messaging a read
    // lists no PIN; the PIN dialog then names the key's PIN as the listing
    // did -- its kind, label and length bounds, never its count of tries.
    // Unwired or none: the PIN's kind is unknown.
    std::function<std::optional<CredentialSnapshot>()> listing;
};

class KeyUsePreparation
{
public:
    explicit KeyUsePreparation(KeyUsePreparationDeps deps);

    // Judges @p view, the card as the operation has just read it, and takes
    // the steps the state calls for. May be called again within the same
    // request, for a later read: the steps taken, the rows that fired and
    // the client's answer stay counted.
    [[nodiscard]] KeyUseVerdict prepare(std::shared_ptr<const CardView> view);

    // A step of this request reached the card: what the agent keeps of the
    // card's lists is stale.
    [[nodiscard]] bool reachedCard() const noexcept
    {
        return m_reachedCard;
    }
    [[nodiscard]] int stepsTaken() const noexcept
    {
        return m_steps;
    }
    // The request was charged its unit, by a dialog of the preparation: the
    // PIN dialog of the operation is not charged again.
    [[nodiscard]] bool charged() const noexcept
    {
        return m_charged.value_or(false);
    }

private:
    enum class Row : std::uint8_t {
        Unblock,
        Blocked,
        Change,
        NeedsChange,
        Activate,
        Transport,
        ActivateKey,
        Pending,
        Use
    };

    [[nodiscard]] bool mayTake(Row row, const CardView& view);
    [[nodiscard]] bool charge();

    KeyUsePreparationDeps m_deps;
    int m_steps = 0;
    unsigned m_fired = 0;
    std::optional<bool> m_mayManage;
    std::optional<bool> m_charged;
    bool m_reachedCard = false;
};

} // namespace LibreSCRS::Agent::Operations
