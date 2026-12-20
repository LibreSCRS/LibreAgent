// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/operations/Seams.h> // CredentialManager, OperationPhaseSink
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/SmartCard/CardSession.h>

#include <functional>
#include <memory>
#include <optional>
#include <string>

// The permanent steps on a PIN and a key: a change of a PIN, the activation of
// a transport PIN (alone, or with the key it protects), the unblock of a PIN
// with the code that unblocks it, and the activation of a key.
//
// Each step is one function. It takes a session that is already open and the
// record of the PIN or the key together with the plugin that decides for it,
// and it asks that plugin and no other. It checks what it needs of the record
// before it asks anything, raises the one dialog the step has, makes the
// call or calls, and says what came of it. The explicit request of a client
// and the preparation before an operation run the same functions.
namespace LibreSCRS::Agent::Operations {

class CardView;
class PromptSerializer;

// Where a step runs.
struct PinStepEnv
{
    LibreSCRS::SmartCard::CardSession& session;
    CredentialManager& credentials;
    // The prompter and the gate every dialog passes through.
    PrompterClientBase& prompter;
    PromptSerializer& serializer;
    OperationPhaseSink& phaseSink;
    std::string cardKey;
    std::string requester;
    std::string artifact;
    LibreSCRS::CancelToken token;
    // The card runs under the rules of secure messaging: the step reads no
    // state of the card after its call, and says none.
    bool underSecureMessaging = false;
    // Reads the card again, for the state the step left the PIN in. Asked
    // only outside secure messaging, once a call may have changed the card.
    std::function<std::shared_ptr<const CardView>()> readAgain;
    // Makes every plugin of the card forget a value deposited for the PIN.
    std::function<void(const LibreSCRS::Plugin::PinId&)> forgetDeposit;
    // The label of the key the operation is for, named in every dialog of a
    // step taken before it; empty for a step the client asks for itself.
    std::string keyLabel;
};

// A PIN as a step needs it.
struct StepPin
{
    // As the plugin that decides for it publishes it. Built from a listing
    // under secure messaging: the state is then not read (Unknown) and no
    // count of tries is carried.
    LibreSCRS::Plugin::PinStatusEntry record;
    // The plugin every change of the PIN goes through; null: none.
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin;
    // The plugin that carries out a step `plugin` does not offer; null:
    // `plugin` does.
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> changeBy;
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> unblockBy;
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> activateBy;
    // The PIN can be activated and a key it protects is on offer.
    bool activatable = false;
    // The holder's name from the certificate of a key the PIN protects;
    // empty when there is none.
    std::string holderName;
};

// A key as a step needs it.
struct StepKey
{
    LibreSCRS::Plugin::KeyData record;
    // A certificate of the card offers the key.
    bool offered = false;
    // The plugin every operation with the key goes through; null: none.
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin;
    // The plugin that activates the key when `plugin` cannot; null: `plugin`.
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> activateBy;
    // What the dialog calls the key: its label on the card, else the label of
    // its certificate, else the start of its identity in hex.
    std::string label;
    // The holder's name from its certificate; empty when there is none.
    std::string holderName;
};

// What a step came to.
struct PinStepOutcome
{
    CredentialOpResult result;
    // A call reached the plugin: what the card holds may have changed.
    bool reachedCard = false;
    // The card took the PIN's new value, or its reset: also when a key
    // activation that followed in the same step failed.
    bool pinSet = false;
};

// The PIN @p pin from @p view, with the plugin that decides for it; none when
// the view does not resolve it.
[[nodiscard]] std::optional<StepPin> stepPinFrom(const CardView& view, const LibreSCRS::Plugin::PinId& pin);

// The PIN of the listed @p record, for a card the agent reads no state of:
// its kind, label and length bounds as the listing showed them, its state
// unknown, no count of tries, and @p plugin the one that decided the record.
[[nodiscard]] StepPin stepPinFromListing(const CredentialRecord& record,
                                         std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin);

// The key @p key from @p view; none when no plugin of the view describes it.
[[nodiscard]] std::optional<StepKey> stepKeyFrom(const CardView& view, const LibreSCRS::Plugin::KeyId& key);

// A count of the card's (tries, uses) as a dialog carries it; none for a
// count the card did not give or gave below zero.
[[nodiscard]] std::optional<std::uint32_t> promptCount(const std::optional<int>& value);

// A length bound as a dialog carries it; 0, no bound, for one the card did
// not give or one past the dialog's range.
[[nodiscard]] std::uint32_t promptBound(const std::optional<std::size_t>& value);

// Changes @p pin: the old PIN and the new one in one dialog. Unsupported,
// without a dialog, for a PIN the holder cannot change.
[[nodiscard]] PinStepOutcome changePin(PinStepEnv& env, const StepPin& pin);

// Takes @p pin out of transport mode: the transport PIN and the holder's new
// one in one dialog. With @p activate, the same step then activates that key
// with the new PIN; the second call is made only when the first succeeded.
// Without it, @p key is a key the PIN protects that waits for activation and
// stays inactive in this step, and the dialog says so.
//
// Unsupported, without a dialog and without a call, unless the PIN is in
// transport mode and can be activated -- and, with @p activate, the key is on
// offer, protected by @p pin, waits for activation and can be activated.
[[nodiscard]] PinStepOutcome activatePin(PinStepEnv& env, const StepPin& pin, const std::optional<StepKey>& key,
                                         bool activate);

// Unblocks @p pin with the code @p puk. The dialog follows the card's way of
// unblocking: the code alone (the PIN keeps its value), the code and a new
// PIN, or the code and a new PIN the holder may leave out.
//
// Unsupported, without a dialog, unless the PIN is blocked, the holder can
// unblock it with @p puk, the way of unblocking is known and the code itself
// is neither blocked nor out of uses.
//
// Every step refuses, before any call, a secret outside the rule of length of
// the record it is typed for (MissingFields).
[[nodiscard]] PinStepOutcome unblockPin(PinStepEnv& env, const StepPin& pin, const std::optional<StepPin>& puk);

// Activates @p key with its PIN @p pin. Unsupported, without a dialog, unless
// the key is on offer and can be activated and the PIN is not in transport
// mode.
[[nodiscard]] PinStepOutcome activateKey(PinStepEnv& env, const StepKey& key, const StepPin& pin);

} // namespace LibreSCRS::Agent::Operations
