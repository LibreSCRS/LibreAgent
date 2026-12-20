// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "operations/PinMutationSteps.h"
#include "operations/CardView.h"
#include "operations/SerializingPrompter.h"
#include "util/KeyIdentityPrefix.h"
#include <LibreSCRS/Agent/OperationPhase.h>
#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <LibreSCRS/Agent/operations/LmSeams.h> // listingKeysOf
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/value/PinIdText.h>
#include <LibreSCRS/Certificate/ParsedCertificate.h>
#include <LibreSCRS/Plugin/PluginTypes.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <utility>

namespace LibreSCRS::Agent::Operations {

namespace {

using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PINResult;
using LibreSCRS::Plugin::PINResultOutcome;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::UnblockStyle;
using LibreSCRS::PrompterWire::KeyActivation;
using LibreSCRS::PrompterWire::PromptPurpose;

PinStepOutcome refused(CredentialOutcome outcome)
{
    PinStepOutcome out;
    out.result.outcome = outcome;
    return out;
}

// What the prompter's answer means when it brought no secret.
CredentialOutcome withoutSecret(PromptStatus status)
{
    switch (status) {
    case PromptStatus::Cancelled:
        return CredentialOutcome::UserCancelled;
    case PromptStatus::Timeout:
        // The clock closed the window; nothing reached the card.
        return CredentialOutcome::EntryExpired;
    case PromptStatus::Ok:
    case PromptStatus::Error:
    case PromptStatus::HelperTooOld:
        break;
    }
    // The prompter did not deliver what the step needs: on this path the
    // prompter IS the provider, so the fields are missing.
    return CredentialOutcome::MissingFields;
}

// The card's answer, as the client gets it. retriesLeft describes the
// secret the answering call presented.
CredentialOpResult resultOf(const PINResult& lm)
{
    CredentialOpResult r;
    r.outcome = toCredentialOutcome(lm.outcome);
    r.retriesLeft = lm.retriesLeft;
    r.blocked = lm.blocked;
    return r;
}

// The dialog's options for the secret typed into its first field.
PromptOptions optionsFor(const PinStepEnv& env, PromptPurpose purpose, const LibreSCRS::Plugin::PinStatusEntry& first,
                         std::string cardLabel)
{
    PromptOptions opts;
    opts.requester = env.requester;
    opts.artifact = env.artifact;
    opts.purpose = purpose;
    opts.pinKind = detail::credentialKindToken(first.kind);
    opts.pinId = pinIdText(first.id).value_or(std::string{});
    opts.pinLabel = first.label;
    // The heading is the prompter's own, composed from purpose and role.
    opts.cardLabel = std::move(cardLabel);
    opts.keyLabel = env.keyLabel;
    opts.retriesLeft = promptCount(first.retriesLeft);
    opts.retriesMax = promptCount(first.retriesMax);
    opts.minLength = promptBound(first.minLength);
    opts.maxLength = promptBound(first.maxLength);
    return opts;
}

// The PIN's state once the step is over, read again from the card; none under
// secure messaging, where no state is read -- also when the channel came up in
// the step's own call -- and none when the read does not say it.
std::optional<std::string> stateAfter(const PinStepEnv& env, const LibreSCRS::Plugin::PinId& pin)
{
    if (env.underSecureMessaging || env.session.carriesSecureMessaging() || !env.readAgain) {
        return std::nullopt;
    }
    const auto view = env.readAgain();
    if (!view || env.token.isCancelled()) {
        return std::nullopt;
    }
    const auto read = view->pin(pin);
    if (!read || read->record.state == PinState::Unknown) {
        return std::nullopt;
    }
    return detail::credentialStateToken(read->record.state);
}

// The card took a new value for @p pin, or reset it: a value kept deposited
// for it is stale now.
void forget(const PinStepEnv& env, const LibreSCRS::Plugin::PinId& pin)
{
    if (env.forgetDeposit) {
        env.forgetDeposit(pin);
    }
}

// A secret within the rule of length the dialog was given for its field; a
// bound of 0 is no bound. A plugin is not trusted to bound what it is
// handed: a secret the card would refuse by length could still cost a try.
bool withinBounds(const LibreSCRS::Secure::String& value, std::uint32_t minLength, std::uint32_t maxLength)
{
    return (minLength == 0 || value.size() >= minLength) && (maxLength == 0 || value.size() <= maxLength);
}

bool protects(const StepPin& pin, const StepKey& key)
{
    return key.record.protection == LibreSCRS::Plugin::KeyProtection::Pin && key.record.pin == pin.record.id &&
           std::ranges::find(pin.record.protects, key.record.id) != pin.record.protects.end();
}

std::string holderNameOf(const LibreSCRS::Plugin::CertificateData& certificate)
{
    const auto parsed = LibreSCRS::Certificate::ParsedCertificate::fromDer(certificate.derBytes);
    return parsed ? parsed->subject().commonName() : std::string{};
}

std::string labelOf(const LibreSCRS::Plugin::KeyData& key, const LibreSCRS::Plugin::CertificateData* certificate)
{
    if (!key.label.empty()) {
        return key.label;
    }
    if (certificate != nullptr && !certificate->label.empty()) {
        return certificate->label;
    }
    return keyIdentityPrefix(key.id.bytes);
}

} // namespace

std::optional<std::uint32_t> promptCount(const std::optional<int>& value)
{
    if (!value || *value < 0) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(*value);
}

std::uint32_t promptBound(const std::optional<std::size_t>& value)
{
    if (!value || *value > std::numeric_limits<std::uint32_t>::max()) {
        return 0;
    }
    return static_cast<std::uint32_t>(*value);
}

namespace {

// The plugin a step goes through: the one that offers it in place of the
// deciding plugin, else the deciding plugin.
const std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>&
through(const std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>& instead,
        const std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>& deciding)
{
    return instead ? instead : deciding;
}

} // namespace

std::optional<StepPin> stepPinFrom(const CardView& view, const LibreSCRS::Plugin::PinId& pin)
{
    auto resolved = view.pin(pin);
    if (!resolved) {
        return std::nullopt;
    }
    StepPin out;
    out.record = std::move(resolved->record);
    out.plugin = std::move(resolved->plugin);
    out.changeBy = std::move(resolved->changeBy);
    out.unblockBy = std::move(resolved->unblockBy);
    out.activateBy = std::move(resolved->activateBy);
    const auto keys = listingKeysOf(view);
    out.activatable = activatableOnListing(out.record.activatable, out.record.protects, keys);
    for (const auto& keyId : out.record.protects) {
        if (const auto key = view.resolveByKey(keyId)) {
            out.holderName = holderNameOf(key->certificate);
            if (!out.holderName.empty()) {
                break;
            }
        }
    }
    return out;
}

StepPin stepPinFromListing(const CredentialRecord& record, std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin)
{
    using LibreSCRS::Plugin::PinKind;
    StepPin out;
    out.record.id = record.pin;
    out.record.label = record.label;
    for (const auto kind : {PinKind::UserPin, PinKind::SignPin, PinKind::Puk, PinKind::Can}) {
        if (detail::credentialKindToken(kind) == record.kind) {
            out.record.kind = kind;
        }
    }
    if (record.minLength && *record.minLength >= 0) {
        out.record.minLength = static_cast<std::size_t>(*record.minLength);
    }
    if (record.maxLength && *record.maxLength >= 0) {
        out.record.maxLength = static_cast<std::size_t>(*record.maxLength);
    }
    out.record.canChange = record.canChange;
    out.record.protects.reserve(record.protects.size());
    for (const auto& key : record.protects) {
        LibreSCRS::Plugin::KeyId id;
        id.bytes = key;
        out.record.protects.push_back(id);
    }
    // The state and every count stay unknown: none was read in this session.
    out.plugin = std::move(plugin);
    return out;
}

std::optional<StepKey> stepKeyFrom(const CardView& view, const LibreSCRS::Plugin::KeyId& key)
{
    StepKey out;
    if (auto resolved = view.resolveByKey(key)) {
        out.record = std::move(resolved->record);
        out.offered = true;
        out.plugin = std::move(resolved->plugin);
        out.activateBy = std::move(resolved->activateBy);
        out.holderName = holderNameOf(resolved->certificate);
        out.label = labelOf(out.record, &resolved->certificate);
        return out;
    }
    const auto listed = std::ranges::find(view.keys(), key, [](const ListedKey& k) { return k.record.id; });
    if (listed != view.keys().end()) {
        out.record = listed->record;
        out.offered = listed->offered;
        out.plugin = listed->plugin;
        out.activateBy = listed->activateBy;
    } else if (auto described = view.describedKey(key)) {
        out.record = std::move(*described);
    } else {
        return std::nullopt;
    }
    out.label = labelOf(out.record, nullptr);
    return out;
}

PinStepOutcome changePin(PinStepEnv& env, const StepPin& pin)
{
    if (!pin.plugin || !pin.record.canChange) {
        return refused(CredentialOutcome::Unsupported);
    }

    // The old PIN and the new one, in one dialog; the confirmation of the new
    // one never leaves the prompter. Both fields keep the rule of the PIN.
    env.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
    PromptOptions opts = optionsFor(env, PromptPurpose::Change, pin.record, pin.holderName);
    opts.newMinLength = opts.minLength;
    opts.newMaxLength = opts.maxLength;
    SerializingPrompter gated{env.serializer, env.prompter, env.token, env.cardKey};
    const auto prompt = gated.requestPinChange(opts);
    if (prompt.status != PromptStatus::Ok) {
        return refused(withoutSecret(prompt.status));
    }
    if (!prompt.current || !prompt.newPin || !withinBounds(*prompt.current, opts.minLength, opts.maxLength) ||
        !withinBounds(*prompt.newPin, opts.newMinLength, opts.newMaxLength)) {
        return refused(CredentialOutcome::MissingFields);
    }

    env.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Authenticating));
    PinStepOutcome out;
    out.reachedCard = true;
    const auto lm = env.credentials.changePIN(env.session, *through(pin.changeBy, pin.plugin), pin.record.id,
                                              *prompt.current, *prompt.newPin);
    if (lm.ok()) {
        out.pinSet = true;
        forget(env, pin.record.id);
    }
    out.result = resultOf(lm);
    if (lm.outcome != PINResultOutcome::Unsupported) {
        out.result.pinStateAfter = stateAfter(env, pin.record.id);
    }
    return out;
}

PinStepOutcome activatePin(PinStepEnv& env, const StepPin& pin, const std::optional<StepKey>& key, bool activate)
{
    // Everything the step needs is checked before the first call: a key that
    // cannot follow is known before the PIN is changed.
    if (!pin.plugin || pin.record.state != PinState::Transport || !pin.activatable) {
        return refused(CredentialOutcome::Unsupported);
    }
    if (activate && (!key || !key->offered || !key->plugin || !protects(pin, *key) || !key->record.activationPending ||
                     !key->record.activatable)) {
        return refused(CredentialOutcome::Unsupported);
    }

    // The transport PIN, then the holder's own. The transport value is not
    // bound by the rule of the PIN it is replaced with, only by what the
    // card stores; the new one keeps that rule.
    env.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
    PromptOptions opts =
        optionsFor(env, PromptPurpose::ActivatePin, pin.record, key ? key->holderName : pin.holderName);
    if (opts.cardLabel.empty()) {
        opts.cardLabel = pin.holderName;
    }
    opts.newMinLength = opts.minLength;
    opts.newMaxLength = opts.maxLength;
    opts.minLength = 0;
    if (activate) {
        opts.keyActivation = KeyActivation::Included;
        opts.keyLabel = key->label;
    } else if (key && key->record.activationPending) {
        // The key waits for activation and this step leaves it inactive --
        // whether or not it could be activated.
        opts.keyActivation = KeyActivation::NotAvailable;
        opts.keyLabel = key->label;
    }
    SerializingPrompter gated{env.serializer, env.prompter, env.token, env.cardKey};
    const auto prompt = gated.requestPinChange(opts);
    if (prompt.status != PromptStatus::Ok) {
        return refused(withoutSecret(prompt.status));
    }
    if (!prompt.current || !prompt.newPin || !withinBounds(*prompt.current, opts.minLength, opts.maxLength) ||
        !withinBounds(*prompt.newPin, opts.newMinLength, opts.newMaxLength)) {
        return refused(CredentialOutcome::MissingFields);
    }

    env.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Authenticating));
    PinStepOutcome out;
    out.reachedCard = true;
    const auto first = env.credentials.activateTransportPin(env.session, *through(pin.activateBy, pin.plugin),
                                                            pin.record.id, *prompt.current, *prompt.newPin);
    if (!first.ok()) {
        // The second call is not made: the key is not activated with a PIN
        // the card did not set.
        out.result = resultOf(first);
        if (first.outcome != PINResultOutcome::Unsupported) {
            out.result.pinStateAfter = stateAfter(env, pin.record.id);
        }
        return out;
    }
    out.pinSet = true;
    forget(env, pin.record.id);
    if (activate) {
        // The key, with the PIN the card has just taken. A failure here is the
        // outcome; that the PIN was set is said by the state after.
        const auto second = env.credentials.activateSigningKey(env.session, *through(key->activateBy, key->plugin),
                                                               key->record.id, *prompt.newPin);
        out.result = resultOf(second);
        if (second.ok()) {
            out.result.retriesLeft.reset();
        }
    } else {
        out.result = resultOf(first);
    }
    out.result.pinStateAfter = stateAfter(env, pin.record.id);
    return out;
}

PinStepOutcome unblockPin(PinStepEnv& env, const StepPin& pin, const std::optional<StepPin>& puk)
{
    const auto& target = pin.record;
    if (!pin.plugin || target.state != PinState::Blocked || !target.unblockable || !target.unblockedBy ||
        target.recovery != PinRecovery::HolderViaPuk || target.unblockStyle == UnblockStyle::Unknown) {
        return refused(CredentialOutcome::Unsupported);
    }
    if (!puk || puk->record.id != *target.unblockedBy || puk->record.state == PinState::Blocked ||
        (puk->record.usesLeft && *puk->record.usesLeft <= 0)) {
        return refused(CredentialOutcome::Unsupported);
    }

    // The first field takes the code, bounded by the code's own record; the
    // dialog names the PIN it unblocks and what it costs.
    env.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
    PromptOptions opts = optionsFor(env, PromptPurpose::Unblock, puk->record, pin.holderName);
    opts.targetPinKind = detail::credentialKindToken(target.kind);
    opts.targetPinLabel = target.label;
    opts.usesLeft = promptCount(puk->record.usesLeft);
    opts.unblocksLeft = promptCount(target.unblocksLeft);
    SerializingPrompter gated{env.serializer, env.prompter, env.token, env.cardKey};

    LibreSCRS::Secure::String code;
    LibreSCRS::Secure::String newPin; // empty: the PIN keeps its value
    if (target.unblockStyle == UnblockStyle::ResetOnly) {
        auto prompt = gated.requestPin(opts);
        if (prompt.status != PromptStatus::Ok) {
            return refused(withoutSecret(prompt.status));
        }
        if (!prompt.secret || !withinBounds(*prompt.secret, opts.minLength, opts.maxLength)) {
            return refused(CredentialOutcome::MissingFields);
        }
        code = std::move(*prompt.secret);
    } else {
        opts.newMinLength = promptBound(target.minLength);
        opts.newMaxLength = promptBound(target.maxLength);
        opts.newPinOptional = target.unblockStyle == UnblockStyle::UnblockAndChange;
        auto prompt = gated.requestPinChange(opts);
        if (prompt.status != PromptStatus::Ok) {
            return refused(withoutSecret(prompt.status));
        }
        if (!prompt.current || (prompt.newPinEntered && !prompt.newPin) ||
            !withinBounds(*prompt.current, opts.minLength, opts.maxLength) ||
            (prompt.newPinEntered && !withinBounds(*prompt.newPin, opts.newMinLength, opts.newMaxLength))) {
            return refused(CredentialOutcome::MissingFields);
        }
        code = std::move(*prompt.current);
        if (prompt.newPinEntered) {
            newPin = std::move(*prompt.newPin);
        }
    }

    env.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Authenticating));
    PinStepOutcome out;
    out.reachedCard = true;
    const auto lm = env.credentials.unblockPIN(env.session, *through(pin.unblockBy, pin.plugin), target.id,
                                               puk->record.id, code, newPin);
    if (lm.ok()) {
        out.pinSet = true;
        forget(env, target.id);
    }
    out.result = resultOf(lm);
    if (lm.outcome != PINResultOutcome::Unsupported) {
        out.result.pinStateAfter = stateAfter(env, target.id);
    }
    return out;
}

PinStepOutcome activateKey(PinStepEnv& env, const StepKey& key, const StepPin& pin)
{
    if (!key.plugin || !key.offered || !key.record.activatable || !protects(pin, key) ||
        pin.record.state == PinState::Transport) {
        return refused(CredentialOutcome::Unsupported);
    }

    // The PIN of the key, once: a consent secret, never cached.
    env.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
    PromptOptions opts = optionsFor(env, PromptPurpose::ActivateKey, pin.record,
                                    key.holderName.empty() ? pin.holderName : key.holderName);
    opts.keyLabel = key.label;
    SerializingPrompter gated{env.serializer, env.prompter, env.token, env.cardKey};
    const auto prompt = gated.requestPin(opts);
    if (prompt.status != PromptStatus::Ok) {
        return refused(withoutSecret(prompt.status));
    }
    if (!prompt.secret || !withinBounds(*prompt.secret, opts.minLength, opts.maxLength)) {
        return refused(CredentialOutcome::MissingFields);
    }

    env.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::Authenticating));
    PinStepOutcome out;
    out.reachedCard = true;
    const auto lm = env.credentials.activateSigningKey(env.session, *through(key.activateBy, key.plugin), key.record.id,
                                                       *prompt.secret);
    out.result = resultOf(lm);
    if (lm.outcome != PINResultOutcome::Unsupported) {
        out.result.pinStateAfter = stateAfter(env, pin.record.id);
    }
    return out;
}

} // namespace LibreSCRS::Agent::Operations
