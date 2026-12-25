// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "operations/KeyUsePreparation.h"
#include "operations/SerializingPrompter.h"
#include "util/KeyIdentityPrefix.h"
#include <LibreSCRS/Agent/OperationPhase.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/Agent/value/PinIdText.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>

#include <utility>

namespace LibreSCRS::Agent::Operations {

namespace {

using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::PrompterWire::NoticeKind;

// What one read says of the operation's key and its PIN.
struct Facts
{
    ResolvedKey key;
    // The key as a step names it: its label and its holder.
    StepKey stepKey;
    // The key's PIN, when the read resolves it, and the code that unblocks
    // that PIN.
    std::optional<StepPin> pin;
    std::optional<StepPin> puk;
};

Facts factsOf(const CardView& view, ResolvedKey key)
{
    Facts f;
    if (auto named = stepKeyFrom(view, key.record.id)) {
        f.stepKey = std::move(*named);
    } else {
        f.stepKey.record = key.record;
        f.stepKey.offered = true;
        f.stepKey.plugin = key.plugin;
        f.stepKey.label = key.record.label.empty() ? keyIdentityPrefix(key.record.id.bytes) : key.record.label;
    }
    if (key.record.protection == KeyProtection::Pin && key.record.pin) {
        f.pin = stepPinFrom(view, *key.record.pin);
        if (f.pin && f.pin->record.unblockedBy) {
            f.puk = stepPinFrom(view, *f.pin->record.unblockedBy);
        }
    }
    f.key = std::move(key);
    return f;
}

// Whether the holder can unblock the key's PIN here.
bool canUnblock(const Facts& f)
{
    return unblockOffered(f.pin->record, f.puk ? &f.puk->record : nullptr);
}

KeyUsePrompt promptOf(const Facts& f)
{
    KeyUsePrompt p;
    p.keyLabel = f.stepKey.label;
    p.cardLabel = f.stepKey.holderName;
    if (f.pin) {
        const auto& pin = f.pin->record;
        p.pinKind = detail::credentialKindToken(pin.kind);
        p.pinId = pinIdText(pin.id).value_or(std::string{});
        p.pinLabel = pin.label;
        p.minLength = promptBound(pin.minLength);
        p.maxLength = promptBound(pin.maxLength);
        p.retriesLeft = promptCount(pin.retriesLeft);
        p.retriesMax = promptCount(pin.retriesMax);
        if (p.cardLabel.empty()) {
            p.cardLabel = f.pin->holderName;
        }
    } else if (f.key.record.pin) {
        p.pinId = pinIdText(*f.key.record.pin).value_or(std::string{});
    }
    return p;
}

} // namespace

KeyUseMessage keyUseMessage(NoticeKind kind)
{
    switch (kind) {
    case NoticeKind::PinBlocked:
        break;
    case NoticeKind::PinNeedsChange:
        return {.key = "op.pin_needs_change", .fallback = "The PIN has to be changed before the key can be used"};
    case NoticeKind::PinTransport:
        return {.key = "op.pin_transport", .fallback = "The PIN has to be taken into use before the key can be used"};
    case NoticeKind::KeyNotActive:
        return {.key = "op.key_not_active", .fallback = "The key is not active"};
    }
    return {.key = "op.sign_failed", .fallback = "The PIN is blocked"};
}

void KeyUsePrompt::applyTo(PromptOptions& options) const
{
    options.purpose = LibreSCRS::PrompterWire::PromptPurpose::Use;
    options.pinKind = pinKind;
    options.pinId = pinId;
    options.pinLabel = pinLabel;
    options.keyLabel = keyLabel;
    options.cardLabel = cardLabel;
    options.retriesLeft = retriesLeft;
    options.retriesMax = retriesMax;
    if (minLength != 0) {
        options.minLength = minLength;
    }
    if (maxLength != 0) {
        options.maxLength = maxLength;
    }
}

KeyUsePreparation::KeyUsePreparation(KeyUsePreparationDeps deps) : m_deps(std::move(deps)) {}

bool KeyUsePreparation::charge()
{
    if (!m_deps.chargeRequest) {
        return true;
    }
    if (!m_charged) {
        m_charged = m_deps.chargeRequest();
    }
    return *m_charged;
}

bool KeyUsePreparation::mayTake(Row row)
{
    const unsigned bit = 1U << static_cast<unsigned>(row);
    if (m_steps >= 2 || (m_fired & bit) != 0) {
        return false;
    }
    if (!m_mayManage) {
        m_mayManage = m_deps.mayManageCredentials && m_deps.mayManageCredentials();
    }
    return *m_mayManage;
}

KeyUseVerdict KeyUsePreparation::prepare(std::shared_ptr<const CardView> view)
{
    KeyUseVerdict verdict;
    const auto ended = [&](KeyUseEnd end) -> KeyUseVerdict {
        verdict.end = end;
        verdict.view = view;
        return std::move(verdict);
    };
    const auto ready = [&](Facts f) -> KeyUseVerdict {
        verdict.prompt = promptOf(f);
        verdict.key = std::move(f.key);
        return ended(KeyUseEnd::Ready);
    };
    // A notice that the operation cannot go on, and the end it says. What it
    // ends with is decided before it is shown: the prompter's answer, or its
    // failure to show it, changes nothing.
    const auto notice = [&](Row row, const Facts& f) -> KeyUseVerdict {
        if (!charge()) {
            return ended(KeyUseEnd::RateLimited);
        }
        const PinStepEnv& env = m_deps.steps;
        PromptOptions opts;
        opts.requester = env.requester;
        opts.artifact = env.artifact;
        opts.cardLabel = f.stepKey.holderName;
        opts.keyLabel = f.stepKey.label;
        if (f.pin) {
            opts.pinKind = detail::credentialKindToken(f.pin->record.kind);
            opts.pinId = pinIdText(f.pin->record.id).value_or(std::string{});
            opts.pinLabel = f.pin->record.label;
            if (opts.cardLabel.empty()) {
                opts.cardLabel = f.pin->holderName;
            }
        }
        const auto guide = [&](const std::optional<LocalizedText>& guidance) {
            if (guidance) {
                opts.guidanceKey = guidance->key;
                opts.guidanceFallback = guidance->defaultText;
            }
        };
        NoticeKind kind = NoticeKind::KeyNotActive;
        KeyUseEnd end = KeyUseEnd::KeyNotActive;
        switch (row) {
        case Row::Unblock:
        case Row::Blocked:
            kind = NoticeKind::PinBlocked;
            end = KeyUseEnd::PinBlocked;
            // The PUK is named as the way out only while it can still be one.
            opts.recovery =
                f.pin->record.recovery == PinRecovery::HolderViaPuk && !(f.puk && unblockingCodeUsable(f.puk->record))
                    ? detail::recoveryToken(PinRecovery::Unknown)
                    : detail::recoveryToken(f.pin->record.recovery);
            // A blocked code has its own word on what to do.
            if (f.puk && f.puk->record.state == PinState::Blocked && f.puk->record.blockedGuidance) {
                guide(f.puk->record.blockedGuidance);
            } else {
                guide(f.pin->record.blockedGuidance);
            }
            break;
        case Row::Change:
        case Row::NeedsChange:
            kind = NoticeKind::PinNeedsChange;
            break;
        case Row::Activate:
        case Row::Transport:
            kind = NoticeKind::PinTransport;
            break;
        case Row::ActivateKey:
        case Row::Pending:
        case Row::Use:
            kind = NoticeKind::KeyNotActive;
            guide(f.key.record.activationGuidance);
            break;
        }
        env.phaseSink.setPhase(static_cast<std::uint32_t>(OperationPhase::AwaitingConsent));
        SerializingPrompter gated{env.serializer, env.prompter, env.token, env.cardKey};
        (void)gated.showNotice(kind, opts);
        verdict.notice = kind;
        return ended(end);
    };

    for (;;) {
        if (m_deps.steps.token.isCancelled() || !view) {
            return ended(KeyUseEnd::Cancelled);
        }
        auto key = m_deps.resolve ? m_deps.resolve(*view)
                                  : std::expected<ResolvedKey, KeyRefusal>{std::unexpected(KeyRefusal::NotFound)};
        if (!key) {
            verdict.refusal = key.error();
            return ended(KeyUseEnd::KeyRefused);
        }
        // An unblock the view has not judged for the key's PIN is asked of the
        // plugin after it, by the rule the listing and every step the client
        // asks for go by; the request is then judged on what that adds.
        if (auto supplemented = withSupplements(view, m_deps.steps.session, m_deps.steps.token, key->record.id);
            supplemented != view) {
            view = std::move(supplemented);
            continue;
        }
        Facts f = factsOf(*view, std::move(*key));

        // The first row that holds.
        Row row = Row::Use;
        const auto& k = f.key.record;
        const PinState state = f.pin ? f.pin->record.state : PinState::Unknown;
        if (state == PinState::Blocked) {
            row = canUnblock(f) ? Row::Unblock : Row::Blocked;
        } else if (state == PinState::NeedsChange) {
            row = f.pin->record.canChange ? Row::Change : Row::NeedsChange;
        } else if (state == PinState::Transport) {
            row = f.pin->activatable ? Row::Activate : Row::Transport;
        } else if (k.activationPending) {
            row = (k.activatable && f.pin) ? Row::ActivateKey : Row::Pending;
        }

        switch (row) {
        case Row::Use:
            return ready(std::move(f));
        case Row::Blocked:
        case Row::NeedsChange:
        case Row::Transport:
        case Row::Pending:
            return notice(row, f);
        case Row::ActivateKey:
            if (m_deps.operationActivatesTheKey) {
                return ready(std::move(f));
            }
            break;
        case Row::Unblock:
        case Row::Change:
        case Row::Activate:
            break;
        }

        // A dialog follows either way, a step's or a notice: the request is
        // charged for it first, so one the budget refuses spends no unit of
        // the client's credential changes.
        if (!charge()) {
            return ended(KeyUseEnd::RateLimited);
        }
        if (!mayTake(row)) {
            return notice(row, f);
        }

        // The step, through the plugin that decides for the PIN or the key.
        // Its own read of the state after it is the read the list is judged
        // on next.
        std::shared_ptr<const CardView> reread;
        PinStepEnv env = m_deps.steps;
        // Every dialog of the step names the key the operation is for.
        env.keyLabel = f.stepKey.label;
        env.readAgain = [&]() -> std::shared_ptr<const CardView> {
            reread = m_deps.steps.readAgain ? m_deps.steps.readAgain() : nullptr;
            return reread;
        };
        const bool keyWaits = k.activationPending;
        const bool withKey = keyWaits && k.activatable;
        PinStepOutcome step;
        switch (row) {
        case Row::Unblock:
            step = unblockPin(env, *f.pin, f.puk);
            break;
        case Row::Change:
            step = changePin(env, *f.pin);
            break;
        case Row::Activate:
            step = activatePin(env, *f.pin, keyWaits ? std::optional<StepKey>{f.stepKey} : std::nullopt, withKey);
            break;
        case Row::ActivateKey:
            step = activateKey(env, f.stepKey, *f.pin);
            break;
        default:
            break;
        }
        ++m_steps;
        m_fired |= 1U << static_cast<unsigned>(row);
        m_reachedCard = m_reachedCard || step.reachedCard;

        const CredentialOutcome outcome = step.result.outcome;
        if (outcome == CredentialOutcome::UserCancelled) {
            return ended(KeyUseEnd::Cancelled);
        }
        if (outcome == CredentialOutcome::EntryExpired) {
            return ended(KeyUseEnd::EntryExpired);
        }
        if (!step.reachedCard && outcome == CredentialOutcome::Unsupported) {
            // The step found, before any dialog, that it cannot be taken.
            return notice(row, f);
        }
        // The combined step that set the PIN and failed on the key has done
        // half of its work; the card read again says what is left.
        const bool goOn = outcome == CredentialOutcome::Ok || (row == Row::Activate && step.pinSet);
        if (!goOn) {
            verdict.step = step.result;
            return ended(KeyUseEnd::StepFailed);
        }
        if (outcome == CredentialOutcome::Ok && (row == Row::ActivateKey || (row == Row::Activate && withKey))) {
            verdict.keyActivated = true;
            verdict.step = step.result;
        }
        if (!reread && m_deps.steps.readAgain) {
            reread = m_deps.steps.readAgain();
        }
        view = std::move(reread);
    }
}

} // namespace LibreSCRS::Agent::Operations
