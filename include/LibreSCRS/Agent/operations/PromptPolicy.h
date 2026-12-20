// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <chrono>
#include <cstdint>

namespace LibreSCRS::Agent::Operations {

/// The secret a prompt collects -- or, for a notice, that it collects none.
/// Drives the entry deadline only; the wire kind strings live in
/// PrompterWire.h and are unaffected.
///
/// APPEND new values, never insert.
///
/// @since 5.0
enum class PromptKind : std::uint8_t { Pin, Can, Mrz, ChangePin, Notice };

/// How long the holder gets to type, measured from the moment the prompter
/// shows the window. Absolute, not idle-based: an idle timer has no upper
/// bound on how long one dialog holds its card's slot, and a countdown that
/// keeps resetting cannot be displayed honestly.
///
/// MRZ is the outlier because it is two lines of 44 characters, usually
/// transcribed by hand from the document.
///
/// @since 5.0
[[nodiscard]] constexpr std::chrono::milliseconds deadlineFor(PromptKind kind) noexcept
{
    using namespace std::chrono_literals;
    switch (kind) {
    case PromptKind::Pin:
        return 60'000ms;
    case PromptKind::Can:
        return 120'000ms;
    case PromptKind::Mrz:
        return 300'000ms;
    case PromptKind::ChangePin:
        return 180'000ms;
    case PromptKind::Notice:
        // Long enough to read two sentences; there is nothing to type.
        return 60'000ms;
    }
    return 60'000ms;
}

/// The longest deadline any kind can ask for. A transport that carries a
/// prompt must outlive this, or its own call timeout would fire first and
/// leave a window standing with no consumer -- the defect this design exists
/// to remove. The consumer side pins that with a static assertion.
///
/// @since 5.0
inline constexpr std::chrono::milliseconds kLongestDeadline{300'000};

/// The longest chain of dialogs ONE request may run in sequence, as a single
/// entry budget. A transport that carries a request through its prompting must
/// outlive this, or it times out under a dialog the holder is still filling in.
///
/// The chains that can occur: without secure messaging, two preparation steps
/// and then the PIN or a notice (change + change + PIN, 420 s); under secure
/// messaging an operation's channel secret, CAN or MRZ, and then the PIN or a
/// notice (MRZ + PIN, 360 s) -- no preparation step is offered there -- and an
/// explicit change's channel secret and the change. That last one may open
/// with the MRZ, and MRZ + change is the longest of all.
///
/// It is the longest chain that can occur, not the sum of every form that
/// exists. What keeps the number honest is a test that drives the seams that
/// collect credentials and adds up the chain each one runs: a new chain that
/// exceeded this breaks that test, which is where a budget can actually be
/// re-derived, rather than this constant, which cannot know what the flows do.
///
/// @since 5.0
inline constexpr std::chrono::milliseconds kMaxSequentialPromptBudget =
    deadlineFor(PromptKind::Mrz) + deadlineFor(PromptKind::ChangePin); // budget-ms: 480000

// The chain of two preparation steps and the PIN fits.
static_assert(kMaxSequentialPromptBudget >= 2 * deadlineFor(PromptKind::ChangePin) + deadlineFor(PromptKind::Pin));

// A budget shorter than a single form would expire while the only dialog it
// ever raised was still open.
static_assert(kMaxSequentialPromptBudget >= kLongestDeadline);

/// How many times a CAN or MRZ may be collected and rejected before the
/// operation gives up.
///
/// This applies to PACE secrets ONLY. A PIN is counted by the CARD, and a
/// software cap that disagreed with the card's counter would be worse than no
/// cap: it would tell the holder "too many attempts" while the card still had
/// tries left, or the reverse. The placement enforces this by construction --
/// the cap lives in CredentialCache::requestCredential, through which a PIN
/// never passes.
///
/// @since 5.0
inline constexpr std::uint32_t kMaxPaceAttempts = 3;

} // namespace LibreSCRS::Agent::Operations
