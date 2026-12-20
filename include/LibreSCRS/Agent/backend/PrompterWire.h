// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The prompter vocabulary every agent host and every prompter shares: the
// secret-KIND strings, the PURPOSE of a PIN dialog, the NOTICE kinds, the
// reply STATUS words, and the largest secret a prompter may hand back.
//
// "pin"/"can"/"mrz" ARE the CredentialEntry field identifiers the LM Auth
// surface matches against AuthRequirement keys (see
// LibreSCRS::Auth::CredentialResult::find) — the prompter kind and the
// credential key are the same vocabulary by design, so CredentialCache and
// SignFlow key their entries off this table. The multi-secret change_pin kind
// is request vocabulary only (a PIN is never a cache/credential key).
//
// The status words and the secret bound are here, and not in each host,
// because both hosts spoke the same words and enforced the same bound from
// copies of their own, with nothing tying the copies together. What stays with
// a host is its transport: the D-Bus option-dict keys, the socket's CBOR map
// keys, and how a status word travels.
//
// Header-only, dependency-free (no Qt, no backend transport, no LM), so a
// prompter that links none of the card stack can include it.

#pragma once

#include <LibreSCRS/Agent/operations/PromptPolicy.h> // PromptKind

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace LibreSCRS::PrompterWire {

// Secret kind the credential plumbing requests; ALSO the CredentialEntry field
// identifier the LM Auth surface matches.
inline constexpr const char* kKindPin = "pin";
inline constexpr const char* kKindCan = "can";
inline constexpr const char* kKindMrz = "mrz";

// Two-secret PIN-change prompt kind (current + new PIN in one modal). Request
// vocabulary ONLY — never a CredentialEntry/cache key: a PIN pair is prompted
// per use and never cached.
inline constexpr const char* kKindChangePin = "change_pin";

/// The wire kind of @p kind.
///
/// @since 5.0
[[nodiscard]] constexpr std::string_view kindToken(LibreSCRS::Agent::Operations::PromptKind kind) noexcept
{
    using LibreSCRS::Agent::Operations::PromptKind;
    switch (kind) {
    case PromptKind::Pin:
        return kKindPin;
    case PromptKind::Can:
        return kKindCan;
    case PromptKind::Mrz:
        return kKindMrz;
    case PromptKind::ChangePin:
        return kKindChangePin;
    case PromptKind::Notice:
        // A notice collects no secret, so it has no secret kind: what it says
        // is named by NoticeKind.
        return {};
    }
    return kKindPin;
}

/// The kind a wire kind names, or nullopt for a word this build does not know.
/// The kind vocabulary is OPEN at the wire (an alt_kinds member may be newer
/// than this build), so an unknown word is not an error here; the caller
/// decides.
///
/// @since 5.0
[[nodiscard]] constexpr std::optional<LibreSCRS::Agent::Operations::PromptKind>
kindFromToken(std::string_view token) noexcept
{
    using LibreSCRS::Agent::Operations::PromptKind;
    for (const auto kind : {PromptKind::Pin, PromptKind::Can, PromptKind::Mrz, PromptKind::ChangePin}) {
        if (token == kindToken(kind)) {
            return kind;
        }
    }
    return std::nullopt;
}

/// What a PIN dialog is for. A CLOSED vocabulary, and a required one: a
/// prompter shows no PIN dialog without a purpose it knows, and the agent sends
/// none. The dialog's heading is composed from it and from the role of the PIN
/// it asks for, so a bare "Enter PIN" has nowhere to come from.
///
/// APPEND new values, never insert.
///
/// @since 5.0
enum class PromptPurpose : std::uint8_t {
    /// The key's PIN, to sign, decrypt or agree a key with it.
    Use,
    /// The old PIN, then the new one.
    Change,
    /// The transport PIN the card was issued with, then the holder's own.
    ActivatePin,
    /// The PUK, then -- when the card takes one -- the new PIN.
    Unblock,
    /// The key's PIN, to switch the key on.
    ActivateKey,
};

/// The wire word of @p purpose.
///
/// @since 5.0
[[nodiscard]] constexpr std::string_view purposeToken(PromptPurpose purpose) noexcept
{
    switch (purpose) {
    case PromptPurpose::Use:
        return "use";
    case PromptPurpose::Change:
        return "change";
    case PromptPurpose::ActivatePin:
        return "activate_pin";
    case PromptPurpose::Unblock:
        return "unblock";
    case PromptPurpose::ActivateKey:
        return "activate_key";
    }
    return {};
}

/// The purpose a wire word names, or nullopt for a word this build does not
/// know -- which a prompter answers with `error`, raising no dialog.
///
/// @since 5.0
[[nodiscard]] constexpr std::optional<PromptPurpose> purposeFromToken(std::string_view token) noexcept
{
    for (const auto purpose : {PromptPurpose::Use, PromptPurpose::Change, PromptPurpose::ActivatePin,
                               PromptPurpose::Unblock, PromptPurpose::ActivateKey}) {
        if (token == purposeToken(purpose)) {
            return purpose;
        }
    }
    return std::nullopt;
}

/// Whether @p purpose is asked in the form @p kind. The single field takes the
/// key's PIN or the PUK alone; the two-field change form takes an old,
/// transport or PUK value and a new PIN. Only those two forms carry a purpose.
///
/// @since 5.0
[[nodiscard]] constexpr bool purposeFitsKind(PromptPurpose purpose,
                                             LibreSCRS::Agent::Operations::PromptKind kind) noexcept
{
    using LibreSCRS::Agent::Operations::PromptKind;
    switch (kind) {
    case PromptKind::Pin:
        return purpose == PromptPurpose::Use || purpose == PromptPurpose::ActivateKey ||
               purpose == PromptPurpose::Unblock;
    case PromptKind::ChangePin:
        return purpose == PromptPurpose::Change || purpose == PromptPurpose::ActivatePin ||
               purpose == PromptPurpose::Unblock;
    case PromptKind::Can:
    case PromptKind::Mrz:
    case PromptKind::Notice:
        break;
    }
    return false;
}

/// Whether the step that activates a PIN also activates the key it protects.
///
/// @since 5.0
enum class KeyActivation : std::uint8_t {
    /// The same step switches the named key on.
    Included,
    /// The key stays inactive after the step.
    NotAvailable,
};

/// The wire word of @p activation.
///
/// @since 5.0
[[nodiscard]] constexpr std::string_view keyActivationToken(KeyActivation activation) noexcept
{
    switch (activation) {
    case KeyActivation::Included:
        return "included";
    case KeyActivation::NotAvailable:
        return "not_available";
    }
    return {};
}

/// The activation a wire word names, or nullopt for a word this build does
/// not know.
///
/// @since 5.0
[[nodiscard]] constexpr std::optional<KeyActivation> keyActivationFromToken(std::string_view token) noexcept
{
    for (const auto activation : {KeyActivation::Included, KeyActivation::NotAvailable}) {
        if (token == keyActivationToken(activation)) {
            return activation;
        }
    }
    return std::nullopt;
}

/// What a notice tells the holder. A notice asks for nothing and returns no
/// secret; the holder confirms it or it closes on its own. A CLOSED
/// vocabulary: a prompter answers an unknown kind with `error`.
///
/// APPEND new values, never insert.
///
/// @since 5.0
enum class NoticeKind : std::uint8_t {
    /// The PIN is blocked.
    PinBlocked,
    /// The card wants the PIN changed before it is used.
    PinNeedsChange,
    /// The PIN is still the transport PIN the card was issued with.
    PinTransport,
    /// The key is not active.
    KeyNotActive,
};

/// The wire word of @p kind.
///
/// @since 5.0
[[nodiscard]] constexpr std::string_view noticeKindToken(NoticeKind kind) noexcept
{
    switch (kind) {
    case NoticeKind::PinBlocked:
        return "pin_blocked";
    case NoticeKind::PinNeedsChange:
        return "pin_needs_change";
    case NoticeKind::PinTransport:
        return "pin_transport";
    case NoticeKind::KeyNotActive:
        return "key_not_active";
    }
    return {};
}

/// The notice kind a wire word names, or nullopt for a word this build does
/// not know.
///
/// @since 5.0
[[nodiscard]] constexpr std::optional<NoticeKind> noticeKindFromToken(std::string_view token) noexcept
{
    for (const auto kind :
         {NoticeKind::PinBlocked, NoticeKind::PinNeedsChange, NoticeKind::PinTransport, NoticeKind::KeyNotActive}) {
        if (token == noticeKindToken(kind)) {
            return kind;
        }
    }
    return std::nullopt;
}

/// The largest secret an agent accepts back from a prompter. Far above any
/// real PIN, CAN or MRZ, and small enough that a hostile prompter cannot make
/// the agent allocate without bound. Every host's reader enforces it.
///
/// @since 5.0
inline constexpr std::size_t kMaxSecretBytes = 8 * 1024;

/// What a prompter answers a secret request with. A CLOSED vocabulary: a word
/// this build does not know is read as `Error`, never as success.
///
/// APPEND new values, never insert: the integers are compiled into every
/// consumer of this header.
///
/// @since 5.0
enum class PromptReplyStatus : std::uint8_t {
    /// The holder entered the secret and confirmed it.
    Ok,
    /// The holder dismissed the window.
    Cancelled,
    /// The prompter failed.
    Error,
    /// The prompter refused the caller: it is not the agent. The agent never
    /// legitimately receives this; it is part of the vocabulary because the
    /// prompter sends it.
    Unauthorized,
    /// The window closed itself because the holder's entry time ran out.
    /// Distinct from Cancelled deliberately: telling someone they cancelled
    /// what the clock took from them is the confusion this word removes.
    Timeout,
    /// `Ok`, but the holder switched a CAN request to the MRZ form the request
    /// offered, so the secret is an MRZ. Meaningful only to a caller that made
    /// that offer; any other caller must treat it as an error.
    OkMrz,
    /// `Ok` to a change form that allowed the new PIN to stay unentered, and
    /// the holder kept the current one: the first secret is there, the second
    /// is empty by choice. Meaningful only to a caller that allowed it; any
    /// other caller must treat it as an error. An empty second secret under
    /// plain `Ok` is never this answer.
    OkNoNew,
};

/// The wire word of @p status.
///
/// @since 5.0
[[nodiscard]] constexpr std::string_view replyStatusToken(PromptReplyStatus status) noexcept
{
    switch (status) {
    case PromptReplyStatus::Ok:
        return "ok";
    case PromptReplyStatus::Cancelled:
        return "cancelled";
    case PromptReplyStatus::Error:
        return "error";
    case PromptReplyStatus::Unauthorized:
        return "unauthorized";
    case PromptReplyStatus::Timeout:
        return "timeout";
    case PromptReplyStatus::OkMrz:
        return "ok_mrz";
    case PromptReplyStatus::OkNoNew:
        return "ok_no_new";
    }
    return "error";
}

/// The status a wire word names, or nullopt for a word this build does not
/// know -- which a host reads as `Error`.
///
/// @since 5.0
[[nodiscard]] constexpr std::optional<PromptReplyStatus> replyStatusFromToken(std::string_view token) noexcept
{
    for (const auto status : {PromptReplyStatus::Ok, PromptReplyStatus::Cancelled, PromptReplyStatus::Error,
                              PromptReplyStatus::Unauthorized, PromptReplyStatus::Timeout, PromptReplyStatus::OkMrz,
                              PromptReplyStatus::OkNoNew}) {
        if (token == replyStatusToken(status)) {
            return status;
        }
    }
    return std::nullopt;
}

} // namespace LibreSCRS::PrompterWire
