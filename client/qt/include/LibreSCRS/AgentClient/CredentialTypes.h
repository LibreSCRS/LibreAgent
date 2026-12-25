// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/AgentClient/Export.h>

#include <QByteArray>
#include <QList>
#include <QString>
#include <QVariantMap>

#include <optional>

/// @file
/// @brief Client-side mirror of the frozen agent credential-management wire
///        vocabulary (the ListCredentials record set and the uniform ManagePin
///        mutation result — see `cred-record` / `cred-result` in
///        wire/librescrs-agent.cddl and the Credentials1 /
///        Operation.Credentials1 D-Bus contracts, which carry the same
///        snake_case key spellings). Pure Qt value types; no middleware, no
///        transport types, no secrets.

namespace LibreSCRS::AgentClient {

/// @brief What a credential secures (wire `kind`: "user" / "sign" / "puk" / "can").
enum class CredentialKind {
    User,    ///< Card-holder/global PIN gating identity or general operations.
    Sign,    ///< Signing-key PIN, distinct from the user PIN on cards that separate them.
    Puk,     ///< PUK — recovery secret for a blocked PIN.
    Can,     ///< Card Access Number — pre-read PACE unlock, not a holder-chosen secret.
    Unknown, ///< An unrecognised wire `kind` token (forward-compat).
};

/// @brief Lifecycle state of a credential (wire `state`: "transport" /
///        "operational" / "needsChange" / "blocked").
enum class CredentialState {
    Unknown,     ///< An unrecognised wire `state` token (forward-compat).
    Transport,   ///< Factory/issuance default secret, not yet activated by the holder.
    Operational, ///< Holder-set secret, normal operating state.
    NeedsChange, ///< Usable but the issuer/agent flags it for a mandatory change.
    Blocked,     ///< Retry counter exhausted; needs `RecoveryPath` before further use.
};

/// @brief Where the recovery secret/process for a blocked credential lives
///        (wire `recovery`: "holderViaPuk" / "issuerProcess" / "none").
enum class RecoveryPath {
    Unknown,       ///< An unrecognised wire token.
    HolderViaPuk,  ///< The holder can self-recover with the card's PUK via `managePin(Unblock)`.
    IssuerProcess, ///< Recovery requires an out-of-band issuer process; this library cannot perform it.
    None,          ///< No recovery path exists.
};

/// @brief Per-attempt outcome of a `managePin()` / `activateSigningKey()`
///        mutation (wire `outcome`).
enum class CredentialOutcome {
    Unspecified,         ///< No outcome reported (e.g. a recovered/synthesized terminal).
    Ok,                  ///< The mutation succeeded.
    UserCancelled,       ///< The holder cancelled a prompt mid-attempt.
    MissingFields,       ///< The request omitted a field the verb requires.
    InvalidPin,          ///< The supplied secret was wrong.
    Blocked,             ///< The credential is blocked; the attempt did not proceed.
    PluginError,         ///< The card plugin reported an internal failure.
    Unsupported,         ///< The card/plugin does not support this verb.
    KeyActivationFailed, ///< The associated signing-key activation step failed.
    CardRemoved,         ///< The card was removed mid-attempt.
    /// The credential window closed before anything was entered. Nothing was
    /// presented to the card, so no retry counter moved.
    EntryExpired,
};

/// @brief One ListCredentials record (one wire record-map entry). Optional
///        ints/strings are absent when the wire omits the key (never a
///        sentinel); bools default false.
struct LIBRESCRS_AGENTCLIENT_EXPORT CredentialRecord
{
    QString id;                                       ///< Opaque credential id — pass back as-is to `managePin()`.
    QString label;                                    ///< Agent-authored display label.
    CredentialKind kind = CredentialKind::Unknown;    ///< What this credential secures.
    CredentialState state = CredentialState::Unknown; ///< Current lifecycle state.
    std::optional<int> retriesLeft;  ///< Remaining verify attempts before blocking, if the card reports it.
    std::optional<int> retriesMax;   ///< Verify-attempt ceiling, if the card reports it.
    std::optional<int> usesLeft;     ///< Remaining uses for a use-limited credential (e.g. a PUK), if applicable.
    std::optional<int> usesMax;      ///< Use ceiling for a use-limited credential, if applicable.
    std::optional<int> unblocksLeft; ///< Remaining unblock attempts, if the card reports it.
    bool canChange = false;          ///< Whether `managePin(Change)` is available for this credential.
    /// Whether `managePin(Unblock)` can be taken now: the credential is
    /// blocked, and the one that unblocks it is listed and still usable. That a
    /// way exists at all is what `recovery` says.
    bool unblockable = false;
    /// Whether `managePin(ActivatePin)` applies to this credential: the agent
    /// can activate the PIN and at least one key it protects is on offer.
    bool activatable = false;
    RecoveryPath recovery = RecoveryPath::Unknown; ///< Where the recovery secret/process lives.
    /// The keys this PIN guards, by identity (`KeyInfo::keyIdentity`, 32
    /// bytes each): keys of the certificate read's `keysResult()`. A key's own
    /// activation state is on its `KeyInfo`.
    QList<QByteArray> protects;
    /// The `id` of the credential that unblocks this one; present if and only
    /// if `unblockable`.
    std::optional<QString> unblockedBy;
    std::optional<QString>
        blockedGuidanceKey; ///< i18n key for holder guidance when blocked, if the agent supplies one.
    std::optional<QString> blockedGuidanceFallback; ///< English fallback for `blockedGuidanceKey`.
    QVariantMap extra;                              ///< Forward-compatible pass-through, as on every result struct.

    /// @brief Parse one wire record-map entry (snake_case keys, e.g.
    ///        "retries_left") into a `CredentialRecord`. Keys not consumed by
    ///        a named field land in `extra`.
    [[nodiscard]] static CredentialRecord fromVariantMap(const QVariantMap& m);
};
/// @brief The `listCredentials()` result: one `CredentialRecord` per
///        credential the card reports.
using CredentialList = QList<CredentialRecord>;

/// @brief The uniform mutation result of a `managePin()` / `activateSigningKey()`
///        attempt. Unlike the Ok-only read results, this is delivered for
///        EVERY completed attempt — including the soft-fail outcomes
///        (`InvalidPin` / `Blocked`) that finish `OperationStatus::Error` —
///        so `outcome` is meaningful even when the operation's status is
///        Error.
struct LIBRESCRS_AGENTCLIENT_EXPORT PinResult
{
    CredentialOutcome outcome = CredentialOutcome::Unspecified; ///< What happened.
    std::optional<int> retriesLeft; ///< Remaining verify attempts after this attempt, if the card reports it.
    bool blocked = false;           ///< Whether the credential is now blocked as a result of this attempt.
    /// The credential's state once the attempt is over, when the agent knows
    /// it; absent otherwise (never `Unknown` as a stand-in for "not said").
    std::optional<CredentialState> pinStateAfter;
    QVariantMap extra; ///< Forward-compatible pass-through, as on every result struct.

    /// @brief Parse one wire mutation-result map (snake_case keys, e.g.
    ///        "retries_left") into a `PinResult`. Keys not consumed by a
    ///        named field land in `extra`.
    [[nodiscard]] static PinResult fromVariantMap(const QVariantMap& m);
};

} // namespace LibreSCRS::AgentClient
