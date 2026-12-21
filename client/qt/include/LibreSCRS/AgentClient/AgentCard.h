// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/AgentClient/AgentOperation.h>
#include <LibreSCRS/AgentClient/Export.h>
#include <LibreSCRS/AgentClient/FdHandle.h>
#include <LibreSCRS/AgentClient/SignOptions.h>

#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariantMap>

#include <memory>
#include <vector>

/// @file
/// @brief Typed live proxy for one agent-exported card, minting
///        `AgentOperation` objects for its asynchronous methods.

namespace LibreSCRS::AgentClient {

class AgentClient;
struct OperationRequest;

/// @brief Live proxy for one card the agent exports. Tracks the card's
///        capability set / pre-read-auth requirement / owning reader live;
///        the operation-minting methods start an agent operation and return
///        an `AgentOperation` bound to the matching typed result. Every
///        returned operation is non-null and parented to this card; a call
///        the agent refuses at entry (e.g. a missing capability) returns an
///        operation that finishes immediately with the mapped
///        `callError()` / `errorCode()`.
class LIBRESCRS_AGENTCLIENT_EXPORT AgentCard : public QObject
{
    Q_OBJECT
public:
    ~AgentCard() override;

    AgentCard(const AgentCard&) = delete;
    AgentCard& operator=(const AgentCard&) = delete;

    /// @brief Opaque card id — a cross-wire token; compare and pass back
    ///        as-is, never parse.
    [[nodiscard]] QString id() const;
    /// @brief Opaque id of the reader holding this card.
    [[nodiscard]] QString readerId() const;
    /// @brief The card's capability tokens (see AgentCapabilities.h for the
    ///        vocabulary and the `capabilityBits()` bridge to the pure
    ///        `uiStateFor()` / `resolveCardState()` resolvers).
    [[nodiscard]] QStringList capabilities() const;
    /// @brief The verbatim pre-read-auth wire token ("None" / "Can" /
    ///        "Mrz"), forwarded as-is for consumers that re-emit it;
    ///        decode via `preReadAuthFromToken()` (AgentCapabilities.h).
    [[nodiscard]] QString preReadAuth() const;
    /// @brief The card's type identifier — the SAME string GUI plugin
    ///        dispatch keys on (`CardData::cardType`). Empty until known: a
    ///        multi-candidate card stays empty until a read resolves it
    ///        authoritatively (see `cardTypeChanged()`); an unambiguous
    ///        single-candidate card may already carry it at insertion.
    [[nodiscard]] QString cardType() const;
    /// @brief The card's full ATR as uppercase hex, no separators. Known
    ///        from insertion onward; never changes for the card's lifetime.
    ///        Empty only against an agent predating this surface.
    [[nodiscard]] QString atrHex() const;
    /// @brief Whether the agent is still recognising the card (its
    ///        `Resolution` is "resolving"). While it is, `capabilities()` is
    ///        empty, `preReadAuth()` and `cardType()` are empty, none of them
    ///        means anything yet, and every operation is refused at entry. Do
    ///        not judge the card until this is false; `resolutionEnded()`
    ///        reports the moment. False against an agent predating the
    ///        property, which publishes a card only once it is resolved.
    /// @since 5.0
    [[nodiscard]] bool isResolving() const;

    /// @brief Start an identity read (typed result: `identityResult()`).
    [[nodiscard]] AgentOperation* readIdentity();
    /// @brief Start a photo fetch (typed result: `takePhotos()`). Gates on
    ///        the IdentityData capability agent-side.
    [[nodiscard]] AgentOperation* getPhoto();
    /// @brief Start a certificate read (typed result: `certificatesResult()`).
    [[nodiscard]] AgentOperation* readCertificates();
    /// @brief Best-effort background pre-read of this card's certificates, so
    ///        a later `readCertificates()` — possibly issued by a different
    ///        component of the same desktop session — finds the agent's cache
    ///        already warm instead of paying a cold card read.
    ///
    ///        Returns immediately and NEVER blocks, whatever state the agent
    ///        is in. That is the difference from `readCertificates()`, which
    ///        must wait long enough to hand back the operation it minted: a
    ///        warm has no operation to hand back, so it does not wait at all
    ///        and a slow or wedged agent cannot stall the calling thread.
    ///
    ///        Deliberately returns `void` and mints NOTHING: there is no
    ///        operation to observe, connect to, poll or cancel, and none is
    ///        parented to this card. Nothing reports whether it worked, and
    ///        that is the contract, not a limitation — every failure
    ///        (unreachable agent, a card without certificates, an entry
    ///        refusal) is silently dropped, and the only consequence is that
    ///        the next real read pays the cold cost it would have paid anyway.
    ///        Never call it expecting a result; call `readCertificates()`.
    ///
    ///        A warm issued while one is still in flight for this card is a
    ///        no-op, so a consumer may call it freely on every plausible
    ///        trigger without stacking entry calls or holding a handle to
    ///        debounce with.
    ///
    /// @note On a transport whose wire cannot express a fire-and-forget
    ///       method entry without stranding agent-side state, this is a
    ///       documented no-op — the next read is simply cold. Consumers need
    ///       no transport-conditional code: correctness never depends on a
    ///       warm having happened.
    void warmCertificates();
    /// @brief Start a lightweight token-info read (typed result: the SAME
    ///        `identityResult()` accessor `readIdentity()` uses — a single
    ///        "token" group with `label`/`serial_number`/`manufacturer`
    ///        fields; a plugin that does not support token info answers a
    ///        present-but-empty group, a SUCCESS, never an error). Gated on
    ///        the PKI capability agent-side, and locally (transport-neutral,
    ///        never reaching the wire) on the agent's `"token-info"` feature
    ///        token: an old agent predating this surface refuses entry with
    ///        `ErrorCode::CapabilityMissing`, identically on both transports.
    [[nodiscard]] AgentOperation* readTokenInfo();
    /// @brief Start signing @p document with the key behind @p certId (typed
    ///        results: `takeSignedArtifact()` + `signMeta()`). @p options
    ///        selects format/level/packaging; the enum vocabulary is encoded
    ///        to the wire internally.
    [[nodiscard]] AgentOperation* sign(const QString& certId, FdHandle document, const SignOptions& options);
    /// @brief Start signing EACH of @p docs with the key behind @p certId,
    ///        under ONE consent + credential prompt for the whole batch
    ///        (typed result: `takeBatchResults()`); a wrong/blocked
    ///        credential halts the remaining documents rather than
    ///        re-prompting per file. @p options selects format/level/
    ///        packaging shared by every document in the batch, exactly like
    ///        `sign()`'s own @p options.
    ///
    ///        Entry gates (transport-neutral, never reaching the wire):
    ///          - @p docs.size() outside [`kMinBatchDocuments`,
    ///            `kMaxBatchDocuments`] (SignOptions.h) refuses with
    ///            `CallError::InvalidArguments`;
    ///          - the agent's `"batch-sign"` feature token absent refuses
    ///            with `ErrorCode::CapabilityMissing`, identically to
    ///            `readTokenInfo()`'s gate;
    ///          - @p options carrying `tsaUrl`/`visualSignature` without the
    ///            matching `"tsa-url"`/`"visual-sign"` token refuses the
    ///            SAME way `sign()`'s own gate does.
    [[nodiscard]] AgentOperation* signBatch(const QString& certId, std::vector<BatchDocument> docs,
                                            const SignOptions& options);
    /// @brief Start a credential listing (typed result: `credentialsResult()`).
    [[nodiscard]] AgentOperation* listCredentials();
    /// @brief Start a PIN mutation on the credential @p pinId (from the most
    ///        recent listing of this card); typed result: `pinResult()`.
    ///
    ///        @p options carries the wire's only structural mutation option,
    ///        `activateKey` (see `ManagePinOptions`'s doc comment for the
    ///        closed vocabulary and why it has no `extra` pass-through). It
    ///        is sent ONLY alongside `PinVerb::ActivatePin` and only when it
    ///        names a key; every other verb sends no options at all,
    ///        regardless of @p options' value.
    [[nodiscard]] AgentOperation* managePin(const QString& pinId, PinVerb verb, const ManagePinOptions& options = {});
    /// @brief Start activating the signing key @p keyIdentity
    ///        (`KeyInfo::keyIdentity`, 32 bytes) with the PIN that protects
    ///        it (typed result: `pinResult()`). A key the card's last listing
    ///        does not offer, or one the agent cannot activate, is still a
    ///        valid call: its outcome is `CredentialOutcome::Unsupported`,
    ///        reached without a prompt.
    [[nodiscard]] AgentOperation* activateSigningKey(const QByteArray& keyIdentity);

Q_SIGNALS:
    /// @brief A tracked card property changed (capabilities, pre-read auth,
    ///        owning reader, resolution).
    void changed();
    /// @brief `cardType()` specifically flipped (typically empty -> known,
    ///        once a read resolves it authoritatively). Fired IN ADDITION to
    ///        `changed()`, never instead of it, so an existing generic
    ///        consumer keeps working unmodified.
    void cardTypeChanged();
    /// @brief The agent has finished recognising the card: `isResolving()`
    ///        went from true to false, and the card's capabilities, pre-read
    ///        auth and type are now its own. Fired once per card, IN ADDITION
    ///        to `changed()` when a live update carried it -- and also when a
    ///        re-read of the card (its first read after subscribing, or a
    ///        `AgentClient::refreshDiscovery()`) is what found it, so an end
    ///        sent before the subscription is not lost. A first read that
    ///        fails is asked again up to three times, with a growing wait;
    ///        past that the end waits for the card's next change or a
    ///        `refreshDiscovery()`. `AgentClient` forwards it as
    ///        `AgentClient::cardChanged()` for the card.
    /// @since 5.0
    void resolutionEnded();

private:
    friend class AgentClient; // constructs/primes registry entries

    AgentCard(TransportSeam* transport, const QString& id, QObject* parent);

    /// @brief Seed properties from a discovery snapshot map. Emits no
    ///        `changed()`, but does emit `resolutionEnded()` when the snapshot
    ///        ends resolution. The FIRST prime that leaves the card resolving
    ///        also sends one asynchronous property read: the agent publishes
    ///        before this proxy subscribes, so the PropertiesChanged that ends
    ///        resolution can precede the subscription.
    void primeFrom(const QVariantMap& card1Props);

    /// @brief The one shared minting path behind every operation method: a
    ///        refused entry never returns nullptr — it mints an operation
    ///        that terminalizes with the mapped failure.
    [[nodiscard]] AgentOperation* startOperation(OperationRequest request);

    struct LIBRESCRS_AGENTCLIENT_NO_EXPORT Private;
    std::unique_ptr<Private> d;
};

} // namespace LibreSCRS::AgentClient
