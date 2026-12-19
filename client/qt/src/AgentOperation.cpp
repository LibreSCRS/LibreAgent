// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <LibreSCRS/AgentClient/AgentOperation.h>
#include <LibreSCRS/AgentClient/ClientTimeouts.h>

#include "TransportSeam.h"

#include <QTimer>
#include <QLoggingCategory>
#include <QMetaObject>

namespace LibreSCRS::AgentClient {

namespace {
Q_LOGGING_CATEGORY(lcAgentOp, "librescrs.agentclient.operation")

// Wire tolerance policy (see ClientCodec.h's file comment for the full
// table): OperationPhase/OperationStatus are wire-frozen append-only, so the
// codec/D-Bus layer carries a value this build does not name through RAW
// rather than rejecting the frame. AgentOperation is the STATEFUL layer that
// decides what such a value means — these two helpers are its enumerator
// membership tests, deliberately written as an exhaustive switch (no
// `default:`) so a future named enumerator appended upstream without
// updating this file trips a `-Wswitch` build warning instead of silently
// falling through as "known".
[[nodiscard]] bool isKnownPhase(OperationPhase phase) noexcept
{
    switch (phase) {
    case OperationPhase::Created:
    case OperationPhase::Connecting:
    case OperationPhase::AwaitingConsent:
    case OperationPhase::Authenticating:
    case OperationPhase::Reading:
    case OperationPhase::Signing:
    case OperationPhase::Timestamping:
    case OperationPhase::Done:
    case OperationPhase::Queued:
        return true;
    }
    return false;
}

[[nodiscard]] bool isKnownStatus(OperationStatus status) noexcept
{
    switch (status) {
    case OperationStatus::Ok:
    case OperationStatus::Cancelled:
    case OperationStatus::Error:
        return true;
    }
    return false;
}

} // namespace

struct AgentOperation::Private final : public OperationListener, public TransportSeam::DerListener
{
    /// The seam kind behind a transport-backed operation. Never called for
    /// CertificateDer (a client-driven fetch with no seam operation object).
    [[nodiscard]] static OperationKind seamKindFor(Kind kind)
    {
        switch (kind) {
        case Kind::Identity:
            return OperationKind::Identity;
        case Kind::Photo:
            return OperationKind::Photo;
        case Kind::Certificates:
            return OperationKind::Certificates;
        case Kind::Sign:
            return OperationKind::Sign;
        case Kind::Credentials:
            return OperationKind::Credentials;
        case Kind::BatchSign:
            return OperationKind::BatchSign;
        case Kind::CertificateDer:
            break;
        }
        Q_ASSERT(false);
        return OperationKind::Identity; // unreachable for a valid transport-backed kind
    }

    AgentOperation* q;
    TransportSeam* transport = nullptr; // null for local (entry-refused) operations
    QString operationId;                // empty for local operations
    Kind kind;

    bool finishedEmitted = false;
    bool resultSeen = false;
    // True only while the ctor's lost-Finished recovery (or an entry-refusal
    // terminalization) runs — BEFORE the minting call returns the operation
    // and the consumer connects. In that window the terminal `finished` emit
    // must be QUEUED (a synchronous Q_EMIT would be lost). On every other
    // path (the live terminal signal, the death-sweep terminate()) the
    // consumer is already subscribed AND — for the death-sweep — the
    // operation is deleted synchronously right after, so the emit MUST be
    // synchronous or it is never delivered.
    bool inCtorRecovery = false;
    OperationStatus status = OperationStatus::Error;
    ErrorCode errorCode = ErrorCode::None;
    CallError callError = CallError::None;
    std::optional<SyncError> syncError;
    QString messageKey;
    QString messageFallback;

    OperationPhase phase = OperationPhase::Created;

    QList<FieldGroup> identityResult;
    QList<CertificateInfo> certificatesResult;
    QList<KeyInfo> keysResult;
    std::vector<PhotoItem> photos;
    FdHandle signedArtifact;
    QVariantMap signMeta;
    std::vector<BatchSignRow> batchRows;
    PinResult pinResult;
    CredentialList credentialsResult;
    QByteArray der;
    quint64 derToken = 0; // nonzero while a DER fetch is in flight

    Private(AgentOperation* owner, Kind operationKind) : q(owner), kind(operationKind)
    {
        stallTimer.setSingleShot(true);
        QObject::connect(&stallTimer, &QTimer::timeout, q, [this]() { q->giveUpStalled(); });
    }

    // ---- stall bound ----------------------------------------------------------
    QTimer stallTimer;
    int stallBudgetMs = kLongOperationTimeoutMs;

    /// The one arming rule: the clock stops while a person is at the prompt or
    /// the operation waits in the agent's queue behind another one on the same
    /// reader; any other phase (re)starts it, so every report from the agent is a
    /// heartbeat. An agent that reports nothing leaves the clock running.
    void armForPhase(OperationPhase current)
    {
        const bool clockStopped = current == OperationPhase::AwaitingConsent ||
                                  current == OperationPhase::Authenticating || current == OperationPhase::Queued;
        if (finishedEmitted || stallBudgetMs <= 0 || clockStopped) {
            stallTimer.stop();
            return;
        }
        stallTimer.start(stallBudgetMs);
    }

    // ---- OperationListener --------------------------------------------------

    void onPhaseChanged(OperationPhase newPhase) override
    {
        // Wire tolerance: a future agent may report a phase this build does
        // not name yet (OperationPhase is wire-frozen append-only). The
        // signal is still emitted either way, but the held/public phase never
        // regresses to an unrecognised value — it holds the last known-good
        // phase until (if ever) a recognised one arrives. The signal's own
        // `phase` argument is the held value too, so a slot never sees a phase
        // regress.
        if (isKnownPhase(newPhase)) {
            phase = newPhase;
        }
        armForPhase(phase);
        Q_EMIT q->phaseChanged(phase);
    }

    void onFinished(OperationStatus terminalStatus, ErrorCode code, const QString& msgKey,
                    const QString& msgFallback) override
    {
        q->finalizeTerminal(terminalStatus, code, msgKey, msgFallback);
    }

    void onGroupReady(const FieldGroup& group) override
    {
        // Purely a live forward -- no accumulation, no storage. See
        // AgentOperation::identityResult()'s doc comment: the eventual
        // onResult/finished pair is the one and only authoritative source
        // for the getter; this signal is a progressive hint a consumer may
        // ignore entirely with no loss.
        Q_EMIT q->groupReady(group);
    }

    void onResult(OperationPayload payload) override
    {
        // A live typed-Result delivery, only ever dispatched by the event loop
        // (never synchronously in the ctor — the ctor's recovery uses the
        // fetch pull below), so the payload is simply retained for the getters.
        // If this fires AFTER finalizeTerminal() already gave up and surfaced
        // a loud CommunicationError (resultSeen was false and the recovery
        // pull found nothing yet), it still overwrites the result getters
        // here — a raced live Result landing after its own terminal. The
        // lifted KDE client has the identical wrinkle; preserved deliberately
        // for parity rather than papered over.
        storePayload(std::move(payload));
        resultSeen = true;
    }

    // ---- DerListener --------------------------------------------------------

    void onCertificateDer(quint64 token, DerOutcome outcome) override
    {
        if (token != derToken) {
            return;
        }
        derToken = 0;
        if (outcome.error.isError()) {
            // The public-data route: no seam operation object was ever minted,
            // so this is the ONLY place a named error from a DER fetch can
            // reach the caller — it never passes through failEntry.
            q->emitFinishedOnce(OperationStatus::Error, outcome.error.errorCode, outcome.error.callError,
                                outcome.error.syncError, QString(), outcome.error.message);
            return;
        }
        der = std::move(outcome.der);
        resultSeen = true;
        q->emitFinishedOnce(OperationStatus::Ok, ErrorCode::None, CallError::None, std::nullopt, QString(), QString());
    }

    // ---- payload handling ---------------------------------------------------

    void storePayload(OperationPayload&& payload)
    {
        switch (payload.kind) {
        case OperationKind::Identity:
            identityResult = std::move(payload.identity);
            break;
        case OperationKind::Certificates:
            certificatesResult = std::move(payload.certificates);
            keysResult = std::move(payload.keys);
            break;
        case OperationKind::Photo:
            photos = std::move(payload.photos);
            break;
        case OperationKind::Sign:
            signedArtifact = std::move(payload.signedArtifact);
            signMeta = std::move(payload.signMeta);
            break;
        case OperationKind::Credentials:
            pinResult = std::move(payload.pinResult);
            credentialsResult = std::move(payload.credentials);
            break;
        case OperationKind::BatchSign:
            batchRows = std::move(payload.batchRows);
            break;
        }
    }

    /// Late-subscriber recovery: one typed pull that re-serves the retained
    /// payload when the one-shot Result signal was lost/raced. Returns true
    /// when a usable payload was recovered. The per-kind emptiness policy is
    /// the lifted one: an empty inline payload (identity/certificates/photo)
    /// or an invalid signed-artifact fd is indistinguishable from a genuinely
    /// missing result, so it does NOT count as recovered — the caller falls
    /// through to the loud CommunicationError. A credentials reply counts by
    /// PRESENCE (an empty records list is a legitimate mutation result).
    [[nodiscard]] bool recoverResult()
    {
        std::optional<OperationPayload> payload = transport->fetchOperationResult(operationId, seamKindFor(kind));
        if (!payload) {
            return false;
        }
        switch (payload->kind) {
        case OperationKind::Identity:
            if (payload->identity.isEmpty()) {
                return false;
            }
            break;
        case OperationKind::Certificates:
            if (payload->certificates.isEmpty()) {
                return false;
            }
            break;
        case OperationKind::Photo:
            if (payload->photos.empty()) {
                return false;
            }
            break;
        case OperationKind::Sign:
            if (!payload->signedArtifact.valid()) {
                return false;
            }
            break;
        case OperationKind::Credentials:
            break; // reply presence is the signal — parse regardless
        case OperationKind::BatchSign:
            if (payload->batchRows.empty()) {
                // Mirrors the agent's own SignBatch1.Result contract: the
                // Result signal (and this pull's equivalent) is never emitted
                // for an operation that attempted zero documents (Cancelled
                // before the first document). An empty vector is therefore
                // indistinguishable from "genuinely missing" and does NOT
                // count as recovered, exactly like Photo/Identity/
                // Certificates' own empty-payload rule above.
                return false;
            }
            break;
        }
        storePayload(std::move(*payload));
        resultSeen = true;
        return true;
    }
};

AgentOperation::AgentOperation(TransportSeam* transport, const QString& operationId, Kind kind, QObject* parent)
    : QObject(parent), d(std::make_unique<Private>(this, kind))
{
    d->transport = transport;
    d->operationId = operationId;

    // Subscriptions are installed BEFORE any recovery read so a result firing
    // between construction and the recovery probe is never missed (the lifted
    // connect-terminal-before-typed-result ordering lives in the transport).
    transport->subscribeOperation(operationId, Private::seamKindFor(kind), d.get());

    // Guard the recovery window: any terminal emit it triggers is queued so a
    // consumer connecting right after this ctor returns still receives it.
    d->inCtorRecovery = true;
    recoverIfAlreadyFinished();
    d->inCtorRecovery = false;
    d->armForPhase(d->phase);
}

AgentOperation::AgentOperation(Kind kind, QObject* parent) : QObject(parent), d(std::make_unique<Private>(this, kind))
{}

AgentOperation::~AgentOperation()
{
    if (d->transport != nullptr && !d->operationId.isEmpty()) {
        d->transport->unsubscribeOperation(d->operationId, d.get());
    }
    if (d->transport != nullptr && d->derToken != 0) {
        d->transport->cancelCertificateDer(d->derToken, d.get());
    }
}

void AgentOperation::setStallBudget(int milliseconds)
{
    d->stallBudgetMs = milliseconds;
    if (d->stallTimer.isActive() || milliseconds <= 0) {
        d->armForPhase(d->phase);
    }
}

void AgentOperation::giveUpStalled()
{
    // The agent went quiet while it was supposed to be working: a lost
    // terminal signal, or an agent that holds its name and answers nothing.
    // Tell it to stop, then finish here -- a cancel the agent never hears is
    // still a finished operation for the consumer.
    if (d->finishedEmitted) {
        return;
    }
    cancel();
    if (d->transport != nullptr && d->derToken != 0) {
        d->transport->cancelCertificateDer(d->derToken, d.get());
        d->derToken = 0;
    }
    emitFinishedOnce(OperationStatus::Error, ErrorCode::None, CallError::Timeout, std::nullopt, QString(),
                     QStringLiteral("The card agent stopped reporting progress."));
}

void AgentOperation::cancel()
{
    if (d->transport != nullptr && !d->operationId.isEmpty()) {
        d->transport->cancelOperation(d->operationId);
    }
}

bool AgentOperation::isFinished() const
{
    return d->finishedEmitted;
}

OperationStatus AgentOperation::status() const
{
    return d->status;
}

ErrorCode AgentOperation::errorCode() const
{
    return d->errorCode;
}

CallError AgentOperation::callError() const
{
    return d->callError;
}

std::optional<SyncError> AgentOperation::syncError() const
{
    return d->syncError;
}

QString AgentOperation::messageKey() const
{
    return d->messageKey;
}

QString AgentOperation::messageFallback() const
{
    return d->messageFallback;
}

QList<FieldGroup> AgentOperation::identityResult() const
{
    return d->identityResult;
}

QList<CertificateInfo> AgentOperation::certificatesResult() const
{
    return d->certificatesResult;
}

QList<KeyInfo> AgentOperation::keysResult() const
{
    return d->keysResult;
}

std::vector<PhotoItem> AgentOperation::takePhotos()
{
    return std::move(d->photos);
}

FdHandle AgentOperation::takeSignedArtifact()
{
    return std::move(d->signedArtifact);
}

QVariantMap AgentOperation::signMeta() const
{
    return d->signMeta;
}

std::vector<BatchSignRow> AgentOperation::takeBatchResults()
{
    return std::move(d->batchRows);
}

PinResult AgentOperation::pinResult() const
{
    return d->pinResult;
}

CredentialList AgentOperation::credentialsResult() const
{
    return d->credentialsResult;
}

QByteArray AgentOperation::certificateDerResult() const
{
    return d->der;
}

void AgentOperation::terminate(OperationStatus terminalStatus, ErrorCode code, CallError call, const QString& msgKey,
                               const QString& msgFallback)
{
    // Pure local terminalization — no transport call (the peer is gone).
    // emitFinishedOnce is idempotent, so a racing real terminal that already
    // fired wins and this is a no-op. No named wire error: the death sweeps are
    // a client-side observation about the peer, never something the peer said.
    emitFinishedOnce(terminalStatus, code, call, std::nullopt, msgKey, msgFallback);
}

void AgentOperation::failEntry(const SeamError& error)
{
    // The minting call returns this operation to a consumer that has not
    // connected yet: queue the terminal emit exactly like the ctor recovery
    // window does. This is the route for every method-entry refusal, so it
    // carries the classified name straight through.
    d->inCtorRecovery = true;
    emitFinishedOnce(OperationStatus::Error, error.errorCode, error.callError, error.syncError, QString(),
                     error.message);
    d->inCtorRecovery = false;
}

void AgentOperation::startCertificateDer(TransportSeam* transport, const QString& readerId, const QString& certId)
{
    d->transport = transport;
    d->derToken = transport->requestCertificateDer(readerId, certId, d.get());
    d->armForPhase(d->phase);
}

void AgentOperation::finalizeTerminal(OperationStatus terminalStatus, ErrorCode code, const QString& msgKey,
                                      const QString& msgFallback)
{
    // Wire tolerance: an OperationStatus value this build does not recognise
    // (a future agent's terminal outcome, wire-frozen append-only, or a
    // stale wedged-properties read) is treated as Error — normalized HERE,
    // once, before either branch below runs, so it can never be mistaken for
    // the Ok-recovery path, never surfaces as an unnamed enumerator via the
    // public status() getter, and the credentials branch's "recover
    // regardless of Ok vs Error" comment still holds for it.
    if (!isKnownStatus(terminalStatus)) {
        terminalStatus = OperationStatus::Error;
    }
    // The credentials result diverges from the other typed results. Its Result
    // fires for EVERY completed attempt — the payload carries the per-attempt
    // outcome, so a soft-fail (invalidPin / blocked) legitimately finishes
    // Error WITH a result. Recover whenever we have not yet seen it,
    // REGARDLESS of Ok vs Error — placed BEFORE the generic `Ok` block so
    // non-Ok credentials terminals are recovered too. A non-Ok outcome is NOT
    // rewritten into a CommunicationError merely because status != Ok: the
    // loud fallback fires ONLY when there is genuinely no recoverable payload
    // (for BOTH Ok and Error). On a recovered/seen payload we emit the REAL
    // terminal (status, code).
    if (!d->resultSeen && d->kind == Kind::Credentials) {
        if (!d->recoverResult()) {
            qCWarning(lcAgentOp) << "credentials op" << d->operationId
                                 << "finished but its result was not delivered and the recovery pull returned "
                                    "nothing (lost/late signal, grace window elapsed, or an agent without the "
                                    "recovery method); surfacing as a communication error";
            emitFinishedOnce(OperationStatus::Error, ErrorCode::CommunicationError, CallError::None, std::nullopt,
                             msgKey, msgFallback);
            return;
        }
        emitFinishedOnce(terminalStatus, code, CallError::None, std::nullopt, msgKey, msgFallback);
        return;
    }
    if (terminalStatus == OperationStatus::Ok && !d->resultSeen) {
        // The typed result signal is a one-shot: if we finished Ok but never
        // saw it (subscribed late — a hot card session finishes faster than
        // our subscriptions install, or the signal was otherwise lost), every
        // typed interface offers a recovery pull that re-serves the retained
        // payload while the operation survives the agent's cleanup-grace
        // window. Try it before surfacing a communication error. Version-skew
        // safe: an agent WITHOUT the pull answers with an error reply, which
        // leaves the result unseen and drops us into the loud fallback below.
        if (!d->recoverResult()) {
            // The pull yielded nothing (no result / grace window elapsed / an
            // agent without it). Don't claim Ok with an empty payload the
            // caller cannot distinguish from a genuinely empty read. Fail
            // loudly so the caller can retry / report a communication fault.
            qCWarning(lcAgentOp) << "operation" << d->operationId
                                 << "finished Ok but its typed result was not delivered and the recovery pull "
                                    "returned no result (lost/late signal, grace window elapsed, or an agent "
                                    "without it); surfacing as a communication error";
            emitFinishedOnce(OperationStatus::Error, ErrorCode::CommunicationError, CallError::None, std::nullopt,
                             msgKey, msgFallback);
            return;
        }
    }
    emitFinishedOnce(terminalStatus, code, CallError::None, std::nullopt, msgKey, msgFallback);
}

void AgentOperation::emitFinishedOnce(OperationStatus terminalStatus, ErrorCode code, CallError call,
                                      std::optional<SyncError> sync, const QString& msgKey, const QString& msgFallback)
{
    if (d->finishedEmitted) {
        return;
    }
    // Set the polled terminal state SYNCHRONOUSLY: isFinished()/status()/
    // errorCode()/callError()/syncError() (+ the result members, already set by
    // onResult / the recovery pull) must be true the instant this returns, so
    // the ctor's synchronous recovery still reports a terminal operation.
    d->finishedEmitted = true;
    d->stallTimer.stop();
    d->status = terminalStatus;
    d->errorCode = code;
    d->callError = call;
    d->syncError = sync;
    d->messageKey = msgKey;
    d->messageFallback = msgFallback;

    // Defer the signal to a queued event-loop turn ONLY inside the ctor's
    // recovery / entry-refusal window (before the consumer connects — a
    // synchronous emit would be lost). On the live terminal path the consumer
    // is already subscribed; on the terminate() death-sweep the operation is
    // deleted synchronously right after, so the emit MUST be synchronous
    // there or it is never delivered (a queued event on a deleted QObject is
    // dropped).
    if (d->inCtorRecovery) {
        QMetaObject::invokeMethod(this, [this]() { Q_EMIT finished(); }, Qt::QueuedConnection);
    } else {
        Q_EMIT finished();
    }
}

void AgentOperation::applyRecoveredPhase(OperationPhase recovered)
{
    d->phase = recovered;
    d->armForPhase(recovered);
    // Publish on the next turn of the loop: a consumer connects after the
    // constructor returns. Skip it if a live phase has since replaced this one or
    // the operation has finished, so a slot never sees an older phase after a
    // newer one, nor any phase after `finished`.
    QMetaObject::invokeMethod(
        this,
        [this, recovered]() {
            if (!d->finishedEmitted && d->phase == recovered) {
                Q_EMIT phaseChanged(recovered);
            }
        },
        Qt::QueuedConnection);
}

void AgentOperation::recoverIfAlreadyFinished()
{
    // Read the terminal triple. If the operation already finished before our
    // subscriptions installed, synthesize the missed terminal + recover the
    // typed payload. One bounded pull — never an uncapped wait.
    const std::optional<TerminalSnapshot> snapshot = d->transport->fetchOperationState(d->operationId);
    if (!snapshot) {
        return; // the read failed — the live signal drives us
    }
    if (!snapshot->completed) {
        // Still running. A phase reported before our subscription existed was
        // missed; take it from the read.
        if (snapshot->phase && isKnownPhase(*snapshot->phase) && *snapshot->phase != d->phase) {
            applyRecoveredPhase(*snapshot->phase);
        }
        return;
    }
    // The terminal triple carries no message; clients map errorCode().
    finalizeTerminal(snapshot->status, snapshot->errorCode, QString(), QString());
}

} // namespace LibreSCRS::AgentClient
