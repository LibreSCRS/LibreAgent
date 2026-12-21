// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "FakeAgent.h"

#include "dbus/Marshal.h" // demarshalVariantMap: compiled into the archive, not part of the installed headers

#include <LibreSCRS/AgentClient/ConfigKeys.h> // the Config1 key vocabulary
#include "ConfigKeyHelpers.h"                 // which keys are settable + the canonical source-row shapes

#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QMetaMethod>
#include <QDBusUnixFileDescriptor>
#include <QThread>
#include <QTimer>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <utility>

namespace LibreSCRS::AgentClient::Fakes {

namespace {
constexpr const char* kOperationIface = "org.librescrs.Agent.Operation1";
constexpr const char* kSignIface = "org.librescrs.Agent.Operation.Sign1";
constexpr const char* kSignBatchIface = "org.librescrs.Agent.Operation.SignBatch1";
constexpr const char* kIdentityIface = "org.librescrs.Agent.Operation.Identity1";
constexpr const char* kCertificatesIface = "org.librescrs.Agent.Operation.Certificates1";
constexpr const char* kPhotoIface = "org.librescrs.Agent.Operation.Photo1";

void ensureMetatypes()
{
    static bool done = false;
    if (done) {
        return;
    }
    // Every wire-shape mirror (Identity/Cert/Photo/CredentialRecords/
    // AgentInterfaceProps) the client itself registers — the fake speaks the
    // SAME registered types, so its hand-built signals demarshal exactly like
    // a real agent's.
    LibreSCRS::AgentClient::ensureDBusMetatypes();
    qDBusRegisterMetaType<FakeInterfaceProps>();
    qDBusRegisterMetaType<FakeManagedObjects>();
    done = true;
}

// Build a sealed memfd with the given content; returns an owned fd.
int makeSealedArtifact(const QByteArray& content)
{
    int fd = memfd_create("fake-artifact", MFD_ALLOW_SEALING);
    if (fd < 0) {
        return -1;
    }
    if (!content.isEmpty()) {
        ssize_t w = ::write(fd, content.constData(), static_cast<size_t>(content.size()));
        (void)w;
    }
    ::lseek(fd, 0, SEEK_SET);
    return fd;
}
} // namespace

// --- Operation1 adaptor ----------------------------------------------------
class FakeOperationAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.librescrs.Agent.Operation1")
    Q_PROPERTY(uint Phase READ phase)
    Q_PROPERTY(bool Completed READ completed)
    Q_PROPERTY(uint Status READ status)
    Q_PROPERTY(uint ErrorCode READ errorCode)
public:
    explicit FakeOperationAdaptor(FakeOperation* op) : QDBusAbstractAdaptor(op), m_op(op) {}

    [[nodiscard]] uint phase() const
    {
        // The client's GetAll reads this property: a scripted replay of groups goes
        // out from here, ahead of the reply to that very call.
        m_op->emitGroupsOnStateRead();
        return m_op->m_completed ? 7u : m_op->m_initialPhase;
    }
    [[nodiscard]] bool completed() const
    {
        return m_op->m_completed;
    }
    [[nodiscard]] uint status() const
    {
        return m_op->m_finalStatus;
    }
    [[nodiscard]] uint errorCode() const
    {
        return m_op->m_finalErrorCode;
    }

public Q_SLOTS:
    void Cancel()
    {
        // Record the cancel on the minting agent — the observable seam for
        // "an abandoned op was cancelled agent-side" (ops are parented to it).
        if (auto* agent = qobject_cast<FakeAgent*>(m_op->parent())) {
            agent->noteOperationCancelled();
        }
        m_op->m_finalStatus = 1u; // Cancelled
        m_op->fire();
    }

Q_SIGNALS:
    void Finished(uint status, uint errorCode, const QString& msgKey, const QString& msgFallback);

private:
    FakeOperation* m_op;
};

// --- Sign1 adaptor ---------------------------------------------------------
class FakeSignAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.librescrs.Agent.Operation.Sign1")
public:
    explicit FakeSignAdaptor(FakeOperation* op) : QDBusAbstractAdaptor(op), m_op(op) {}

public Q_SLOTS:
    // GetResult()->(h signedArtifact, a{sv} meta). The first out-arg is the
    // function return value (the fd), the second a trailing reference param —
    // matching the XML's (signedArtifact, meta) ordering.
    QDBusUnixFileDescriptor GetResult(QVariantMap& meta)
    {
        if (!m_op->m_completed || m_op->m_finalStatus != 0u || m_op->m_keptArtifactFd < 0) {
            // Frozen Sign1 contract: NoResult is a D-Bus error, not a null fd —
            // returning an invalid `h` would be unmarshalable and hang the peer.
            m_op->replyNoResult();
            meta = QVariantMap{};
            return QDBusUnixFileDescriptor();
        }
        meta = m_op->effectiveSignMeta();
        return QDBusUnixFileDescriptor(m_op->m_keptArtifactFd);
    }

Q_SIGNALS:
    void Result(const QDBusUnixFileDescriptor& signedArtifact, const QVariantMap& meta);

private:
    FakeOperation* m_op;
};

// --- SignBatch1 adaptor -----------------------------------------------------
class FakeSignBatchAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.librescrs.Agent.Operation.SignBatch1")
public:
    explicit FakeSignBatchAdaptor(FakeOperation* op) : QDBusAbstractAdaptor(op), m_op(op) {}

public Q_SLOTS:
    // GetResult()->a(sha{sv}u): re-serve the retained rows (the late-
    // subscriber recovery pull), re-sealing every row fresh from the kept
    // fds. NoResult is a D-Bus error, mirroring the frozen contract +
    // FakeSignAdaptor.
    LibreSCRS::AgentClient::SignBatchRowsWire GetResult()
    {
        if (!m_op->m_resultRetained) {
            m_op->replyNoResult();
            return {};
        }
        return m_op->buildBatchRows();
    }

Q_SIGNALS:
    void Result(const LibreSCRS::AgentClient::SignBatchRowsWire& rows);

private:
    FakeOperation* m_op;
};

// --- Identity1 adaptor -----------------------------------------------------
class FakeIdentityAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.librescrs.Agent.Operation.Identity1")
public:
    explicit FakeIdentityAdaptor(FakeOperation* op) : QDBusAbstractAdaptor(op), m_op(op) {}

public Q_SLOTS:
    // GetResult()->a{sa{s(sssv)}}: re-serve the retained identity field map (the
    // late-subscriber recovery pull). NoResult is a D-Bus error, not an empty
    // map, mirroring the frozen contract + FakeSignAdaptor.
    LibreSCRS::AgentClient::IdentityFieldsWire GetResult()
    {
        if (!m_op->m_resultRetained) {
            m_op->replyNoResult();
            return {};
        }
        return m_op->buildIdentityFields();
    }

Q_SIGNALS:
    void Result(const LibreSCRS::AgentClient::IdentityFieldsWire& fields);
    // Progressive per-group delivery, strictly ahead of Result above.
    void Group(const QString& groupKey, const LibreSCRS::AgentClient::IdentityFieldGroupWire& fields);

private:
    FakeOperation* m_op;
};

// --- Photo1 adaptor --------------------------------------------------------
// Emits the real wire shape a{sh} (group:field -> sealed memfd) so the client's
// PhotoMapWire demarshaller (the production code under test) parses it exactly
// as it would a real agent's sealed-memfd payload.
class FakePhotoAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.librescrs.Agent.Operation.Photo1")
public:
    explicit FakePhotoAdaptor(FakeOperation* op) : QDBusAbstractAdaptor(op), m_op(op) {}

public Q_SLOTS:
    // GetResult()->a{sh}: re-serve the retained photo(s) as FRESH sealed-memfd
    // dups (the agent retains raw bytes it re-seals per call). NoResult is a
    // D-Bus error, mirroring the frozen contract + FakeSignAdaptor.
    LibreSCRS::AgentClient::PhotoMapWire GetResult()
    {
        if (!m_op->m_resultRetained) {
            m_op->replyNoResult();
            return {};
        }
        m_op->retainPhotoFd(); // idempotent — ensure the sealed source fd exists
        LibreSCRS::AgentClient::PhotoMapWire photos;
        if (m_op->m_keptPhotoFd >= 0) {
            const int dup = ::dup(m_op->m_keptPhotoFd);
            photos.insert(QStringLiteral("personal:photo"), QDBusUnixFileDescriptor(dup));
            if (dup >= 0) {
                ::close(dup);
            }
        }
        return photos;
    }

Q_SIGNALS:
    void Result(const LibreSCRS::AgentClient::PhotoMapWire& photos);

private:
    FakeOperation* m_op;
};

// --- Certificates1 adaptor -------------------------------------------------
// Emits the real wire shape (a(sba{sa{s(ssv)}}uasasubaysubsay), aa{sv}); the marshaller below
// builds it from the scripted FakeCertList so the client's CertInfoWire
// demarshaller (the production code under test) parses it exactly as it would
// a real agent's payload — subject/cn drives the chooser label.
class FakeCertificatesAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.librescrs.Agent.Operation.Certificates1")
public:
    explicit FakeCertificatesAdaptor(FakeOperation* op) : QDBusAbstractAdaptor(op), m_op(op) {}

public Q_SLOTS:
    // GetResult()->(certificates, keys): re-serve the retained certificate
    // list and key records (the late-subscriber recovery pull). The key
    // records are the trailing reference out-arg, as Credentials1's records
    // are. NoResult is a D-Bus error, mirroring the frozen contract +
    // FakeSignAdaptor.
    LibreSCRS::AgentClient::CertListWire GetResult(LibreSCRS::AgentClient::KeyRecordsWire& keys)
    {
        if (!m_op->m_resultRetained) {
            m_op->replyNoResult();
            keys = {};
            return {};
        }
        keys = m_op->m_keyRecords;
        return m_op->buildCertificateList();
    }

Q_SIGNALS:
    void Result(const LibreSCRS::AgentClient::CertListWire& certificates,
                const LibreSCRS::AgentClient::KeyRecordsWire& keys);

private:
    FakeOperation* m_op;
};

// --- Operation.Credentials1 adaptor ----------------------------------------
// Emits the real wire shape (a{sv} result, aa{sv} records) so the client's
// two-arg onCredentialsResult slot + fetchOperationResult's Credentials pull
// (the production code under test) parse it exactly as they would a real
// agent's payload. Unlike the Ok-only Sign/Identity/Certificates/Photo
// results, the credentials Result fires for EVERY completed attempt (Ok AND
// the soft-fail invalidPin/blocked outcomes that finish Error).
class FakeCredentialsAdaptor : public QDBusAbstractAdaptor
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.librescrs.Agent.Operation.Credentials1")
public:
    explicit FakeCredentialsAdaptor(FakeOperation* op) : QDBusAbstractAdaptor(op), m_op(op) {}

public Q_SLOTS:
    // GetResult()->(a{sv} result, aa{sv} records): re-serve the retained payload
    // (the late-subscriber recovery pull). The first out-arg is the function
    // return value (result), the second a trailing reference param (records) —
    // matching the XML's (result, records) ordering + FakeSignAdaptor. NoResult
    // is a D-Bus error, not an empty map, mirroring the frozen contract.
    QVariantMap GetResult(LibreSCRS::AgentClient::CredentialRecordsWire& records)
    {
        if (!m_op->m_resultRetained) {
            m_op->replyNoResult();
            records = {};
            return {};
        }
        records = m_op->m_credRecords;
        return m_op->m_credResult;
    }

Q_SIGNALS:
    void Result(const QVariantMap& result, const LibreSCRS::AgentClient::CredentialRecordsWire& records);

private:
    FakeOperation* m_op;
};

// --- FakeOperation ---------------------------------------------------------
FakeOperation::FakeOperation(QObject* parent, QDBusConnection connection, QString path, Kind kind, int delayMs,
                             uint finalStatus, uint finalErrorCode, bool suppressResult, FakeCertList certScript,
                             bool rawCertResult, QByteArray photoBytes, bool photoEmptyMap, bool announceConsentPhase,
                             bool lostSignalRecoverable, QVariantMap credResult,
                             LibreSCRS::AgentClient::CredentialRecordsWire credRecords, QByteArray signArtifactBytes,
                             QVariantMap signMeta, bool tokenInfoEmpty, QList<FakeIdentityGroup> identityGroupScript,
                             QStringList batchDisplayNames, int batchHaltAtIndex, uint batchHaltErrorCode,
                             bool marksListingCurrent)
    : QObject(parent), m_connection(connection), m_path(std::move(path)), m_kind(kind), m_delayMs(delayMs),
      m_finalStatus(finalStatus), m_finalErrorCode(finalErrorCode), m_suppressResult(suppressResult),
      m_marksListingCurrent(marksListingCurrent), m_lostSignalRecoverable(lostSignalRecoverable),
      m_certScript(std::move(certScript)), m_rawCertResult(rawCertResult), m_photoBytes(std::move(photoBytes)),
      m_photoEmptyMap(photoEmptyMap), m_announceConsentPhase(announceConsentPhase), m_credResult(std::move(credResult)),
      m_credRecords(std::move(credRecords)), m_signArtifactBytes(std::move(signArtifactBytes)),
      m_signMeta(std::move(signMeta)), m_tokenInfoEmpty(tokenInfoEmpty),
      m_identityGroupScript(std::move(identityGroupScript)), m_batchDisplayNames(std::move(batchDisplayNames)),
      m_batchHaltAtIndex(batchHaltAtIndex), m_batchHaltErrorCode(batchHaltErrorCode)
{
    m_opAdaptor = std::make_unique<FakeOperationAdaptor>(this);
    if (m_kind == Kind::Sign) {
        m_resultAdaptor.reset(new FakeSignAdaptor(this));
    } else if (m_kind == Kind::BatchSign) {
        m_resultAdaptor.reset(new FakeSignBatchAdaptor(this));
    } else if (m_kind == Kind::Certificates) {
        m_resultAdaptor.reset(new FakeCertificatesAdaptor(this));
    } else if (m_kind == Kind::Photo) {
        m_resultAdaptor.reset(new FakePhotoAdaptor(this));
    } else if (m_kind == Kind::Credentials) {
        m_resultAdaptor.reset(new FakeCredentialsAdaptor(this));
    } else {
        m_resultAdaptor.reset(new FakeIdentityAdaptor(this));
    }
    m_connection.registerObject(m_path, this);
}

FakeOperation::~FakeOperation()
{
    if (m_keptArtifactFd >= 0) {
        ::close(m_keptArtifactFd);
    }
    if (m_keptPhotoFd >= 0) {
        ::close(m_keptPhotoFd);
    }
    for (int fd : m_keptBatchFds) {
        if (fd >= 0) {
            ::close(fd);
        }
    }
}

QString FakeOperation::path() const
{
    return m_path;
}

void FakeOperation::replyNoResult()
{
    setDelayedReply(true); // discard the adaptor's (null-fd) return value
    QDBusContext::connection().send(message().createErrorReply(QStringLiteral("org.librescrs.Agent.Error.NoResult"),
                                                               QStringLiteral("grace window elapsed / not Ok")));
}

void FakeOperation::emitGroupsOnStateRead()
{
    if (!m_groupsOnStateRead || m_groupsSentOnStateRead || m_kind != Kind::Identity) {
        return;
    }
    m_groupsSentOnStateRead = true;
    for (const FakeIdentityGroup& g : m_identityGroupScript) {
        Q_EMIT static_cast<FakeIdentityAdaptor*>(m_resultAdaptor.get())->Group(g.key, g.fields);
    }
}

void FakeOperation::start()
{
    // Announce AwaitingConsent AFTER a short delay so the signal lands once the
    // client has subscribed to this op's PropertiesChanged (the client only
    // connects after Card1.<Method> returns this op's path). 50 ms comfortably
    // clears the local-bus AddMatch latency and stays well under any test's
    // injected op-stall timeout.
    if (m_announceConsentPhase) {
        QTimer::singleShot(50, this, [this]() { emitPhase(2u /* OperationPhase::AwaitingConsent */); });
    }
    if (m_held) {
        return;
    }
    if (m_delayMs <= 0) {
        fire();
    } else {
        QTimer::singleShot(m_delayMs, this, [this]() { fire(); });
    }
}

void FakeOperation::release()
{
    if (!m_held) {
        return;
    }
    m_held = false;
    fire();
}

void FakeOperation::emitPhase(uint phase)
{
    QDBusMessage sig = QDBusMessage::createSignal(m_path, QStringLiteral("org.freedesktop.DBus.Properties"),
                                                  QStringLiteral("PropertiesChanged"));
    QVariantMap changed;
    changed.insert(QStringLiteral("Phase"), phase);
    sig << QStringLiteral("org.librescrs.Agent.Operation1") << changed << QStringList{};
    m_connection.send(sig);
}

void FakeOperation::fire()
{
    if (m_completed) {
        return;
    }

    // An Ok op RETAINS its payload (so GetResult can re-serve it, mirroring the
    // agent's recovery store published on emitResult) and normally EMITS the
    // typed Result BEFORE Finished (strict ordering). Two loss modes:
    //   * suppressResult      — no retain, no signal, GetResult -> NoResult
    //                           (the "GetResult also unavailable" negative case).
    //   * lostSignalRecoverable — RETAIN but do NOT signal: the deterministic
    //                           lost-signal race the client recovers via GetResult.
    if (m_kind == Kind::Credentials) {
        // The Credentials Result fires for EVERY completed attempt — Ok AND the
        // soft-fail invalidPin/blocked outcomes that finish Error — because the
        // a{sv} payload carries the per-attempt outcome, unlike the Ok-only
        // Sign/Identity/Certificates/Photo results. Retain it for GetResult
        // unless total loss (suppressResult -> NoResult); emit the live signal
        // unless the deterministic lost-signal race (lostSignalRecoverable:
        // retain but do NOT signal).
        const bool credRetained = !m_suppressResult;
        const bool credEmitSignal = credRetained && !m_lostSignalRecoverable;
        if (credRetained) {
            m_resultRetained = true; // GetResult now serves (retained payload)
            if (credEmitSignal) {
                Q_EMIT static_cast<FakeCredentialsAdaptor*>(m_resultAdaptor.get())->Result(m_credResult, m_credRecords);
            }
        }
    } else if (m_kind == Kind::BatchSign) {
        // Mirrors the real agent's Operation.SignBatch1.Result contract: the
        // Result fires whenever at least one document was attempted --
        // reached here, that is ALWAYS true (an operation is only minted
        // with a non-empty document list) -- regardless of the aggregate
        // Finished status (a fully-independently-failed or fully-halted
        // batch still delivers its per-row detail). suppressResult models
        // the SAME "GetResult also unavailable" negative case every other
        // kind's gate does.
        const bool batchRetained = !m_suppressResult;
        const bool batchEmitSignal = batchRetained && !m_lostSignalRecoverable;
        if (batchRetained) {
            retainBatchFds(); // idempotent -- seals every row so GetResult can re-serve them
            m_resultRetained = true;
            if (batchEmitSignal) {
                Q_EMIT static_cast<FakeSignBatchAdaptor*>(m_resultAdaptor.get())->Result(buildBatchRows());
            }
        }
    } else {
        const bool okResult = (m_finalStatus == 0u && !m_suppressResult);
        const bool emitSignal = okResult && !m_lostSignalRecoverable;
        if (okResult) {
            m_resultRetained = true; // GetResult now serves (retained payload)
            if (m_kind == Kind::Sign) {
                m_keptArtifactFd = makeSealedArtifact(m_signArtifactBytes);
                if (emitSignal) {
                    const QVariantMap meta = effectiveSignMeta();
                    int dup = m_keptArtifactFd >= 0 ? ::dup(m_keptArtifactFd) : -1;
                    Q_EMIT static_cast<FakeSignAdaptor*>(m_resultAdaptor.get())
                        ->Result(QDBusUnixFileDescriptor(dup), meta);
                    if (dup >= 0) {
                        ::close(dup);
                    }
                }
            } else if (m_kind == Kind::Certificates) {
                if (emitSignal) {
                    if (m_rawCertResult) {
                        emitRawCertResult();
                    } else {
                        Q_EMIT static_cast<FakeCertificatesAdaptor*>(m_resultAdaptor.get())
                            ->Result(buildCertificateList(), m_keyRecords);
                    }
                }
            } else if (m_kind == Kind::Photo) {
                retainPhotoFd(); // seal the bytes so GetResult can re-dup, signal or not
                if (emitSignal) {
                    emitPhotoResult();
                }
            } else {
                // Identity/TokenInfo: a{sa{s(sssv)}} via the typed adaptor
                // signal (auto-relayed using the registered metatype).
                // Progressive delivery (Kind::Identity only): stream every
                // scripted group, in order, strictly before the Result signal
                // below.
                if (m_kind == Kind::Identity && !m_groupsOnStateRead) {
                    for (int i = 0; i < m_identityGroupScript.size(); ++i) {
                        const FakeIdentityGroup& g = m_identityGroupScript.at(i);
                        Q_EMIT static_cast<FakeIdentityAdaptor*>(m_resultAdaptor.get())->Group(g.key, g.fields);
                    }
                }
                if (emitSignal) {
                    Q_EMIT static_cast<FakeIdentityAdaptor*>(m_resultAdaptor.get())->Result(buildIdentityFields());
                }
            }
        }
    }

    m_completed = true;

    // A completed ListCredentials is what makes ids resolvable — and only a
    // successful one: the real agent caches nothing on an error or cancel.
    // Before Finished, so a client that retries a mutation from its finished
    // handler finds the listing current.
    if (m_marksListingCurrent && m_finalStatus == 0u) {
        if (auto* agent = qobject_cast<FakeAgent*>(parent())) {
            agent->noteListingIssued();
        }
    }

    // Finished.
    QString msgKey = m_finalStatus == 2u ? QStringLiteral("err.key") : QString();
    QString msgFallback = m_finalStatus == 2u ? QStringLiteral("agent fallback") : QString();
    Q_EMIT m_opAdaptor->Finished(m_finalStatus, m_finalErrorCode, msgKey, msgFallback);
}

void FakeOperation::emitRawCertResult()
{
    // Hand-build a(sba{sa{s(ssv)}}uasasubaysubsay) with raw beginStructure/beginMap calls
    // — deliberately NOT the client's operator<<, so operator>> is exercised
    // against a foreign-marshalled payload. Sent over the real bus so Qt's
    // marshaller produces a genuine demarshalable message (a standalone
    // QDBusArgument does not round-trip write->read).
    // One (fieldKey, labelKey, labelFallback, value) tuple within a group's
    // inner a{s(ssv)} map.
    struct FieldEntry
    {
        QString fieldKey;
        QString labelKey;
        QString labelFallback;
        QString value;
    };
    const auto writeField = [](QDBusArgument& a, const QString& labelKey, const QString& fallback,
                               const QString& value) {
        a.beginStructure();
        a << labelKey << fallback << QDBusVariant(value);
        a.endStructure();
    };
    // Writes ONE outer map entry for @p group holding ALL of @p fields as
    // separate inner map entries (e.g. "validity" carries BOTH notBefore AND
    // notAfter) — a single group name emitted as more than one outer entry
    // would be a duplicate wire key, which Qt's demarshaller resolves by
    // keeping only the LAST one it reads, silently dropping the others.
    // No-ops (never opens the entry) when @p fields is empty.
    const auto writeGroup = [&writeField](QDBusArgument& a, const QString& group, const QList<FieldEntry>& fields) {
        if (fields.isEmpty()) {
            return;
        }
        a.beginMapEntry();
        a << group;
        a.beginMap(QMetaType::fromType<QString>().id(), qMetaTypeId<LibreSCRS::AgentClient::CertFieldWire>());
        for (const FieldEntry& f : fields) {
            a.beginMapEntry();
            a << f.fieldKey;
            writeField(a, f.labelKey, f.labelFallback, f.value);
            a.endMapEntry();
        }
        a.endMap();
        a.endMapEntry();
    };

    QDBusArgument arg;
    arg.beginArray(qMetaTypeId<LibreSCRS::AgentClient::CertInfoWire>());
    for (const FakeCert& fc : m_certScript) {
        arg.beginStructure(); // ( s b a{sa{s(ssv)}} u as as u b ay s u b s ay )
        arg << fc.certId;
        arg << fc.signingCapable;

        // Collect every group into ONE ordered map before writing, so a group
        // the script and the derived cells BOTH name is emitted as a single
        // outer entry. Two outer entries under one key is a duplicate wire key,
        // and Qt's demarshaller silently keeps only the last of them.
        QMap<QString, QList<FieldEntry>> groups;
        for (auto g = fc.extraFields.constBegin(); g != fc.extraFields.constEnd(); ++g) {
            QList<FieldEntry> entries;
            entries.reserve(g->size());
            for (auto f = g->constBegin(); f != g->constEnd(); ++f) {
                entries.append({f.key(), f->labelKey, f->labelFallback, f->value});
            }
            groups.insert(g.key(), entries);
        }
        if (!fc.subjectCn.isEmpty()) {
            groups[QStringLiteral("subject")].append(FieldEntry{
                QStringLiteral("cn"), QStringLiteral("label_subject_cn"), QStringLiteral("Subject CN"), fc.subjectCn});
        }
        if (!fc.issuerCn.isEmpty()) {
            groups[QStringLiteral("issuer")].append(FieldEntry{QStringLiteral("cn"), QStringLiteral("label_issuer_cn"),
                                                               QStringLiteral("Issuer CN"), fc.issuerCn});
        }
        if (!fc.notBefore.isEmpty()) {
            groups[QStringLiteral("validity")].append(FieldEntry{QStringLiteral("notBefore"),
                                                                 QStringLiteral("label_not_before"),
                                                                 QStringLiteral("Not before"), fc.notBefore});
        }
        if (!fc.notAfter.isEmpty()) {
            groups[QStringLiteral("validity")].append(FieldEntry{QStringLiteral("notAfter"),
                                                                 QStringLiteral("label_not_after"),
                                                                 QStringLiteral("Not after"), fc.notAfter});
        }
        for (const QString& token : fc.securityStatus) {
            groups[QStringLiteral("security")].append(
                FieldEntry{token, QStringLiteral("cert.security.") + token, token, token});
        }

        arg.beginMap(QMetaType::fromType<QString>().id(), qMetaTypeId<LibreSCRS::AgentClient::CertFieldGroupWire>());
        for (auto g = groups.constBegin(); g != groups.constEnd(); ++g) {
            writeGroup(arg, g.key(), g.value());
        }
        arg.endMap();

        arg << fc.keyUsageBits;
        arg << fc.extendedKeyUsageOids;
        arg << fc.chainSubjectCns;
        arg << fc.trustStatus;
        arg << false; // alwaysAuthenticate
        arg << QByteArrayLiteral("\x01") << QStringLiteral("RSA") << uint{2048}
            << false;                        // keyId keyType keyBits canDerive
        arg << fc.pairing << fc.keyIdentity; // pairing keyIdentity
        arg.endStructure();
    }
    arg.endArray();

    QDBusMessage sig = QDBusMessage::createSignal(m_path, QStringLiteral("org.librescrs.Agent.Operation.Certificates1"),
                                                  QStringLiteral("Result"));
    sig << QVariant::fromValue(arg) << QVariant::fromValue(m_keyRecords);
    m_connection.send(sig);
}

LibreSCRS::AgentClient::IdentityFieldsWire FakeOperation::buildIdentityFields() const
{
    if (m_kind == Kind::TokenInfo) {
        // "token" group — label/serial_number/manufacturer, matching the
        // Card1.ReadTokenInfo wire result (rides the SAME Identity1 shape as
        // ReadIdentity; only the group content differs). m_tokenInfoEmpty
        // scripts the unsupported-plugin case: a present-but-EMPTY group,
        // a SUCCESS with zero fields, never an error. An empty inner group
        // is modeled as the group key being ABSENT from the outer map (the
        // real agent's own CardReadSnapshot -> wire mapping never inserts a
        // group whose fields ended up empty — see
        // Operation1Adaptor.cpp::buildIdentity1Wire), so the client's group
        // iteration sees zero groups either way.
        LibreSCRS::AgentClient::IdentityFieldsWire fields;
        if (!m_tokenInfoEmpty) {
            LibreSCRS::AgentClient::IdentityFieldGroupWire group;
            group.insert(QStringLiteral("label"),
                         LibreSCRS::AgentClient::IdentityFieldWire{QStringLiteral("field.label"),
                                                                   QStringLiteral("Label"), QStringLiteral("text"),
                                                                   QDBusVariant(QStringLiteral("Fake Token"))});
            group.insert(QStringLiteral("serial_number"),
                         LibreSCRS::AgentClient::IdentityFieldWire{
                             QStringLiteral("field.serial_number"), QStringLiteral("Serial Number"),
                             QStringLiteral("text"), QDBusVariant(QStringLiteral("0123456789"))});
            group.insert(QStringLiteral("manufacturer"),
                         LibreSCRS::AgentClient::IdentityFieldWire{
                             QStringLiteral("field.manufacturer"), QStringLiteral("Manufacturer"),
                             QStringLiteral("text"), QDBusVariant(QStringLiteral("LibreSCRS Fake"))});
            fields.insert(QStringLiteral("token"), group);
        }
        return fields;
    }
    // Progressive-streaming scripts (Kind::Identity only, m_identityGroupScript
    // non-empty): the Result/GetResult payload is the UNION of every scripted
    // group — the exact wire-level invariant this feature is built on ("final
    // result == union" of whatever streamed), so a test can assert the two
    // against each other without hand-duplicating the script.
    if (m_kind == Kind::Identity && !m_identityGroupScript.isEmpty()) {
        LibreSCRS::AgentClient::IdentityFieldsWire fields;
        for (const FakeIdentityGroup& g : m_identityGroupScript) {
            fields.insert(g.key, g.fields);
        }
        return fields;
    }
    // a{sa{s(sssv)}} with one group/one field — the deterministic payload the
    // Identity1.Result signal AND Identity1.GetResult both serve.
    LibreSCRS::AgentClient::IdentityFieldWire field{QStringLiteral("label_given_name"), QStringLiteral("Given name"),
                                                    QStringLiteral("text"), QDBusVariant(QStringLiteral("Ana"))};
    LibreSCRS::AgentClient::IdentityFieldGroupWire group;
    group.insert(QStringLiteral("given_name"), field);
    LibreSCRS::AgentClient::IdentityFieldsWire fields;
    fields.insert(QStringLiteral("personal"), group);
    return fields;
}

QVariantMap FakeOperation::effectiveSignMeta() const
{
    if (!m_signMeta.isEmpty()) {
        return m_signMeta;
    }
    QVariantMap meta;
    meta.insert(QStringLiteral("format"), QStringLiteral("pades"));
    meta.insert(QStringLiteral("level"), QStringLiteral("b-b"));
    meta.insert(QStringLiteral("tsaUsed"), false);
    meta.insert(QStringLiteral("chainComplete"), false);
    return meta;
}

LibreSCRS::AgentClient::CertListWire FakeOperation::buildCertificateList() const
{
    LibreSCRS::AgentClient::CertListWire certs;
    for (const FakeCert& fc : m_certScript) {
        LibreSCRS::AgentClient::CertInfoWire ci;
        ci.certId = fc.certId;
        ci.signingCapable = fc.signingCapable;
        ci.subjectCn = fc.subjectCn;
        ci.issuerCn = fc.issuerCn;
        ci.notBefore = fc.notBefore;
        ci.notAfter = fc.notAfter;
        ci.keyUsageBits = fc.keyUsageBits;
        ci.extendedKeyUsageOids = fc.extendedKeyUsageOids;
        ci.chainSubjectCns = fc.chainSubjectCns;
        ci.trustStatus = fc.trustStatus;
        ci.keyId = QByteArrayLiteral("\x01"); // never empty on the wire
        ci.keyType = QStringLiteral("RSA");
        ci.keyBits = 2048;
        ci.pairing = fc.pairing;
        ci.keyIdentity = fc.keyIdentity;
        ci.securityStatus = fc.securityStatus;
        // The scripted groups go in FIRST; operator<< then overlays the four
        // cells it derives from the typed members above, so a script that
        // named one of those cells never shadows the member it mirrors.
        for (auto g = fc.extraFields.constBegin(); g != fc.extraFields.constEnd(); ++g) {
            for (auto f = g->constBegin(); f != g->constEnd(); ++f) {
                ci.fields[g.key()][f.key()] =
                    LibreSCRS::AgentClient::CertFieldWire{f->labelKey, f->labelFallback, QDBusVariant(f->value)};
            }
        }
        certs.append(ci);
    }
    return certs;
}

void FakeOperation::retainPhotoFd()
{
    // Seal m_photoBytes into m_keptPhotoFd (shrink|grow|write) once, mirroring
    // the agent retaining raw bytes it re-seals per GetResult. Idempotent and
    // a no-op for the empty-map mode (no photo to retain).
    if (m_photoEmptyMap || m_keptPhotoFd >= 0) {
        return;
    }
    m_keptPhotoFd = memfd_create("fake-photo", MFD_ALLOW_SEALING);
    if (m_keptPhotoFd >= 0) {
        if (!m_photoBytes.isEmpty()) {
            ssize_t w = ::write(m_keptPhotoFd, m_photoBytes.constData(), static_cast<size_t>(m_photoBytes.size()));
            (void)w;
        }
        ::lseek(m_keptPhotoFd, 0, SEEK_SET);
        ::fcntl(m_keptPhotoFd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE);
    }
}

void FakeOperation::emitPhotoResult()
{
    // A genuinely EMPTY a{sh} (no entries): exercises the consumer's empty-MAP
    // guard (a card with no photo at all), distinct from the empty-FD guard (a
    // present-but-empty memfd entry) below.
    if (m_photoEmptyMap) {
        Q_EMIT static_cast<FakePhotoAdaptor*>(m_resultAdaptor.get())->Result(LibreSCRS::AgentClient::PhotoMapWire{});
        return;
    }
    // One-entry a{sh}: "personal:photo" -> a dup of the sealed source fd
    // (m_keptPhotoFd, sealed by retainPhotoFd on the retain path). The local
    // dup must outlive the send like the Sign artifact path (QDBusUnixFileDescriptor
    // dups on copy).
    retainPhotoFd();
    int dup = m_keptPhotoFd >= 0 ? ::dup(m_keptPhotoFd) : -1;
    LibreSCRS::AgentClient::PhotoMapWire photos;
    photos.insert(QStringLiteral("personal:photo"), QDBusUnixFileDescriptor(dup));
    Q_EMIT static_cast<FakePhotoAdaptor*>(m_resultAdaptor.get())->Result(photos);
    if (dup >= 0) {
        ::close(dup);
    }
}

void FakeOperation::retainBatchFds()
{
    // Idempotent, mirroring retainPhotoFd(): one sealed memfd per scripted
    // document, built ONCE regardless of how many times fire()/GetResult()
    // calls this. A row at or past m_batchHaltAtIndex seals ZERO bytes -- the
    // frozen failed-row convention (a real, sealed, empty descriptor, never
    // an invalid one).
    if (!m_keptBatchFds.empty() || m_batchDisplayNames.isEmpty()) {
        return;
    }
    m_keptBatchFds.reserve(static_cast<std::size_t>(m_batchDisplayNames.size()));
    for (int i = 0; i < m_batchDisplayNames.size(); ++i) {
        const bool halted = m_batchHaltAtIndex >= 0 && i >= m_batchHaltAtIndex;
        m_keptBatchFds.push_back(makeSealedArtifact(halted ? QByteArray() : m_signArtifactBytes));
    }
}

LibreSCRS::AgentClient::SignBatchRowsWire FakeOperation::buildBatchRows() const
{
    LibreSCRS::AgentClient::SignBatchRowsWire rows;
    rows.reserve(m_batchDisplayNames.size());
    for (int i = 0; i < m_batchDisplayNames.size(); ++i) {
        const bool halted = m_batchHaltAtIndex >= 0 && i >= m_batchHaltAtIndex;
        LibreSCRS::AgentClient::SignBatchRowWire row;
        row.displayName = m_batchDisplayNames.at(i);
        // QDBusUnixFileDescriptor's ctor dups internally (mirrors
        // FakeSignAdaptor::GetResult's simpler posture, not fire()'s
        // Sign-artifact belt-and-suspenders pre-dup): the kept fd stays open
        // and valid for a later call.
        const int keptFd =
            i < static_cast<int>(m_keptBatchFds.size()) ? m_keptBatchFds[static_cast<std::size_t>(i)] : -1;
        row.artifact = QDBusUnixFileDescriptor(keptFd);
        row.meta = halted ? QVariantMap{} : effectiveSignMeta();
        row.errorCode = halted ? m_batchHaltErrorCode : 0u;
        rows.push_back(std::move(row));
    }
    return rows;
}

// --- WedgedPropertiesAdaptor -----------------------------------------------
void WedgedPropertiesAdaptor::scriptGetAllReply(int delayMs, const QVariantMap& props)
{
    m_replyDelayMs = delayMs;
    m_scriptedProps = props;
}

int WedgedPropertiesAdaptor::getAllCallCount() const
{
    return m_getAllCalls;
}

QVariantMap WedgedPropertiesAdaptor::GetAll(const QString& /*iface*/)
{
    ++m_getAllCalls;
    // Default (unscripted): never answer — mark the call a delayed reply and
    // drop it on the floor. The client's capped GetAll must time out (a hung
    // agent), not wait out the multi-second default D-Bus timeout. When
    // scripted, answer after the scripted delay with the scripted a{sv} (a
    // SLOW agent, not a hung one) — the delayed reply is sent off a QTimer on
    // this (server) thread, so the client's loop never blocks. The
    // QDBusContext lives on the registered parent ContextObject, NOT on this
    // adaptor (an adaptor's own context is never populated for plain method
    // calls — same pattern as Pkcs11Adaptor/CardAdaptor). Either way the return
    // value below is discarded by setDelayedReply.
    auto* ctx = qobject_cast<ContextObject*>(parent());
    if (ctx != nullptr && ctx->calledFromDBus()) {
        ctx->setDelayedReply(true);
        if (m_replyDelayMs >= 0) {
            const QDBusMessage call = ctx->message();
            const QDBusConnection replyConnection = ctx->connection();
            const QVariantMap props = m_scriptedProps;
            QTimer::singleShot(m_replyDelayMs, this, [call, replyConnection, props]() {
                QDBusConnection conn(replyConnection);
                conn.send(call.createReply(QVariant::fromValue(props)));
            });
        }
    }
    return QVariantMap{};
}

// --- Pkcs11Adaptor ---------------------------------------------------------
Pkcs11Adaptor::Pkcs11Adaptor(QObject* parent, FakeAgent* agent) : QDBusAbstractAdaptor(parent), m_agent(agent) {}

QByteArray Pkcs11Adaptor::CertDer(const QDBusObjectPath& reader, const QString& certId)
{
    m_agent->captureCertDer(reader.path(), certId);
    if (m_agent->config().certDerKeyNotFound) {
        // Mirror the agent's public-data error vocabulary: an unknown certId is
        // …Error.KeyNotFound. The QDBusContext lives on the registered root
        // object (our parent ContextObject), not on the adaptor; setDelayedReply
        // there discards this return value.
        auto* ctx = qobject_cast<ContextObject*>(parent());
        if (ctx && ctx->calledFromDBus()) {
            ctx->setDelayedReply(true);
            ctx->connection().send(ctx->message().createErrorReply(
                QStringLiteral("org.librescrs.Agent.Error.KeyNotFound"), QStringLiteral("unknown certId")));
        }
        return {};
    }
    if (m_agent->config().certDerEmptyReply) {
        // A REPLY (not an error reply) with an empty argument list: the agent
        // answered, but with nothing this method's contract allows. Same
        // delayed-reply mechanism as above, so the normal QByteArray return
        // never reaches the bus and the client sees a genuinely argument-less
        // reply message.
        auto* ctx = qobject_cast<ContextObject*>(parent());
        if (ctx && ctx->calledFromDBus()) {
            ctx->setDelayedReply(true);
            ctx->connection().send(ctx->message().createReply());
        }
        return {};
    }
    return m_agent->config().certDerBytes;
}

// --- ObjectManagerAdaptor --------------------------------------------------
ObjectManagerAdaptor::ObjectManagerAdaptor(QObject* parent, FakeAgent* agent)
    : QDBusAbstractAdaptor(parent), m_agent(agent)
{}

FakeManagedObjects ObjectManagerAdaptor::GetManagedObjects()
{
    // Wedge: mark the call a delayed reply and never answer, so the client's
    // discovery call must time out on ITS side (the never-hang invariant) rather
    // than stall forever. The QDBusContext lives on the registered root object
    // (our parent ContextObject), not on this adaptor — mirrors WedgedPropertiesAdaptor.
    if (m_agent->config().wedgeGetManagedObjects) {
        auto* ctx = qobject_cast<ContextObject*>(parent());
        if (ctx != nullptr && ctx->calledFromDBus()) {
            ctx->setDelayedReply(true);
        }
        return FakeManagedObjects{}; // discarded by setDelayedReply
    }
    return m_agent->managedObjects();
}

// --- ManagerAdaptor ---------------------------------------------------------
ManagerAdaptor::ManagerAdaptor(QObject* parent, QString version, QStringList features, FakeAgent* agent)
    : QDBusAbstractAdaptor(parent), m_version(std::move(version)), m_features(std::move(features)), m_agent(agent)
{}
QString ManagerAdaptor::version() const
{
    return m_version;
}
QStringList ManagerAdaptor::features() const
{
    return m_features;
}

double ManagerAdaptor::LayoutVisualSignature(const QString& /*text*/, double /*x*/, double /*y*/, double /*width*/,
                                             double /*height*/, double& lineHeight, QStringList& lines, bool& clipped)
{
    ++m_layoutCalls;
    // Card-independent and scripted: the fake never actually lays out `text`
    // against the box (that's the agent-side LM call this scripts a stand-in
    // for), it just serves Config's fixed reply — the point of this fake is
    // exercising the WIRE round trip, not re-implementing LM.
    const FakeAgent::Config& config = m_agent->config();
    lineHeight = config.layoutLineHeight;
    lines = config.layoutLines;
    clipped = config.layoutClipped;
    return config.layoutFontSize;
}

QDBusUnixFileDescriptor ManagerAdaptor::GetAppearanceFont()
{
    ++m_appearanceFontCalls;
    // Fresh sealed memfd per call (mirrors the Photo adaptor's GetResult
    // re-seal-per-call posture above): the constructor dup's internally, so
    // the source fd must still be closed here.
    const int fd = makeSealedArtifact(m_agent->config().appearanceFontBytes);
    QDBusUnixFileDescriptor out(fd);
    if (fd >= 0) {
        ::close(fd);
    }
    return out;
}

// --- Config1Adaptor ---------------------------------------------------------

namespace {

/// A SetValue in-arg back into the canonical client-side shape this fake
/// stores and later re-serves through its typed properties — the inverse of
/// Config1Adaptor::tslSources() below, and the D-Bus twin of
/// the socket fake's own cborConfigValueToVariant. Storing the raw `v` payload
/// instead would keep an a(sbb) QDBusArgument in the map, which the
/// property getter cannot read back and no test could compare against.
///
/// Every structured key needs an arm here for the same reason the transport
/// does: without one the fake stringifies the value, and then the integration
/// suites measure the client against a fake that cannot round-trip what a real
/// agent round-trips.
QVariant configValueFromVariant(const QString& key, const QVariant& value)
{
    if (key == kConfigTslSources) {
        LibreSCRS::AgentClient::TslSourcesWire wire;
        if (value.metaType().id() == qMetaTypeId<QDBusArgument>()) {
            value.value<QDBusArgument>() >> wire;
        }
        QVariantList rows;
        rows.reserve(wire.size());
        for (const LibreSCRS::AgentClient::TslSourceWire& source : std::as_const(wire)) {
            rows.append(tslSourceRow(source.url, source.isLotl, source.eager));
        }
        return rows;
    }
    if (key == kConfigTsaUrls) {
        return value.toStringList();
    }
    // No CscaAnchorState arm, and none is missing: this function is reached
    // only from SetValue, which refuses every non-settable key before it gets
    // here. An arm for a key that cannot arrive would claim a path exists.
    return value.toString();
}

} // namespace

Config1Adaptor::Config1Adaptor(QObject* parent, FakeAgent* agent) : QDBusAbstractAdaptor(parent), m_agent(agent) {}

QString Config1Adaptor::defaultLevel() const
{
    return m_agent->configValue(QString(kConfigDefaultLevel)).toString();
}
QStringList Config1Adaptor::tsaUrls() const
{
    return m_agent->configValue(QString(kConfigTsaUrls)).toStringList();
}
QString Config1Adaptor::lastTsaUrl() const
{
    return m_agent->configValue(QString(kConfigLastTsaUrl)).toString();
}
LibreSCRS::AgentClient::TslSourcesWire Config1Adaptor::tslSources() const
{
    // The scripted rows are canonical three-entry lists (see
    // defaultAgentConfig); this is where the fake turns them back into the
    // property's real (sbb) wire struct, so the client demarshals from the
    // SAME shape a production agent serves.
    LibreSCRS::AgentClient::TslSourcesWire wire;
    const QVariantList rows = m_agent->configValue(QString(kConfigTslSources)).toList();
    wire.reserve(rows.size());
    for (const QVariant& row : rows) {
        const QVariantList cells = row.toList();
        if (cells.size() != 3) {
            continue;
        }
        wire.append(
            LibreSCRS::AgentClient::TslSourceWire{cells.at(0).toString(), cells.at(1).toBool(), cells.at(2).toBool()});
    }
    return wire;
}
QVariantMap Config1Adaptor::cscaAnchorState() const
{
    // Served straight from the scripted map: QtDBus marshals a QVariantMap as
    // the property's declared `a{sv}`, and the scripted members already carry
    // the interface's real types (quint32 counts, qint64 dates — see
    // defaultCscaAnchorState). A key the scenario REMOVED stays removed, which
    // is how an undated master list is scripted: `signedAt` has no zero
    // sentinel, so a fake that filled one in would hide the very distinction
    // the client's decode has to preserve.
    return m_agent->configValue(QString(kConfigCscaAnchorState)).toMap();
}
QString Config1Adaptor::tslCacheDir() const
{
    return m_agent->configValue(QString(kConfigTslCacheDir)).toString();
}
QString Config1Adaptor::defaultReason() const
{
    return m_agent->configValue(QString(kConfigDefaultReason)).toString();
}
QString Config1Adaptor::defaultLocation() const
{
    return m_agent->configValue(QString(kConfigDefaultLocation)).toString();
}

bool Config1Adaptor::refuse(const QString& shortName, const QString& message)
{
    auto* ctx = qobject_cast<ContextObject*>(parent());
    if (ctx == nullptr || !ctx->calledFromDBus()) {
        return false;
    }
    ctx->setDelayedReply(true);
    ctx->connection().send(
        ctx->message().createErrorReply(QLatin1String("org.librescrs.Agent.Error.") + shortName, message));
    return true;
}

void Config1Adaptor::SetValue(const QString& key, const QDBusVariant& value)
{
    if (!isKnownConfigKey(key)) {
        refuse(QStringLiteral("UnknownConfigKey"), QStringLiteral("no such config key: ") + key);
        return;
    }
    if (!isSettableConfigKey(key)) {
        refuse(QStringLiteral("ReadOnlyConfig"), QStringLiteral("config key is not settable over D-Bus: ") + key);
        return;
    }
    if (!m_agent->config().configMutationError.isEmpty()) {
        refuse(m_agent->config().configMutationError, QStringLiteral("scripted config refusal for ") + key);
        return;
    }
    m_agent->applyConfigValue(key, configValueFromVariant(key, value.variant()));
}

namespace {

/// Read a descriptor to EOF SEQUENTIALLY, from its CURRENT position — read(2),
/// never pread(2), and no rewind first.
///
/// Both are deliberate and neither is incidental. The real agent reads an
/// imported master list this way, and the received descriptor shares ONE open
/// file description with the client's, so this read is what advances the
/// CLIENT's file position — the only observable that tells "the client passed a
/// descriptor" from "the client passed a name it re-opened". readFdAll() in
/// MemfdSource.h (used for the sign-input capture) is pread-based and would
/// leave that offset exactly where it was, which is why this is not that.
QByteArray readFdSequential(int fd)
{
    QByteArray out;
    char buf[4096];
    ssize_t n = 0;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<qsizetype>(n));
    }
    return out;
}

} // namespace

QVariantMap Config1Adaptor::ImportCscaMasterList(const QDBusUnixFileDescriptor& masterList)
{
    m_agent->captureCscaImport(masterList.isValid() ? readFdSequential(masterList.fileDescriptor()) : QByteArray());
    // Stand in for the polkit prompt: the agent cannot answer until a person
    // has finished authorizing. See Config::cscaImportDelayMs.
    if (const int delayMs = m_agent->config().cscaImportDelayMs; delayMs > 0) {
        QThread::msleep(static_cast<unsigned long>(delayMs));
    }
    if (!m_agent->config().cscaImportError.isEmpty()) {
        refuse(m_agent->config().cscaImportError, QStringLiteral("scripted master-list refusal"));
        return {};
    }
    return m_agent->config().cscaAnchorState;
}

void Config1Adaptor::Reset(const QString& key)
{
    // Reset takes the FULL config-key set (unlike SetValue's settable-only
    // grammar on the socket wire), but honours the same mutability gate: a
    // file-only or agent-internal key is not a client's to restore either.
    if (!isKnownConfigKey(key)) {
        refuse(QStringLiteral("UnknownConfigKey"), QStringLiteral("no such config key: ") + key);
        return;
    }
    if (!isSettableConfigKey(key)) {
        refuse(QStringLiteral("ReadOnlyConfig"), QStringLiteral("config key is not resettable over D-Bus: ") + key);
        return;
    }
    if (!m_agent->config().configMutationError.isEmpty()) {
        refuse(m_agent->config().configMutationError, QStringLiteral("scripted config refusal for ") + key);
        return;
    }
    m_agent->resetConfigValue(key);
}

// --- ReaderAdaptor ---------------------------------------------------------
ReaderAdaptor::ReaderAdaptor(QObject* parent, QString name, bool hasCard, QDBusObjectPath card)
    : QDBusAbstractAdaptor(parent), m_name(std::move(name)), m_hasCard(hasCard), m_card(std::move(card)),
      m_model(m_name)
{}
QString ReaderAdaptor::model() const
{
    return m_model;
}
QString ReaderAdaptor::interfaceToken() const
{
    return m_interface;
}
void ReaderAdaptor::setLabel(QString model, QString interfaceToken)
{
    m_model = std::move(model);
    m_interface = std::move(interfaceToken);
}
QVariantMap ReaderAdaptor::properties() const
{
    return {{QStringLiteral("Name"), m_name},
            {QStringLiteral("HasCard"), m_hasCard},
            {QStringLiteral("Card"), QVariant::fromValue(m_card)},
            {QStringLiteral("Model"), m_model},
            {QStringLiteral("Interface"), m_interface}};
}
QString ReaderAdaptor::name() const
{
    return m_name;
}
bool ReaderAdaptor::hasCard() const
{
    return m_hasCard;
}
QDBusObjectPath ReaderAdaptor::card() const
{
    return m_card;
}
void ReaderAdaptor::setHasCard(bool v)
{
    m_hasCard = v;
}
void ReaderAdaptor::setCard(QDBusObjectPath v)
{
    m_card = std::move(v);
}

// The hand-built Card1 maps (GetManagedObjects, InterfacesAdded) carry
// Resolution only when the card has one, so a card left at the default models
// an agent predating the property. Properties.GetAll reflects every Q_PROPERTY
// and so reports it as "", which a client reads as resolved.
namespace {
void insertResolution(QVariantMap& cardProps, const CardAdaptor& card)
{
    if (!card.resolution().isEmpty()) {
        cardProps.insert(QStringLiteral("Resolution"), card.resolution());
    }
}
} // namespace

// --- CardAdaptor -----------------------------------------------------------
CardAdaptor::CardAdaptor(QObject* parent, FakeAgent* agent, uint capabilities, QDBusObjectPath reader,
                         QString preReadAuth, QString cardType, QString atrHex)
    : QDBusAbstractAdaptor(parent), m_agent(agent), m_capabilities(capabilities), m_reader(std::move(reader)),
      m_preReadAuth(std::move(preReadAuth)), m_cardType(std::move(cardType)), m_atrHex(std::move(atrHex))
{}
uint CardAdaptor::capabilities() const
{
    return m_capabilities;
}
QDBusObjectPath CardAdaptor::reader() const
{
    return m_reader;
}
QString CardAdaptor::preReadAuthMethod() const
{
    return m_preReadAuth;
}
QString CardAdaptor::cardType() const
{
    return m_cardType;
}
QString CardAdaptor::atr() const
{
    return m_atrHex;
}
QString CardAdaptor::resolution() const
{
    return m_resolution;
}
void CardAdaptor::setCapabilities(uint v)
{
    m_capabilities = v;
}
void CardAdaptor::setPreReadAuthMethod(QString v)
{
    m_preReadAuth = std::move(v);
}
void CardAdaptor::setCardType(QString v)
{
    m_cardType = std::move(v);
}
void CardAdaptor::setResolution(QString v)
{
    m_resolution = std::move(v);
}

QDBusObjectPath CardAdaptor::sendMethodEntryError()
{
    // Mirror the agent's polkit-style precondition gate: throw at method entry
    // (no Operation minted). The QDBusContext lives on the registered ContextObject
    // (our parent), not on the adaptor; setDelayedReply discards this return.
    auto* ctx = qobject_cast<ContextObject*>(parent());
    if (ctx && ctx->calledFromDBus()) {
        ctx->setDelayedReply(true);
        ctx->connection().send(
            ctx->message().createErrorReply(QStringLiteral("org.librescrs.Agent.Error.UnsupportedOnThisCard"),
                                            QStringLiteral("not supported on this card")));
    }
    return QDBusObjectPath();
}

QDBusObjectPath CardAdaptor::ReadIdentity()
{
    if (m_agent->config().failMethodEntry) {
        return sendMethodEntryError();
    }
    return m_agent->mintOperation(FakeOperation::Kind::Identity);
}
QDBusObjectPath CardAdaptor::GetPhoto()
{
    if (m_agent->config().failMethodEntry) {
        return sendMethodEntryError();
    }
    return m_agent->mintOperation(FakeOperation::Kind::Photo);
}
QDBusObjectPath CardAdaptor::ReadCertificates()
{
    if (m_agent->config().wedgeCertificatesEntry) {
        // Accept the call and never answer it: setDelayedReply with nothing
        // ever sent. No Operation is minted either, so operationCount() stays
        // put and a test can tell "the entry call is still outstanding" apart
        // from "the agent served it".
        auto* ctx = qobject_cast<ContextObject*>(parent());
        if (ctx != nullptr && ctx->calledFromDBus()) {
            ctx->setDelayedReply(true);
        }
        return QDBusObjectPath();
    }
    if (m_agent->config().failMethodEntry) {
        return sendMethodEntryError();
    }
    return m_agent->mintOperation(FakeOperation::Kind::Certificates);
}

bool CardAdaptor::lacksPkiCapability() const
{
    // Bit 0 == LibreSCRS::Plugin::CardCapabilities::Pki (AgentCapabilities.h's
    // Cap::Pki mirror). Token info is PKI-adjacent (pkcs15), so it shares
    // ReadCertificates' real-agent gate bit.
    return (m_capabilities & 1u) == 0u;
}

QDBusObjectPath CardAdaptor::ReadTokenInfo()
{
    if (lacksPkiCapability()) {
        return sendMethodEntryError();
    }
    if (m_agent->config().failMethodEntry) {
        return sendMethodEntryError();
    }
    return m_agent->mintOperation(FakeOperation::Kind::TokenInfo);
}
QDBusObjectPath CardAdaptor::Sign(const QString& certId, const QDBusUnixFileDescriptor& inputFd,
                                  const QVariantMap& options)
{
    if (m_agent->config().failMethodEntry) {
        return sendMethodEntryError();
    }

    // Honor the in-args: dup + read inputFd synchronously NOW — the client
    // closes its fd as soon as Sign() unwinds, so a deferred read would race a
    // closed descriptor. Capture certId + options verbatim for the test to
    // assert exact forwarding.
    QByteArray inputBytes;
    if (inputFd.isValid()) {
        int dup = ::dup(inputFd.fileDescriptor());
        if (dup >= 0) {
            ::lseek(dup, 0, SEEK_SET);
            char buf[4096];
            ssize_t n = 0;
            while ((n = ::read(dup, buf, sizeof(buf))) > 0) {
                inputBytes.append(buf, static_cast<int>(n));
            }
            ::close(dup);
        }
    }
    m_agent->captureSign(certId, inputBytes, options);
    return m_agent->mintOperation(FakeOperation::Kind::Sign);
}

QDBusObjectPath CardAdaptor::SignBatch(const LibreSCRS::AgentClient::BatchDocumentsWire& documents,
                                       const QString& certId, const QVariantMap& options)
{
    if (m_agent->config().failMethodEntry) {
        return sendMethodEntryError();
    }

    // Honor the in-args exactly like Sign(): dup + read every document fd
    // synchronously NOW (the client closes its copies as soon as SignBatch()
    // unwinds), capturing the verbatim per-document names + bytes + the
    // shared certId/options for the test to assert exact forwarding.
    QStringList names;
    QList<QByteArray> allBytes;
    names.reserve(documents.size());
    allBytes.reserve(documents.size());
    for (const LibreSCRS::AgentClient::BatchDocumentWire& doc : documents) {
        names.append(doc.name);
        QByteArray bytes;
        if (doc.fd.isValid()) {
            int dup = ::dup(doc.fd.fileDescriptor());
            if (dup >= 0) {
                ::lseek(dup, 0, SEEK_SET);
                char buf[4096];
                ssize_t n = 0;
                while ((n = ::read(dup, buf, sizeof(buf))) > 0) {
                    bytes.append(buf, static_cast<int>(n));
                }
                ::close(dup);
            }
        }
        allBytes.append(bytes);
    }
    m_agent->captureSignBatch(certId, names, allBytes, options);
    return m_agent->mintOperation(FakeOperation::Kind::BatchSign, /*withCredRecords=*/true, names);
}

// --- CredentialsAdaptor -----------------------------------------------------
CredentialsAdaptor::CredentialsAdaptor(QObject* parent, FakeAgent* agent, CardAdaptor* cardAdaptor)
    : QDBusAbstractAdaptor(parent), m_agent(agent), m_cardAdaptor(cardAdaptor)
{}

QDBusObjectPath CredentialsAdaptor::sendEntryError(const QString& errorName)
{
    // Mirror CardAdaptor::sendMethodEntryError: the QDBusContext lives on the
    // registered ContextObject (our parent), not on the adaptor.
    auto* ctx = qobject_cast<ContextObject*>(parent());
    if (ctx && ctx->calledFromDBus()) {
        ctx->setDelayedReply(true);
        ctx->connection().send(ctx->message().createErrorReply(errorName, QStringLiteral("credential entry error")));
    }
    return QDBusObjectPath();
}

bool CredentialsAdaptor::lacksPinManagement() const
{
    // The real agent's capability entry gate (Credentials1.xml): all three
    // methods require Card1.Capabilities bit 3 (PinManagement, value 8); when it
    // is absent they throw UnsupportedOnThisCard at entry and mint NO Operation.
    // Read THIS card's sibling Card1 adaptor's LIVE caps, not the
    // construction-time Config (per-card gating, exactly like the real agent).
    return m_cardAdaptor == nullptr || (m_cardAdaptor->capabilities() & 8u) == 0u;
}

QDBusObjectPath CredentialsAdaptor::ManagePin(const QString& pinId, const QString& verb, const QVariantMap& options)
{
    // Captured unconditionally, before any refusal branch below, so this
    // reflects exactly what crossed the D-Bus wire for THIS request --
    // including a request this method goes on to refuse -- mirroring
    // FakeSocketAgent's identical capture-first placement for the same
    // request on the socket transport.
    m_agent->captureManagePin(pinId, verb, options);
    if (lacksPinManagement()) {
        return sendEntryError(QStringLiteral("org.librescrs.Agent.Error.UnsupportedOnThisCard"));
    }
    if (m_agent->config().credEntryError) {
        return sendEntryError(m_agent->config().credEntryErrorName);
    }
    // Request-side wire vocabulary (agent-side entry validation, before any id
    // resolution — the request shape is judged first, and a refusal never
    // reaches the card, so the listing cache survives):
    //   - verb is the CLOSED set change | unblock | activate_pin;
    //   - options is the CLOSED key set {activateKey: ay}, legal only with
    //     activate_pin (there is no open options container on this wire); a
    //     `b` here is the shape a client older than key identities sent, and
    //     the agent refuses it like any other mistyped value.
    // A client that misspells a verb, invents an option, or mistypes a value
    // fails the suite here instead of passing against a permissive double.
    static const QStringList kVerbs = {QStringLiteral("change"), QStringLiteral("unblock"),
                                       QStringLiteral("activate_pin")};
    if (!kVerbs.contains(verb)) {
        return sendEntryError(QStringLiteral("org.librescrs.Agent.Error.InvalidRequest"));
    }
    for (auto it = options.constBegin(); it != options.constEnd(); ++it) {
        const bool knownKey = it.key() == QLatin1StringView("activateKey");
        const bool wellTyped = it.value().typeId() == QMetaType::QByteArray;
        const bool legalHere = verb == QLatin1StringView("activate_pin");
        if (!knownKey || !wellTyped || !legalHere) {
            return sendEntryError(QStringLiteral("org.librescrs.Agent.Error.InvalidRequest"));
        }
    }
    // List-before-mutate (agent-side): an id can only come from
    // a CURRENT listing. No listing yet — or a previous mutation dropped the
    // cache — means the id is stale by definition: refused UnknownCredential
    // until a fresh ListCredentials. A conforming client (mandatory re-list
    // after every mutation) never sees this. An id OUTSIDE the current
    // listing's snapshot is equally unresolvable (ids exist only in listings);
    // the refusal itself does not drop the listing.
    if (!m_agent->hasCurrentListing() || !m_agent->isListedId(pinId)) {
        return sendEntryError(QStringLiteral("org.librescrs.Agent.Error.UnknownCredential"));
    }
    m_agent->invalidateListing(); // the mutation invalidates the listing cache
    // A mutation Result carries only the a{sv} outcome — never records.
    return m_agent->mintOperation(FakeOperation::Kind::Credentials, /*withCredRecords=*/false);
}
QDBusObjectPath CredentialsAdaptor::ActivateSigningKey(const QByteArray& keyIdentity)
{
    m_agent->captureActivateSigningKey(keyIdentity);
    if (lacksPinManagement()) {
        return sendEntryError(QStringLiteral("org.librescrs.Agent.Error.UnsupportedOnThisCard"));
    }
    if (keyIdentity.size() != 32) {
        // The agent's entry check: an identity is 32 bytes, refused before
        // any operation exists. Twin of FakeSocketAgent's.
        return sendEntryError(QStringLiteral("org.librescrs.Agent.Error.InvalidRequest"));
    }
    if (m_agent->config().credEntryError) {
        return sendEntryError(m_agent->config().credEntryErrorName);
    }
    // Keyed by identity, not by a listed id: per the XML it can never draw
    // UnknownCredential (a key the listing does not offer is a VALID call
    // answered via outcome=unsupported), so no listing gate — but it IS a
    // mutation, so it drops the listing cache.
    m_agent->invalidateListing();
    // A mutation Result carries only the a{sv} outcome — never records.
    return m_agent->mintOperation(FakeOperation::Kind::Credentials, /*withCredRecords=*/false);
}
QDBusObjectPath CredentialsAdaptor::ListCredentials()
{
    if (lacksPinManagement()) {
        return sendEntryError(QStringLiteral("org.librescrs.Agent.Error.UnsupportedOnThisCard"));
    }
    // credEntryError models an id-bearing refusal (UnknownCredential / RateLimited
    // against a specific pinId), so it scopes to the MUTATION methods only —
    // ListCredentials is id-less and cannot draw those, and must stay live so the
    // client's mandatory post-mutation / UnknownCredential recovery re-list works.
    // The listing cache is populated when the minted operation COMPLETES, not
    // here: the real agent writes the snapshot at the end of the list flow,
    // after reading the card (CredentialListFlow.cpp). Marking it at method
    // entry made a mutation issued before the listing finished succeed against
    // this double and fail against the agent.
    return m_agent->mintOperation(FakeOperation::Kind::Credentials);
}

// --- FakeAgent -------------------------------------------------------------
FakeAgent::FakeAgent(QDBusConnection connection, Config config, QObject* parent)
    : QObject(parent), m_connection(connection), m_config(std::move(config)), m_configDefaults(m_config.config)
{
    ensureMetatypes();
    exportTree();
}

FakeAgent::~FakeAgent()
{
    m_connection.unregisterObject(m_cardPath);
    m_connection.unregisterObject(m_readerPath);
    m_connection.unregisterObject(m_rootPath);
}

void FakeAgent::exportTree()
{
    // Root object hosts the ObjectManager AND the Pkcs11_1 broker surface
    // (which the real agent also hosts once, on the manager path). It is a
    // ContextObject so it carries a QDBusContext the Pkcs11Adaptor uses to mint
    // a CertDer error reply (an adaptor's own context is not populated for
    // plain method calls).
    m_rootObject = new ContextObject(this);
    m_objectManager = new ObjectManagerAdaptor(m_rootObject, this);
    m_pkcs11Adaptor = new Pkcs11Adaptor(m_rootObject, this);
    if (m_config.exportManager1) {
        m_managerAdaptor = new ManagerAdaptor(m_rootObject, m_config.agentVersion, m_config.features, this);
    }
    // Config1 is root-hosted alongside Manager1, exactly as the interface XML
    // says ("Hosted on the root object /org/librescrs/Agent alongside
    // Manager1"), and unconditionally: unlike Manager1 there is no
    // agent-predating-it case to model — a client reading Config1 off an
    // agent without it simply gets an empty snapshot, which is the same
    // degradation a failed GetAll already produces.
    m_configAdaptor = new Config1Adaptor(m_rootObject, this);
    m_connection.registerObject(m_rootPath, m_rootObject);

    // Reader. A ContextObject (not a plain QObject) so an optional
    // WedgedPropertiesAdaptor can attach to it exactly like the card's.
    m_readerObject = new ContextObject(this);
    m_readerAdaptor =
        new ReaderAdaptor(m_readerObject, m_config.readerName, m_config.hasCard, QDBusObjectPath(m_cardPath));
    if (!m_config.readerModel.isEmpty()) {
        m_readerAdaptor->setLabel(m_config.readerModel, m_config.readerInterface);
    }
    if (m_config.wedgeReaderProperties) {
        m_readerPropsWedge = new WedgedPropertiesAdaptor(m_readerObject);
    }
    m_connection.registerObject(m_readerPath, m_readerObject);

    // Card (only when present).
    if (m_config.hasCard) {
        m_cardObject = new ContextObject(this);
        m_cardAdaptor = new CardAdaptor(m_cardObject, this, m_config.capabilities, QDBusObjectPath(m_readerPath),
                                        m_config.preReadAuth, m_config.cardType, m_config.atrHex);
        m_cardAdaptor->setResolution(m_config.resolution);
        new CredentialsAdaptor(m_cardObject, this, m_cardAdaptor);
        if (m_config.wedgeCardProperties) {
            // Attached AFTER CardAdaptor: it shadows Card1's auto-exported
            // org.freedesktop.DBus.Properties, so GetAll goes through the
            // wedge (scriptable / hangs by default) instead of reflecting the
            // adaptor's live Q_PROPERTY values.
            m_cardPropsWedge = new WedgedPropertiesAdaptor(m_cardObject);
        }
        m_connection.registerObject(m_cardPath, m_cardObject);
    }
}

QDBusConnection FakeAgent::connection() const
{
    return m_connection;
}
QString FakeAgent::service() const
{
    return m_config.service;
}
QString FakeAgent::rootPath() const
{
    return m_rootPath;
}
QString FakeAgent::readerPath() const
{
    return m_readerPath;
}
QString FakeAgent::cardPath() const
{
    return m_cardPath;
}
FakeAgent::Config& FakeAgent::config()
{
    return m_config;
}

QVariant FakeAgent::configValue(const QString& key) const
{
    return m_config.config.value(key);
}

void FakeAgent::applyConfigValue(const QString& key, const QVariant& value)
{
    m_config.config.insert(key, value);
    emitConfigChanged(key);
}

void FakeAgent::resetConfigValue(const QString& key)
{
    m_config.config.insert(key, m_configDefaults.value(key));
    emitConfigChanged(key);
}

void FakeAgent::emitConfigChanged(const QString& key)
{
    if (m_configAdaptor != nullptr) {
        Q_EMIT m_configAdaptor->Changed(key);
    }
}

void FakeAgent::emitQuiesced(quint32 reason)
{
    if (m_managerAdaptor != nullptr) {
        Q_EMIT m_managerAdaptor->Quiesced(reason);
    }
}

void FakeAgent::emitResumed(quint32 reason)
{
    if (m_managerAdaptor != nullptr) {
        Q_EMIT m_managerAdaptor->Resumed(reason);
    }
}

void FakeAgent::scriptCardGetAll(int delayMs, const QVariantMap& props)
{
    if (m_cardPropsWedge != nullptr) {
        m_cardPropsWedge->scriptGetAllReply(delayMs, props);
    }
}

int FakeAgent::cardGetAllCallCount() const
{
    return m_cardPropsWedge != nullptr ? m_cardPropsWedge->getAllCallCount() : 0;
}

void FakeAgent::scriptReaderGetAll(int delayMs, const QVariantMap& props)
{
    if (m_readerPropsWedge != nullptr) {
        m_readerPropsWedge->scriptGetAllReply(delayMs, props);
    }
}

int FakeAgent::readerGetAllCallCount() const
{
    return m_readerPropsWedge != nullptr ? m_readerPropsWedge->getAllCallCount() : 0;
}

void FakeAgent::emitCardPropertiesChanged(const QVariantMap& changed, const QStringList& invalidated)
{
    QDBusMessage sig = QDBusMessage::createSignal(m_cardPath, QStringLiteral("org.freedesktop.DBus.Properties"),
                                                  QStringLiteral("PropertiesChanged"));
    sig << QStringLiteral("org.librescrs.Agent.Card1") << changed << invalidated;
    m_connection.send(sig);
}

void FakeAgent::emitReaderPropertiesChanged(const QVariantMap& changed, const QStringList& invalidated)
{
    QDBusMessage sig = QDBusMessage::createSignal(m_readerPath, QStringLiteral("org.freedesktop.DBus.Properties"),
                                                  QStringLiteral("PropertiesChanged"));
    sig << QStringLiteral("org.librescrs.Agent.Reader1") << changed << invalidated;
    m_connection.send(sig);
}

FakeManagedObjects FakeAgent::managedObjects() const
{
    FakeManagedObjects out;

    FakeInterfaceProps readerIfaces;
    readerIfaces.insert(QStringLiteral("org.librescrs.Agent.Reader1"), m_readerAdaptor->properties());
    out.insert(QDBusObjectPath(m_readerPath), readerIfaces);

    if (m_cardAdaptor) {
        FakeInterfaceProps cardIfaces;
        QVariantMap cardProps;
        cardProps.insert(QStringLiteral("Capabilities"), m_cardAdaptor->capabilities());
        cardProps.insert(QStringLiteral("Reader"), QVariant::fromValue(m_cardAdaptor->reader()));
        cardProps.insert(QStringLiteral("PreReadAuthMethod"), m_cardAdaptor->preReadAuthMethod());
        cardProps.insert(QStringLiteral("CardType"), m_cardAdaptor->cardType());
        cardProps.insert(QStringLiteral("Atr"), m_cardAdaptor->atr());
        insertResolution(cardProps, *m_cardAdaptor);
        cardIfaces.insert(QStringLiteral("org.librescrs.Agent.Card1"), cardProps);
        out.insert(QDBusObjectPath(m_cardPath), cardIfaces);
    }

    // A real agent's GetManagedObjects enumerates EVERY exported object, so a
    // second reader (however it was surfaced — announced or registered silently)
    // is part of the snapshot. Include it so a discovery re-run recovers a reader
    // the client's live signal path missed.
    if (m_reader2Adaptor) {
        FakeInterfaceProps reader2Ifaces;
        reader2Ifaces.insert(QStringLiteral("org.librescrs.Agent.Reader1"), m_reader2Adaptor->properties());
        out.insert(QDBusObjectPath(m_reader2Path), reader2Ifaces);
    }
    if (m_card2Adaptor) {
        FakeInterfaceProps card2Ifaces;
        QVariantMap card2Props;
        card2Props.insert(QStringLiteral("Capabilities"), m_card2Adaptor->capabilities());
        card2Props.insert(QStringLiteral("Reader"), QVariant::fromValue(m_card2Adaptor->reader()));
        card2Props.insert(QStringLiteral("PreReadAuthMethod"), m_card2Adaptor->preReadAuthMethod());
        card2Props.insert(QStringLiteral("CardType"), m_card2Adaptor->cardType());
        card2Props.insert(QStringLiteral("Atr"), m_card2Adaptor->atr());
        insertResolution(card2Props, *m_card2Adaptor);
        card2Ifaces.insert(QStringLiteral("org.librescrs.Agent.Card1"), card2Props);
        out.insert(QDBusObjectPath(m_card2Path), card2Ifaces);
    }
    return out;
}

void FakeAgent::captureSign(const QString& certId, const QByteArray& inputBytes, const QVariantMap& options)
{
    ++m_signCallCount;
    m_lastSignCertId = certId;
    m_lastSignInputBytes = inputBytes;
    m_lastSignOptions = options;
    // A nested map value inside an incoming a{sv} (here: "visualSignature")
    // arrives as a raw QDBusArgument, NOT a QVariantMap -- Qt's automatic
    // slot-argument demarshalling only converts the OUTER a{sv} to
    // QVariantMap, leaving nested complex values undemarshaled. Replace it
    // with the fully demarshaled QVariantMap (the same scrub Marshal.h's
    // demarshalVariantMap already applies elsewhere) so a test asserting on
    // lastSignOptions() can call .toMap() directly, like any other key.
    if (m_lastSignOptions.contains(QStringLiteral("visualSignature"))) {
        m_lastSignOptions.insert(QStringLiteral("visualSignature"),
                                 demarshalVariantMap(m_lastSignOptions.value(QStringLiteral("visualSignature"))));
    }
}

int FakeAgent::signCallCount() const
{
    return m_signCallCount;
}

QString FakeAgent::lastSignCertId() const
{
    return m_lastSignCertId;
}

QVariantMap FakeAgent::lastSignOptions() const
{
    return m_lastSignOptions;
}

QByteArray FakeAgent::lastSignInputBytes() const
{
    return m_lastSignInputBytes;
}

void FakeAgent::captureCscaImport(const QByteArray& bytes)
{
    ++m_cscaImportCalls;
    m_lastImportedMasterList = bytes;
}

int FakeAgent::cscaImportCallCount() const
{
    return m_cscaImportCalls;
}

QByteArray FakeAgent::lastImportedMasterList() const
{
    return m_lastImportedMasterList;
}

void FakeAgent::captureSignBatch(const QString& certId, const QStringList& displayNames,
                                 const QList<QByteArray>& documentBytes, const QVariantMap& options)
{
    m_lastSignBatchCertId = certId;
    m_lastSignBatchDisplayNames = displayNames;
    m_lastSignBatchDocumentBytes = documentBytes;
    m_lastSignBatchOptions = options;
    // Same nested-a{sv}-demarshal scrub captureSign() applies: a nested
    // "visualSignature" value arrives as a raw QDBusArgument, not a
    // QVariantMap, under Qt's automatic slot-argument demarshalling.
    if (m_lastSignBatchOptions.contains(QStringLiteral("visualSignature"))) {
        m_lastSignBatchOptions.insert(
            QStringLiteral("visualSignature"),
            demarshalVariantMap(m_lastSignBatchOptions.value(QStringLiteral("visualSignature"))));
    }
}

QString FakeAgent::lastSignBatchCertId() const
{
    return m_lastSignBatchCertId;
}

QVariantMap FakeAgent::lastSignBatchOptions() const
{
    return m_lastSignBatchOptions;
}

QStringList FakeAgent::lastSignBatchDisplayNames() const
{
    return m_lastSignBatchDisplayNames;
}

QList<QByteArray> FakeAgent::lastSignBatchDocumentBytes() const
{
    return m_lastSignBatchDocumentBytes;
}

void FakeAgent::captureCertDer(const QString& reader, const QString& certId)
{
    m_lastCertDerReader = reader;
    m_lastCertDerCertId = certId;
}
QString FakeAgent::lastCertDerReader() const
{
    return m_lastCertDerReader;
}
QString FakeAgent::lastCertDerCertId() const
{
    return m_lastCertDerCertId;
}

void FakeAgent::captureManagePin(const QString& pinId, const QString& verb, const QVariantMap& options)
{
    m_lastManagePinId = pinId;
    m_lastManagePinVerb = verb;
    m_lastManagePinOptions = options;
}
QString FakeAgent::lastManagePinId() const
{
    return m_lastManagePinId;
}
QString FakeAgent::lastManagePinVerb() const
{
    return m_lastManagePinVerb;
}
QVariantMap FakeAgent::lastManagePinOptions() const
{
    return m_lastManagePinOptions;
}
void FakeAgent::captureActivateSigningKey(const QByteArray& keyIdentity)
{
    m_lastActivateSigningKey = keyIdentity;
}
QByteArray FakeAgent::lastActivateSigningKey() const
{
    return m_lastActivateSigningKey;
}
void FakeAgent::releaseOperations()
{
    for (FakeOperation* op : std::as_const(m_operations)) {
        op->release();
    }
}

QDBusObjectPath FakeAgent::mintOperation(FakeOperation::Kind kind, bool withCredRecords, QStringList batchDisplayNames)
{
    const QString opPath = QStringLiteral("/org/librescrs/Agent/op/%1").arg(m_opCounter++);
    const int delay = m_config.raceResultBeforeReturn ? 0 : m_config.operationDelayMs;
    // Photo-specific no-photo modes apply ONLY to the best-effort GetPhoto op, so
    // the preceding ReadIdentity op still succeeds (Ok + Result) and the handler
    // reaches its identity surface before the no-photo path is exercised.
    const bool suppressResult =
        m_config.suppressResult || (kind == FakeOperation::Kind::Photo && m_config.photoSuppressResult);
    const bool photoEmptyMap = (kind == FakeOperation::Kind::Photo) && m_config.photoEmptyMap;
    // A Credentials MUTATION result carries no records (withCredRecords=false):
    // records ride ListCredentials results alone, exactly like the real agent.
    const LibreSCRS::AgentClient::CredentialRecordsWire credRecords =
        withCredRecords ? m_config.credRecords : LibreSCRS::AgentClient::CredentialRecordsWire{};
    // A ListCredentials is a Credentials op that carries records; a mutation is
    // the same kind WITHOUT them. Only the former populates the listing cache,
    // and it scripts its own terminal status (see Config::listingFinalStatus).
    const bool isCredentialListing = (kind == FakeOperation::Kind::Credentials) && withCredRecords;
    const uint finalStatus = isCredentialListing ? m_config.listingFinalStatus : m_config.finalStatus;
    auto* op = new FakeOperation(this, m_connection, opPath, kind, delay, finalStatus, m_config.finalErrorCode,
                                 suppressResult, m_config.certScript, m_config.rawCertResult, m_config.photoBytes,
                                 photoEmptyMap, m_config.announceConsentPhase, m_config.lostSignalRecoverable,
                                 m_config.credResult, credRecords, m_config.signArtifactBytes, m_config.signMeta,
                                 m_config.tokenInfoEmpty, m_config.identityGroupScript, std::move(batchDisplayNames),
                                 m_config.batchHaltAtIndex, m_config.batchHaltErrorCode,
                                 /*marksListingCurrent=*/isCredentialListing);
    op->setInitialPhase(m_config.initialPhase);
    op->setGroupsOnStateRead(m_config.groupsOnStateRead);
    op->setKeyRecords(m_config.keyRecords);
    if (m_config.holdOperations) {
        op->hold();
    }
    m_operations.append(op);
    // When raceResultBeforeReturn is set, delay is 0 so start() fires Result +
    // Finished synchronously here, BEFORE we return the path — the client
    // subscribes only after it receives the path, so it MUST recover via
    // GetResult / the terminal triple. Otherwise start() arms a QTimer and the
    // signals arrive after the client has subscribed.
    op->start();
    return QDBusObjectPath(opPath);
}

int FakeAgent::operationCount() const
{
    return m_opCounter;
}

int FakeAgent::layoutCallCount() const
{
    return m_managerAdaptor != nullptr ? m_managerAdaptor->layoutCallCount() : 0;
}

int FakeAgent::appearanceFontCallCount() const
{
    return m_managerAdaptor != nullptr ? m_managerAdaptor->appearanceFontCallCount() : 0;
}

void FakeAgent::emitCardCapabilitiesChanged(uint capabilities)
{
    if (!m_cardAdaptor) {
        return;
    }
    m_cardAdaptor->setCapabilities(capabilities);
    emitCardPropertiesChanged(QVariantMap{{QStringLiteral("Capabilities"), capabilities}});
}

void FakeAgent::emitCardTypeChanged(const QString& cardType)
{
    if (!m_cardAdaptor) {
        return;
    }
    m_cardAdaptor->setCardType(cardType);
    emitCardPropertiesChanged(QVariantMap{{QStringLiteral("CardType"), cardType}});
}

void FakeAgent::emitCardResolutionChanged(const QString& resolution)
{
    if (!m_cardAdaptor) {
        return;
    }
    m_cardAdaptor->setResolution(resolution);
    emitCardPropertiesChanged(QVariantMap{{QStringLiteral("Resolution"), resolution}});
}

void FakeAgent::invalidateCardCapabilities(uint capabilities)
{
    if (!m_cardAdaptor) {
        return;
    }
    // The GetAll fallback will read this value back through the auto-exported
    // Properties interface (or the scripted wedge, if attached).
    m_cardAdaptor->setCapabilities(capabilities);
    emitCardPropertiesChanged(QVariantMap{}, QStringList{QStringLiteral("Capabilities")});
}

void FakeAgent::setCardCapabilitiesSilently(uint capabilities)
{
    if (!m_cardAdaptor) {
        return;
    }
    // Deliberately NO PropertiesChanged: the client's cached caps stay stale,
    // modelling a client-vs-agent capability desync.
    m_cardAdaptor->setCapabilities(capabilities);
}

void FakeAgent::setCardResolutionSilently(const QString& resolution)
{
    if (!m_cardAdaptor) {
        return;
    }
    // Deliberately NO PropertiesChanged: only a fresh read can reveal it.
    m_cardAdaptor->setResolution(resolution);
}

int FakeAgent::cancelledOperationCount() const
{
    return m_cancelledOps;
}

void FakeAgent::noteOperationCancelled()
{
    ++m_cancelledOps;
}

bool FakeAgent::hasCurrentListing() const
{
    return m_hasCurrentListing;
}

void FakeAgent::noteListingIssued()
{
    m_hasCurrentListing = true;
    // Snapshot the ids THIS listing returns: ManagePin resolves pinIds against
    // exactly what was last listed, mirroring the real agent's per-listing map.
    m_currentListingIds.clear();
    for (const QVariantMap& record : std::as_const(m_config.credRecords)) {
        const QString id = record.value(QStringLiteral("id")).toString();
        if (!id.isEmpty()) {
            m_currentListingIds.append(id);
        }
    }
}

void FakeAgent::invalidateListing()
{
    m_hasCurrentListing = false;
    m_currentListingIds.clear();
}

bool FakeAgent::isListedId(const QString& pinId) const
{
    return m_currentListingIds.contains(pinId);
}

void FakeAgent::reAddCardWithCapabilities(uint capabilities)
{
    if (!m_cardAdaptor) {
        return;
    }
    m_cardAdaptor->setCapabilities(capabilities);

    FakeInterfaceProps cardIfaces;
    QVariantMap cardProps;
    cardProps.insert(QStringLiteral("Capabilities"), capabilities);
    cardProps.insert(QStringLiteral("Reader"), QVariant::fromValue(m_cardAdaptor->reader()));
    cardProps.insert(QStringLiteral("PreReadAuthMethod"), m_cardAdaptor->preReadAuthMethod());
    insertResolution(cardProps, *m_cardAdaptor);
    cardIfaces.insert(QStringLiteral("org.librescrs.Agent.Card1"), cardProps);
    Q_EMIT m_objectManager->InterfacesAdded(QDBusObjectPath(m_cardPath), cardIfaces);
}

void FakeAgent::emitReaderArrivesEmpty()
{
    // (a) A brand-new reader appears, EMPTY: HasCard=false, Card="/". The real
    // agent never announces a reader with HasCard already true.
    m_reader2Object = new QObject(this);
    m_reader2Adaptor = new ReaderAdaptor(m_reader2Object, m_config.reader2Name, /*hasCard=*/false,
                                         QDBusObjectPath(QStringLiteral("/")));
    m_connection.registerObject(m_reader2Path, m_reader2Object);

    FakeInterfaceProps readerIfaces;
    readerIfaces.insert(QStringLiteral("org.librescrs.Agent.Reader1"), m_reader2Adaptor->properties());
    Q_EMIT m_objectManager->InterfacesAdded(QDBusObjectPath(m_reader2Path), readerIfaces);
}

QString FakeAgent::emitArrivedReaderCardAdded(uint capabilities, const QString& preReadAuth)
{
    // (b) The card object appears under its own path — with the full per-card
    // surface (Card1 + Credentials1), exactly like the real agent's cards.
    m_card2Object = new ContextObject(this);
    m_card2Adaptor = new CardAdaptor(m_card2Object, this, capabilities, QDBusObjectPath(m_reader2Path), preReadAuth);
    new CredentialsAdaptor(m_card2Object, this, m_card2Adaptor);
    m_connection.registerObject(m_card2Path, m_card2Object);

    FakeInterfaceProps cardIfaces;
    QVariantMap cardProps;
    cardProps.insert(QStringLiteral("Capabilities"), capabilities);
    cardProps.insert(QStringLiteral("Reader"), QVariant::fromValue(QDBusObjectPath(m_reader2Path)));
    cardProps.insert(QStringLiteral("PreReadAuthMethod"), preReadAuth);
    insertResolution(cardProps, *m_card2Adaptor);
    cardIfaces.insert(QStringLiteral("org.librescrs.Agent.Card1"), cardProps);
    Q_EMIT m_objectManager->InterfacesAdded(QDBusObjectPath(m_card2Path), cardIfaces);
    return m_card2Path;
}

void FakeAgent::emitArrivedReaderHasCard()
{
    // (c) The reader flips HasCard=true AND Card=<cardPath> together, exactly as
    // the real agent's presence model does (both full values in `changed`).
    m_reader2Adaptor->setHasCard(true);
    m_reader2Adaptor->setCard(QDBusObjectPath(m_card2Path));
    QDBusMessage sig = QDBusMessage::createSignal(m_reader2Path, QStringLiteral("org.freedesktop.DBus.Properties"),
                                                  QStringLiteral("PropertiesChanged"));
    QVariantMap changed;
    changed.insert(QStringLiteral("HasCard"), true);
    changed.insert(QStringLiteral("Card"), QVariant::fromValue(QDBusObjectPath(m_card2Path)));
    sig << QStringLiteral("org.librescrs.Agent.Reader1") << changed << QStringList{};
    m_connection.send(sig);
}

void FakeAgent::emitReaderRelabelled(const QString& model, const QString& interfaceToken)
{
    m_readerAdaptor->setLabel(model, interfaceToken);
    emitReaderPropertiesChanged(
        QVariantMap{{QStringLiteral("Model"), model}, {QStringLiteral("Interface"), interfaceToken}}, {});
}

void FakeAgent::emitReaderHasCardChanged(bool hasCard)
{
    // Mirror the real agent's presence model: a card insert/removal flips the
    // owning Reader1's HasCard *and* Card together in a single
    // Properties.PropertiesChanged carrying the full new values in the
    // `changed` map (Card -> the card path on insert, -> "/" on remove).
    emitReaderPropertiesChanged(QVariantMap{{QStringLiteral("HasCard"), hasCard},
                                            {QStringLiteral("Card"), QVariant::fromValue(m_readerAdaptor->card())}});
}

void FakeAgent::setCardPresent(bool present)
{
    // A removal/insertion is a new card session: the listing cache never
    // survives it (the real agent's cache is per card session).
    invalidateListing();
    if (present && !m_cardAdaptor) {
        m_cardObject = new ContextObject(this);
        m_cardAdaptor = new CardAdaptor(m_cardObject, this, m_config.capabilities, QDBusObjectPath(m_readerPath),
                                        m_config.preReadAuth, m_config.cardType, m_config.atrHex);
        m_cardAdaptor->setResolution(m_config.resolution);
        new CredentialsAdaptor(m_cardObject, this, m_cardAdaptor); // a re-inserted card keeps its Credentials1 surface
        if (m_config.wedgeCardProperties) {
            m_cardPropsWedge = new WedgedPropertiesAdaptor(m_cardObject);
        }
        m_connection.registerObject(m_cardPath, m_cardObject);
        m_readerAdaptor->setHasCard(true);

        FakeInterfaceProps cardIfaces;
        QVariantMap cardProps;
        cardProps.insert(QStringLiteral("Capabilities"), m_cardAdaptor->capabilities());
        cardProps.insert(QStringLiteral("Reader"), QVariant::fromValue(m_cardAdaptor->reader()));
        cardProps.insert(QStringLiteral("PreReadAuthMethod"), m_cardAdaptor->preReadAuthMethod());
        cardProps.insert(QStringLiteral("CardType"), m_cardAdaptor->cardType());
        cardProps.insert(QStringLiteral("Atr"), m_cardAdaptor->atr());
        insertResolution(cardProps, *m_cardAdaptor);
        cardIfaces.insert(QStringLiteral("org.librescrs.Agent.Card1"), cardProps);
        Q_EMIT m_objectManager->InterfacesAdded(QDBusObjectPath(m_cardPath), cardIfaces);
        m_readerAdaptor->setCard(QDBusObjectPath(m_cardPath));
        emitReaderHasCardChanged(true);
    } else if (!present && m_cardAdaptor) {
        m_connection.unregisterObject(m_cardPath);
        m_readerAdaptor->setHasCard(false);
        Q_EMIT m_objectManager->InterfacesRemoved(QDBusObjectPath(m_cardPath),
                                                  {QStringLiteral("org.librescrs.Agent.Card1")});
        m_readerAdaptor->setCard(QDBusObjectPath(QStringLiteral("/")));
        emitReaderHasCardChanged(false);
        m_cardObject->deleteLater();
        m_cardObject = nullptr;
        m_cardAdaptor = nullptr;
        m_cardPropsWedge = nullptr;
    }
}

void FakeAgent::registerSecondReaderSilently()
{
    // A second reader hot-plugged, but its InterfacesAdded is DROPPED (the live
    // signal the client's discovery path missed on hardware). The Reader1 object
    // IS registered so GetManagedObjects returns it — a manual refresh recovers
    // it. Present with no card, like a freshly-plugged empty reader.
    if (m_reader2Adaptor) {
        return;
    }
    m_reader2Object = new QObject(this);
    m_reader2Adaptor = new ReaderAdaptor(m_reader2Object, m_config.reader2Name, /*hasCard=*/false,
                                         QDBusObjectPath(QStringLiteral("/")));
    m_connection.registerObject(m_reader2Path, m_reader2Object);
    // Deliberately NO ObjectManager InterfacesAdded emission.
}

void FakeAgent::exportCardSilently()
{
    // Deferred-publish window / dropped InterfacesAdded: the Card1 object exists
    // on the tree (so GetManagedObjects returns it) and the owning Reader1
    // reports HasCard=true / Card=<path>, but the Card1 InterfacesAdded is NOT
    // emitted. A client that discovered this reader while it was empty therefore
    // sees a card it cannot resolve until it re-runs discovery.
    if (m_cardAdaptor) {
        return; // precondition: no card yet (construct with hasCard=false)
    }
    m_cardObject = new ContextObject(this);
    m_cardAdaptor =
        new CardAdaptor(m_cardObject, this, m_config.capabilities, QDBusObjectPath(m_readerPath), m_config.preReadAuth);
    m_cardAdaptor->setResolution(m_config.resolution);
    new CredentialsAdaptor(m_cardObject, this, m_cardAdaptor);
    m_connection.registerObject(m_cardPath, m_cardObject);
    m_readerAdaptor->setHasCard(true);
    m_readerAdaptor->setCard(QDBusObjectPath(m_cardPath));
    // Reader1 PropertiesChanged (HasCard + Card) fires — but NO Card1
    // InterfacesAdded. This is the whole point: the reader claims a card the
    // client has not been told how to reach.
    emitReaderHasCardChanged(true);
}

void FakeAgent::dropCardSilently()
{
    if (!m_cardAdaptor) {
        return;
    }
    // Unregister the Card1 object (GetManagedObjects stops returning it) and flip
    // the reader to card-less — but emit NO InterfacesRemoved and NO Reader1
    // PropertiesChanged. The client keeps its now-stale card until a discovery
    // re-run reconciles it away.
    m_connection.unregisterObject(m_cardPath);
    m_readerAdaptor->setHasCard(false);
    m_readerAdaptor->setCard(QDBusObjectPath(QStringLiteral("/")));
    m_cardObject->deleteLater();
    m_cardObject = nullptr;
    m_cardAdaptor = nullptr;
    m_cardPropsWedge = nullptr;
}

void FakeAgent::remintCardPathsSwapped()
{
    Q_ASSERT(m_cardObject != nullptr && m_card2Object != nullptr);
    m_connection.unregisterObject(m_cardPath);
    m_connection.unregisterObject(m_card2Path);
    std::swap(m_cardPath, m_card2Path);
    m_connection.registerObject(m_cardPath, m_cardObject);
    m_connection.registerObject(m_card2Path, m_card2Object);
    // Each reader keeps ITS card object; only the path that names it moved.
    m_readerAdaptor->setCard(QDBusObjectPath(m_cardPath));
    m_reader2Adaptor->setCard(QDBusObjectPath(m_card2Path));
}

// --- reference-out-parameter introspection ---------------------------------
// Lives at the bottom of this file because seven of these classes are declared
// in it, so this is the first point where all fifteen are complete types.
QList<const QMetaObject*> adaptorMetaObjects()
{
    return {
        &WedgedPropertiesAdaptor::staticMetaObject, &ObjectManagerAdaptor::staticMetaObject,
        &ManagerAdaptor::staticMetaObject,          &Config1Adaptor::staticMetaObject,
        &ReaderAdaptor::staticMetaObject,           &CardAdaptor::staticMetaObject,
        &CredentialsAdaptor::staticMetaObject,      &Pkcs11Adaptor::staticMetaObject,
        &FakeOperationAdaptor::staticMetaObject,    &FakeSignAdaptor::staticMetaObject,
        &FakeSignBatchAdaptor::staticMetaObject,    &FakeIdentityAdaptor::staticMetaObject,
        &FakePhotoAdaptor::staticMetaObject,        &FakeCertificatesAdaptor::staticMetaObject,
        &FakeCredentialsAdaptor::staticMetaObject,
    };
}

QList<QByteArray> adaptorReferenceOutParameterTypes()
{
    QList<QByteArray> out;
    for (const QMetaObject* mo : adaptorMetaObjects()) {
        // From methodOffset(): the adaptor's OWN methods, skipping the ones
        // QObject and QDBusAbstractAdaptor contribute.
        for (int i = mo->methodOffset(); i < mo->methodCount(); ++i) {
            const QList<QByteArray> params = mo->method(i).parameterTypes();
            for (const QByteArray& type : params) {
                // A surviving `&` means moc did not normalize it away, which it
                // does for every `const T&` -- so this is an output parameter.
                if (type.endsWith('&')) {
                    out.append(type);
                }
            }
        }
    }
    return out;
}

} // namespace LibreSCRS::AgentClient::Fakes

#include "FakeAgent.moc"
