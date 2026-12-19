// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
//
// A scripted in-process agent peer on a temp AF_UNIX listening socket, for
// exercising the socket transport end-to-end: it speaks the real wire —
// requests decoded by the Wire server-role parseRequest, replies/events
// built by the Wire server-role encoders (makeReply/makeErrorReply/
// makeSignRecoveryReply/toCbor), so every byte it emits is canonical by
// construction — but is driven entirely by test scripting hooks, mirroring
// the D-Bus FakeAgent's scripting surface where the two wires overlap (one
// scenario description can drive both fakes).
//
// Threading: a plain QObject driven by QSocketNotifiers on whatever thread
// it lives on. The socket transport under test waits for replies with a
// blocking deadline poll (its documented anti-reentrancy discipline), so the
// suites host this fake on a worker thread with its own event loop — the
// same two-thread arrangement the D-Bus suites' Harness uses for the same
// reason — and marshal every scripting call onto that thread.

#include "FakeCertFields.h" // the scripted cert `fields` dict, in one shape both fakes accept
#include "FakeConfig.h"     // the Config1 property set both fakes serve, in one shape

#include <LibreSCRS/Agent/KeyIdentity.h>
#include <LibreSCRS/Agent/wire/FrameReassembler.h>
#include <LibreSCRS/Agent/wire/Messages.h>
#include <LibreSCRS/Agent/wire/UniqueFd.h>

#include <QByteArray>
#include <QList>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariantMap>

#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

class QSocketNotifier;

namespace LibreSCRS::AgentClient::Fakes {

/// One scripted certificate a ReadCertificates operation returns.
struct FakeSocketCert
{
    QString certId;
    bool signingCapable = false;
    QString subjectCn;
    QString issuerCn;
    QString notBefore;
    QString notAfter;
    quint32 keyUsageBits = 0;
    QStringList extendedKeyUsageOids;
    QStringList chainSubjectCns;
    quint32 trustStatus = 255; ///< 255 = Unknown; 5 = Revoked, 6 = OfflineUnverified.
    /// Tokens riding the "security" fields-group, mirroring trustStatus (e.g.
    /// {"revoked"} for trustStatus=5). Empty by default.
    QStringList securityStatus;
    /// Any OTHER field group the real agent emits -- the group vocabulary is
    /// defined by the wire contract (cert-info's `fields` map in
    /// wire/librescrs-agent.cddl), not re-listed here. The five cells the
    /// members above stand for are derived from those members, so scripting the
    /// SAME cell here as well is pointless rather than harmful -- the derived
    /// value wins. Twin of FakeCert::extraFields.
    Fakes::FakeCertFieldGroups extraFields;
    /// cert-info `pairing`. Twin of FakeCert::pairing.
    LibreSCRS::Agent::CertPairing pairing = LibreSCRS::Agent::CertPairing::NoKey;
    /// cert-info `keyIdentity`: the key the certificate offers; absent names none.
    std::optional<LibreSCRS::Agent::KeyIdentityBytes> keyIdentity;
};

/// One scripted progressive field group: the ordered payload of ONE
/// "OpIdentityGroup" event. Distinct from the final Wire::IdentityResult map
/// (unordered on the wire) precisely because streaming order is the thing
/// this event exists to carry — an explicit ordered list is the only way to
/// pin "these groups arrive in THIS order", mirroring FakeIdentityGroup (the
/// D-Bus fake's twin struct).
struct FakeSocketIdentityGroup
{
    QString key;
    std::map<std::string, LibreSCRS::Agent::Wire::IdentityField> fields;
};

/// One scripted credential record a ListCredentials operation returns.
struct FakeSocketCredRecord
{
    QString id;
    QString label;
    QString kind = QStringLiteral("user");
    QString state = QStringLiteral("operational");
    bool canChange = true;
    std::optional<int> retriesLeft;
    bool unblockable = false;
    std::vector<LibreSCRS::Agent::KeyIdentityBytes> protects; ///< cred-record `protects`
    std::optional<QString> unblockedBy;                       ///< cred-record `unblockedBy`
};

class FakeSocketAgent : public QObject
{
    Q_OBJECT
public:
    struct Config
    {
        QString socketPath; ///< REQUIRED — the temp path to bind.
        QString agentVersion = QStringLiteral("0.0-fake");
        /// HelloAck feature tokens; drop "credentials" to script an agent
        /// predating the credential request family.
        QStringList features = {QStringLiteral("credentials")};
        QString readerName = QStringLiteral("Fake");
        /// reader-state's label. An empty model publishes the name, as the
        /// agent does for a name it cannot shorten.
        QString readerModel;
        QString readerInterface = QStringLiteral("unknown");
        quint32 capabilities = 0;
        bool hasCard = true;
        QString preReadAuth = QStringLiteral("None"); ///< None | Mrz | Can
        // card-state's cardType/atr -- empty (default) models the ambiguous/
        // not-yet-known cardType case, or an agent predating this surface
        // (both keys simply absent from the encoded map either way).
        QString cardType;
        QString atrHex;
        int operationDelayMs = 5; ///< delay before an op fires its result/finished events
        /// OperationPhase values sent as op-progress right after op-started, in
        /// order, before the delayed events: scripts an agent that announces
        /// "queued" and then says nothing.
        std::vector<quint32> announcePhases;
        quint32 finalStatus = 0; ///< 0 Ok / 1 Cancelled / 2 Error
        quint32 finalErrorCode = 0;
        bool raceResultBeforeReturn = false; ///< fire the op's events synchronously, right after op-started
        /// With raceResultBeforeReturn: write op-started and every frame of the
        /// op as ONE send, so the client's single read absorbs them together
        /// (a frame with a passed fd flushes the burst first, keeping order).
        bool opFramesInOneBurst = false;
        bool suppressResult = false;  ///< finish Ok WITHOUT the result event AND with nothing to recover
        bool signRecoverable = false; ///< Sign: SUPPRESS the result event but serve GetSignResult (the
                                      ///< deterministic lost-result recovery window)
        bool failMethodEntry = false; ///< card methods answer an err-info at entry (no op minted)
        LibreSCRS::Agent::Wire::SyncError entryError = LibreSCRS::Agent::Wire::SyncError::UnsupportedOnThisCard;
        /// ReadTokenInfo's Identity1-shaped result carries a present-but-EMPTY
        /// "token" group instead of the scripted label/serial_number/
        /// manufacturer fields — the unsupported/best-effort-miss plugin
        /// case, a SUCCESS with zero fields (never an error).
        bool tokenInfoEmpty = false;
        bool credEntryError = false; ///< the id-bearing mutations answer the scripted err at entry
        LibreSCRS::Agent::Wire::SyncError credEntryErrorName = LibreSCRS::Agent::Wire::SyncError::UnknownCredential;
        bool wedgeGetState = false; ///< GetState never answers (models a wedged discovery)
        /// Answer GetState with the real reply IMMEDIATELY FOLLOWED by a
        /// non-canonical frame, written as ONE batch (a single send) so the
        /// client's one pump absorbs both frames together.
        bool nonCanonicalAfterStateReply = false;
        QByteArray photoBytes; ///< bytes the GetPhoto result memfd carries ("personal:photo")
        QByteArray signArtifactBytes = QByteArrayLiteral("FAKE-SOCKET-ARTIFACT");
        /// Override the fixed Sign meta script (default nullopt preserves the
        /// historical {"pades","b-lta",true,true}). Scriptable so a
        /// cross-transport test can request IDENTICAL values from both fakes.
        std::optional<LibreSCRS::Agent::Wire::SignMeta> signMetaOverride;
        /// SignBatch: from THIS 0-based row index onward (inclusive), every
        /// row's artifact is a ZERO-LENGTH memfd and its code is
        /// batchHaltErrorCode — the SAME per-row halt-code convention the
        /// real agent's op-result-ready freezes (see FakeAgent::Config's
        /// identically-named fields, the D-Bus twin). -1 (default) means no
        /// halt: every row succeeds with signArtifactBytes/signMeta.
        int batchHaltAtIndex = -1;
        quint32 batchHaltErrorCode = 0;
        QByteArray certDerBytes;         ///< GetCertDer success bytes
        bool certDerKeyNotFound = false; ///< GetCertDer answers err KeyNotFound instead
        /// GetCertDer answers a well-formed reply carrying an arm that does not
        /// answer this request (an Ack). A reply outside the request's
        /// contract, which the peer named nothing about — the socket-wire twin
        /// of the D-Bus fake's certDerEmptyReply.
        bool certDerUnexpectedArm = false;
        QList<FakeSocketCert> certScript;
        /// The `keys` a certificate listing carries beside certScript.
        std::vector<LibreSCRS::Agent::Wire::KeyInfo> keys;
        /// Key identities this fake cuts to 31 bytes in every frame it sends,
        /// after encoding: the one way to put an identity the typed wire
        /// cannot hold (a key-identity is 32 bytes by type) on the socket, so
        /// a suite can show the client refusing it.
        std::vector<LibreSCRS::Agent::KeyIdentityBytes> truncateOnWire;
        LibreSCRS::Agent::Wire::CredentialOutcome credOutcome = LibreSCRS::Agent::Wire::CredentialOutcome::Ok;
        bool credBlocked = false;
        std::optional<int> credRetriesLeft;
        std::optional<std::string> credPinStateAfter; ///< cred-result `pinStateAfter`
        QList<FakeSocketCredRecord> credRecords;
        /// LayoutVisual's scripted reply — see FakeAgent::Config's
        /// identically-named fields (the D-Bus twin); a cross-transport
        /// parity test scripts both fakes to the SAME values.
        double layoutFontSize = 9.5;
        double layoutLineHeight = 11.4;
        QStringList layoutLines = {QStringLiteral("Signed by"), QStringLiteral("John Doe")};
        bool layoutClipped = false;
        /// GetAppearanceFont's scripted bytes, served as a fresh anonymous
        /// fd per call.
        QByteArray appearanceFontBytes = QByteArrayLiteral("FAKE-LIBERATION-SANS-TTF");
        /// Ordered per-group sequence a ReadIdentity op streams via
        /// "OpIdentityGroup" events BEFORE its op-result-ready (see
        /// FakeSocketIdentityGroup's own doc comment for why this is an
        /// explicit ordered list). Empty (default) streams nothing — every
        /// pre-existing test is unaffected. When non-empty, fireOperation's
        /// Identity arm also switches from the historical fixed two-field
        /// script to the UNION of this list, so the eventual result always
        /// matches what streamed. Combine with raceResultBeforeReturn to
        /// model a client that subscribes too late to observe ANY of them
        /// (mirrors the D-Bus fake's own late-subscriber race).
        QList<FakeSocketIdentityGroup> identityGroupScript;
        /// The Config1 property set this fake serves on GetConfig, keyed by
        /// the ten wire spellings and valued in the canonical client-side
        /// shape — the SAME map FakeAgent::Config::config takes (see
        /// defaultAgentConfig()), so a parity scenario scripts one and hands
        /// it to both fakes. Also the RESET target: the fake snapshots it at
        /// construction and ResetConfig(key) restores that entry.
        QVariantMap config = defaultAgentConfig();
        /// Refuse every config MUTATION with this named sync-error instead of
        /// applying it — the authorization/validation half of the refusal
        /// vocabulary a client can only observe (the structural
        /// unknown-key / read-only-key policy is enforced for real). Disengaged
        /// (default) applies the real policy. Mirrors
        /// FakeAgent::Config::configMutationError.
        std::optional<LibreSCRS::Agent::Wire::SyncError> configMutationError;
        /// Encode `TslSources` as an array of MAPS {url, lotl, eager} rather
        /// than the canonical array of fixed-width ARRAYS. Both are lawful: the
        /// socket grammar types a config value as bare `any` (unlike D-Bus's
        /// typed `a(sbb)`), so the client — not the wire — is what
        /// guarantees consumers one shape. This knob is how that normalization
        /// gets tested against a shape it does not itself emit.
        bool structuredSourcesAsMaps = false;
        /// The anchor-state dict an accepted ImportCscaMasterList answers
        /// with, in the canonical client-side shape — the SAME map
        /// FakeAgent::Config::cscaAnchorState takes (see
        /// defaultCscaAnchorState()), so a parity scenario scripts one and
        /// hands it to both fakes. Re-encoded here into the typed
        /// `csca-anchor-state` reply arm; an ABSENT key stays absent on the
        /// wire, which is how an undated master list is scripted.
        QVariantMap cscaAnchorState = defaultCscaAnchorState();
        /// Refuse every import with this named sync-error instead of accepting
        /// it. Mirrors FakeAgent::Config::cscaImportError, which spells the
        /// same thing as a D-Bus error SHORT NAME because that wire refuses
        /// with an error reply rather than an err-info token.
        std::optional<LibreSCRS::Agent::Wire::SyncError> cscaImportError;
    };

    explicit FakeSocketAgent(Config config, QObject* parent = nullptr);
    ~FakeSocketAgent() override;

    [[nodiscard]] bool listening() const;
    [[nodiscard]] QString socketPath() const;
    [[nodiscard]] Config& config();

    /// Stop accepting AND unbind (unlink) the socket path — the agent is gone
    /// from this system until relisten().
    void stopListening();
    /// Re-bind + listen on the same path after stopListening().
    void relisten();
    /// Close every accepted connection (the agent process dying mid-session).
    void closeAllConnections();
    [[nodiscard]] int connectionCount() const;

    // ---- live scripting (event emission) ------------------------------------
    /// Insert/remove the card: CardAdded/CardRemoved plus the owning reader's
    /// PropertyChanged, mirroring the presence model's ordering.
    void setCardPresent(bool present);
    /// Change the card's capabilities and broadcast the PropertyChanged
    /// carrying the full new value.
    void emitCardCapabilitiesChanged(quint32 capabilities);
    /// Change the card's CardType and broadcast the PropertyChanged carrying
    /// the full new value -- the post-read authoritative update.
    void emitCardTypeChanged(const QString& cardType);
    /// Relabel the reader (another reader arrived or left beside it) and
    /// broadcast the Reader1 PropertyChanged carrying Model and Interface
    /// together, as the agent does.
    void emitReaderRelabelled(const QString& model, const QString& interfaceToken);
    void sendAgentQuiesced(quint32 reason);
    void sendAgentResumed(quint32 reason);
    /// AgentQuiesced, then the connections closed at once: the client reads
    /// the frame and the end of the stream in one pump.
    void sendAgentQuiescedThenClose(quint32 reason);
    /// Broadcast a "ConfigChanged" event for @p key with no client-side
    /// mutation behind it — the agent-internal change path (LastTsaUrl after
    /// a timestamped sign), the socket twin of FakeAgent::emitConfigChanged.
    void emitConfigChanged(const QString& key);
    /// Broadcast one frame whose body is well-formed-length but NON-CANONICAL
    /// CBOR (a non-shortest-form integer) — must fail the client closed.
    void sendNonCanonicalFrame();
    /// Send op-progress with @p phase for the most recently minted operation.
    void sendProgress(quint32 phase);

    // ---- captures -----------------------------------------------------------
    [[nodiscard]] int operationCount() const;
    [[nodiscard]] int cancelledOperationCount() const;
    [[nodiscard]] int getStateCount() const;
    /// How many LayoutVisual/GetAppearanceFont requests reached this
    /// fake — proves a client-side "layout-preview" feature-gate refusal
    /// never dialed the wire (mirrors getStateCount()'s own purpose).
    [[nodiscard]] int layoutCallCount() const;
    [[nodiscard]] int appearanceFontCallCount() const;
    [[nodiscard]] int listCredentialsCount() const;
    [[nodiscard]] int getSignResultCount() const;
    /// How many GetConfig / SetConfig+ResetConfig requests reached this fake.
    /// The mutation counter is what proves a client-side LOCAL refusal (a
    /// non-settable or unknown key, which this wire's `set-config` grammar
    /// cannot even encode) never dialed the wire at all — the same purpose
    /// layoutCallCount() serves for the layout-preview gate.
    [[nodiscard]] int getConfigCount() const;
    [[nodiscard]] int configMutationCount() const;
    /// The live config value behind @p key (empty when absent) — what the
    /// agent ACTUALLY stored, as distinct from what the client read back.
    [[nodiscard]] QVariant configValue(const QString& key) const;
    [[nodiscard]] QString lastSignCertId() const;
    [[nodiscard]] QByteArray lastSignInputBytes() const;
    [[nodiscard]] QVariantMap lastSignOptions() const;
    [[nodiscard]] QString lastSignBatchCertId() const;
    [[nodiscard]] QVariantMap lastSignBatchOptions() const;
    [[nodiscard]] QStringList lastSignBatchDisplayNames() const;
    [[nodiscard]] QList<QByteArray> lastSignBatchDocumentBytes() const;
    /// How many ImportCscaMasterList requests reached this fake — 0 proves a
    /// refusal was decided before the wire was dialed.
    [[nodiscard]] int cscaImportCallCount() const;
    /// The bytes the last import actually read off the received descriptor.
    [[nodiscard]] QByteArray lastImportedMasterList() const;
    [[nodiscard]] QString lastCertDerReader() const;
    [[nodiscard]] QString lastCertDerCertId() const;
    /// The `activateKey` field of the last ManagePin request this fake
    /// decoded off the wire (`Wire::ManagePin::activateKey`, the key's
    /// identity bytes — CDDL's `? activateKey: key-identity`): `nullopt` when
    /// the request carried no such field at all, engaged otherwise. Proves
    /// what actually crossed the SOCKET wire, as distinct from what the
    /// client emitted (the seam fake's job) or what a D-Bus a{sv} carried
    /// (the D-Bus FakeAgent's job) — the socket transport extracts this field
    /// from the client's option map before building the wire message, so
    /// this is the one place a regression in THAT extraction is observable.
    [[nodiscard]] std::optional<QByteArray> lastManagePinActivateKey() const;
    /// The SAME capture as `lastManagePinActivateKey()`, presented as a
    /// `QVariantMap` shaped exactly like `FakeAgent::lastManagePinOptions()`
    /// (D-Bus's natural request shape: the whole a{sv} options argument) —
    /// `{"activateKey": <value>}` when engaged, empty otherwise. Exists so a
    /// transport-parity scenario can assert the SAME request-content check
    /// against both fakes without branching on which transport it is driving.
    [[nodiscard]] QVariantMap lastManagePinOptions() const;
    /// The `key` of the last ActivateSigningKey request decoded off the wire;
    /// empty before one.
    [[nodiscard]] QByteArray lastActivateSigningKey() const;

private:
    struct Connection
    {
        LibreSCRS::Agent::Wire::UniqueFd fd;
        std::unique_ptr<QSocketNotifier> notifier;
        std::unique_ptr<LibreSCRS::Agent::Wire::FrameReassembler> reassembler;
    };
    // TokenInfo rides the SAME Identity1-shaped op-result-ready arm as
    // Identity (ReadTokenInfo mints NO new result shape) but fireOperation()
    // serves a DIFFERENT scripted field map for it — the "token" group.
    enum class OpKind : unsigned char { Identity, Photo, Certificates, Sign, Credentials, TokenInfo, SignBatch };
    struct Op
    {
        quint64 id = 0;
        OpKind kind = OpKind::Identity;
        Connection* connection = nullptr;
        bool fired = false;
        bool withRecords = false;      ///< Credentials: listing (true) vs mutation (false)
        bool retainedArtifact = false; ///< Sign: GetSignResult may still serve the artifact
        // SignBatch: the per-document display names captured off the LIVE
        // request (echoed back verbatim, mirroring the real agent) — NOT a
        // Config field like the halt point/code below, which the test author
        // DOES pre-script.
        QStringList batchDisplayNames;
    };

    void onAcceptable();
    void onConnectionReadable(Connection* connection);
    void closeConnection(Connection* connection);
    [[nodiscard]] bool isLive(Connection* connection) const;
    void handleRequest(Connection* connection, LibreSCRS::Agent::Wire::RequestEnvelope&& envelope,
                       std::vector<LibreSCRS::Agent::Wire::UniqueFd>& fds);
    void sendCbor(Connection* connection, const LibreSCRS::Agent::Wire::CborValue& value,
                  std::span<const int> passFds = {});
    /// Write pre-framed bytes verbatim (several frames as ONE send batch).
    void sendRawBatch(Connection* connection, std::span<const std::uint8_t> bytes);
    void broadcastCbor(const LibreSCRS::Agent::Wire::CborValue& value);
    void sendEntryError(Connection* connection, quint64 req, LibreSCRS::Agent::Wire::SyncError error);
    /// Mint + schedule a scripted op; answers op-started on @p connection.
    /// @p batchDisplayNames is SignBatch-only (see Op::batchDisplayNames).
    void mintOperation(Connection* connection, quint64 req, OpKind kind, bool withRecords,
                       QStringList batchDisplayNames = {});
    void fireOperation(quint64 opId);
    std::vector<std::uint8_t>* m_burst = nullptr; ///< sendCbor appends here while a burst is open
    [[nodiscard]] Op* findOperation(quint64 opId);
    [[nodiscard]] LibreSCRS::Agent::Wire::StateReply buildState() const;
    [[nodiscard]] LibreSCRS::Agent::Wire::CardState buildCardState() const;
    [[nodiscard]] LibreSCRS::Agent::Wire::ReaderState buildReaderState() const;
    [[nodiscard]] std::vector<LibreSCRS::Agent::Wire::CertInfo> buildCertList() const;
    [[nodiscard]] LibreSCRS::Agent::Wire::CredentialsResult buildCredentialsResult(bool withRecords) const;
    [[nodiscard]] LibreSCRS::Agent::Wire::SignMeta signMeta() const;

    Config m_config;
    LibreSCRS::Agent::Wire::UniqueFd m_listenFd;
    std::unique_ptr<QSocketNotifier> m_listenNotifier;
    std::vector<std::unique_ptr<Connection>> m_connections;
    std::vector<std::unique_ptr<Op>> m_operations;
    quint64 m_nextOpId = 0;
    int m_cancelledOps = 0;
    int m_getStateCalls = 0;
    int m_layoutCalls = 0;
    int m_appearanceFontCalls = 0;
    int m_listCredentialsCalls = 0;
    int m_getSignResultCalls = 0;
    int m_getConfigCalls = 0;
    int m_configMutationCalls = 0;
    /// Config::config as constructed — ResetConfig(key)'s restore target.
    QVariantMap m_configDefaults;
    bool m_hasListing = false;
    QStringList m_listedIds;
    QString m_lastSignCertId;
    QByteArray m_lastSignInputBytes;
    QVariantMap m_lastSignOptions;
    QString m_lastSignBatchCertId;
    QVariantMap m_lastSignBatchOptions;
    QStringList m_lastSignBatchDisplayNames;
    QList<QByteArray> m_lastSignBatchDocumentBytes;
    int m_cscaImportCalls = 0;
    QByteArray m_lastImportedMasterList;
    QString m_lastCertDerReader;
    QString m_lastCertDerCertId;
    std::optional<QByteArray> m_lastManagePinActivateKey;
    QByteArray m_lastActivateSigningKey;
};

} // namespace LibreSCRS::AgentClient::Fakes
