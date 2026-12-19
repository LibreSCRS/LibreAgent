// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The public API driven over a minimal in-process TransportSeam fake (NOT the
// FakeAgent — no bus, no wire): pins the PinVerb/SignOptions -> request
// mapping the client performs, the entry-refusal / availability-sweep
// terminal behavior, registry discovery through the seam, and the
// pimpl/value-semantics contract of the exported QObjects.

#include <LibreSCRS/AgentClient/AgentCard.h>
#include <LibreSCRS/AgentClient/AgentClient.h>
#include <LibreSCRS/AgentClient/AgentOperation.h>
#include <LibreSCRS/AgentClient/AgentReader.h>

#include "ClientTestAccess.h"
#include "TransportSeam.h"

#include <QEventLoop>
#include <QThread>
#include <QTimer>
#include <QElapsedTimer>
#include <QCoreApplication>
#include <QHash>
#include <QVariant>
#include <QVariantList>
#include <QVariantMap>

#include <fcntl.h>
#include <unistd.h>

#include <functional>
#include <gtest/gtest.h>
#include <expected>
#include <memory>
#include <optional>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>

using namespace LibreSCRS::AgentClient;

// ---- pimpl / value semantics ---------------------------------------------------

static_assert(!std::is_copy_constructible_v<AgentClient> && !std::is_copy_assignable_v<AgentClient>);
static_assert(!std::is_copy_constructible_v<AgentReader> && !std::is_copy_assignable_v<AgentReader>);
static_assert(!std::is_copy_constructible_v<AgentCard> && !std::is_copy_assignable_v<AgentCard>);
static_assert(!std::is_copy_constructible_v<AgentOperation> && !std::is_copy_assignable_v<AgentOperation>);
// The photo payload is move-only end to end (FdHandle), never copied.
static_assert(!std::is_copy_constructible_v<PhotoItem> && std::is_move_constructible_v<PhotoItem>);
static_assert(!std::is_copy_constructible_v<OperationPayload> && std::is_move_constructible_v<OperationPayload>);

namespace {

class FakeTransportSeam : public TransportSeam
{
public:
    // ---- knobs -----------------------------------------------------------
    bool available = true;
    bool installed = true;
    RegistrySnapshot snapshot;
    QStringList featureTokens; // TransportSeam::features()
    QString version;           // TransportSeam::agentVersion()
    QVariantMap config;        // TransportSeam::configSnapshot()
    /// Engaged -> every setConfig/resetConfig answers this instead of
    /// applying (the named-refusal pass-through).
    std::optional<SyncError> configRefusal;
    /// Engaged -> importCscaMasterList answers this instead of importState.
    std::optional<SyncError> importRefusal;
    CscaAnchorState importState;
    std::vector<int> importedFds;
    QString nextOperationId; // empty -> refuse entry with entryError
    SeamError entryError;
    std::optional<TerminalSnapshot> terminal;                 // ctor lost-Finished recovery read
    std::function<std::optional<OperationPayload>()> recover; // GetResult recovery pull

    // ---- recorded --------------------------------------------------------
    struct StartRecord
    {
        QString cardId;
        OperationRequest::Method method = OperationRequest::Method::ReadIdentity;
        QString certId;
        QString pinId;
        QString verb;
        QVariantMap options;
        QByteArray keyIdentity;
        bool documentValid = false;
    };
    std::vector<StartRecord> starts;
    std::vector<QString> cancelled;
    std::vector<std::pair<QString, QVariant>> configWrites;
    std::vector<QString> configResets;
    /// Card ids handed to warmCertificates(), in call order. The fake records
    /// and does nothing else: the debounce is a TRANSPORT obligation (only a
    /// transport knows when its own entry call finished), so a seam fake that
    /// swallowed the second call would be asserting a contract that does not
    /// live at this layer.
    std::vector<QString> warmed;
    struct DerRecord
    {
        QString readerId;
        QString certId;
        quint64 token = 0;
        DerListener* listener = nullptr;
    };
    std::vector<DerRecord> derRequests;

    // ---- live wiring -----------------------------------------------------
    RegistryListener* registry = nullptr;
    QHash<PropertyListener*, QString> propertySubscriptions;
    QHash<OperationListener*, QString> operationSubscriptions;

    // TransportSeam
    void setRegistryListener(RegistryListener* listener) override
    {
        registry = listener;
    }
    [[nodiscard]] bool probeAvailability() override
    {
        return available;
    }
    int installedProbes = 0;
    [[nodiscard]] bool agentInstalled() override
    {
        ++installedProbes;
        return installed;
    }
    /// Knob: an installed-but-stopped agent that startAgent() brings up.
    bool startable = false;
    int startCalls = 0;
    /// Runs inside startAgent(), once: where the real transport's wait pumps
    /// a local event loop that anything queued meanwhile runs from.
    std::function<void()> whileStarting;
    [[nodiscard]] AgentStartResult startAgent() override
    {
        ++startCalls;
        if (auto during = std::exchange(whileStarting, {})) {
            during();
        }
        if (available) {
            return AgentStartResult::Running;
        }
        if (!installed) {
            return AgentStartResult::NotInstalled;
        }
        if (!startable) {
            return AgentStartResult::Failed;
        }
        available = true;
        return AgentStartResult::Running;
    }
    [[nodiscard]] std::optional<RegistrySnapshot> fetchRegistry() override
    {
        if (!available) {
            return std::nullopt;
        }
        return snapshot;
    }
    [[nodiscard]] QStringList features() const override
    {
        return featureTokens;
    }
    [[nodiscard]] QString agentVersion() const override
    {
        return version;
    }
    // Config1: the public methods are thin forwards over these three, so the
    // fake records the mutations and serves a scripted map — enough to pin
    // the forwarding without re-modelling either wire's refusal policy, which
    // is a TRANSPORT obligation the integration and parity suites own.
    [[nodiscard]] QVariantMap configSnapshot() override
    {
        return config;
    }
    [[nodiscard]] std::optional<SyncError> setConfig(const QString& key, const QVariant& value) override
    {
        configWrites.push_back({key, value});
        if (configRefusal) {
            return configRefusal;
        }
        config.insert(key, value);
        return std::nullopt;
    }
    [[nodiscard]] std::optional<SyncError> resetConfig(const QString& key) override
    {
        configResets.push_back(key);
        return configRefusal;
    }
    /// Records the descriptor it was handed and answers the scripted state (or
    /// the scripted refusal). Enough to pin AgentClient's forwarding; whether
    /// a descriptor really crosses a wire is a TRANSPORT claim, and belongs
    /// where a real wire is involved (TransportParityTest).
    [[nodiscard]] std::expected<CscaAnchorState, SyncError> importCscaMasterList(int masterListFd) override
    {
        importedFds.push_back(masterListFd);
        if (importRefusal) {
            return std::unexpected(*importRefusal);
        }
        return importState;
    }
    // Not exercised by this seam-mapping corpus (no scenario here scripts
    // "layout-preview" or calls these); trivial stubs only to satisfy the
    // pure-virtual contract.
    [[nodiscard]] std::optional<LayoutResult> layoutVisualSignature(const QString& /*text*/, QRectF /*box*/) override
    {
        return std::nullopt;
    }
    [[nodiscard]] FdHandle appearanceFont() override
    {
        return {};
    }
    void subscribeProperties(const QString& objectId, ObjectKind /*kind*/, PropertyListener* listener) override
    {
        propertySubscriptions.insert(listener, objectId);
    }
    void unsubscribeProperties(const QString& /*objectId*/, PropertyListener* listener) override
    {
        propertySubscriptions.remove(listener);
    }
    quint64 requestProperties(const QString& /*objectId*/, ObjectKind /*kind*/, PropertyListener* /*listener*/) override
    {
        return ++m_token;
    }
    [[nodiscard]] StartOutcome startOperation(const QString& cardId, OperationRequest request) override
    {
        StartRecord record;
        record.cardId = cardId;
        record.method = request.method;
        record.certId = request.certId;
        record.pinId = request.pinId;
        record.verb = request.verb;
        record.options = request.options;
        record.keyIdentity = request.keyIdentity;
        record.documentValid = request.document.valid();
        starts.push_back(record);

        StartOutcome outcome;
        if (nextOperationId.isEmpty()) {
            outcome.error = entryError;
        } else {
            outcome.operationId = nextOperationId;
        }
        return outcome;
    }
    void subscribeOperation(const QString& operationId, OperationKind /*kind*/, OperationListener* listener) override
    {
        operationSubscriptions.insert(listener, operationId);
    }
    void unsubscribeOperation(const QString& /*operationId*/, OperationListener* listener) override
    {
        operationSubscriptions.remove(listener);
    }
    [[nodiscard]] std::optional<TerminalSnapshot> fetchOperationState(const QString& /*operationId*/) override
    {
        return terminal;
    }
    [[nodiscard]] std::optional<OperationPayload> fetchOperationResult(const QString& /*operationId*/,
                                                                       OperationKind /*kind*/) override
    {
        return recover ? recover() : std::nullopt;
    }
    void cancelOperation(const QString& operationId) override
    {
        cancelled.push_back(operationId);
    }
    void warmCertificates(const QString& cardId) override
    {
        warmed.push_back(cardId);
    }
    quint64 requestCertificateDer(const QString& readerId, const QString& certId, DerListener* listener) override
    {
        DerRecord record;
        record.readerId = readerId;
        record.certId = certId;
        record.token = ++m_token;
        record.listener = listener;
        derRequests.push_back(record);
        return record.token;
    }
    void cancelCertificateDer(quint64 token, DerListener* listener) override
    {
        Q_UNUSED(listener) // the fake mirrors the token-keyed production contract
        for (DerRecord& record : derRequests) {
            if (record.token == token) {
                record.listener = nullptr;
            }
        }
    }

    // ---- test drivers ------------------------------------------------------
    [[nodiscard]] OperationListener* soleOperationListener() const
    {
        EXPECT_EQ(operationSubscriptions.size(), 1);
        return operationSubscriptions.isEmpty() ? nullptr : operationSubscriptions.constBegin().key();
    }

private:
    quint64 m_token = 0;
};

RegistrySnapshot oneReaderOneCard()
{
    RegistrySnapshot snapshot;
    QVariantMap readerProps;
    readerProps.insert(QStringLiteral("Name"), QStringLiteral("Fake Reader"));
    readerProps.insert(QStringLiteral("HasCard"), true);
    readerProps.insert(QStringLiteral("Card"), QStringLiteral("/card/0"));
    snapshot.readers.append({QStringLiteral("/reader/0"), readerProps});

    QVariantMap cardProps;
    cardProps.insert(QStringLiteral("Capabilities"), 3u); // Pki | IdentityData
    cardProps.insert(QStringLiteral("PreReadAuthMethod"), QStringLiteral("Can"));
    cardProps.insert(QStringLiteral("Reader"), QStringLiteral("/reader/0"));
    snapshot.cards.append({QStringLiteral("/card/0"), cardProps});
    return snapshot;
}

struct ClientOnFake
{
    FakeTransportSeam* fake;             // owned by the client
    std::unique_ptr<AgentClient> client; // owns the fake

    explicit ClientOnFake(RegistrySnapshot snapshot = oneReaderOneCard())
    {
        auto owned = std::make_unique<FakeTransportSeam>();
        fake = owned.get();
        fake->snapshot = std::move(snapshot);
        client.reset(ClientTestAccess::create(std::move(owned)));
    }
};

void spinEventLoop()
{
    QCoreApplication::processEvents();
    QCoreApplication::processEvents();
}

} // namespace

// ---- registry discovery through the seam ---------------------------------------

TEST(SeamRegistry, DiscoversReadersAndCardsFromTheSnapshot)
{
    ClientOnFake h;
    ASSERT_TRUE(h.client->isAvailable());
    EXPECT_NE(h.client->agentState(), AgentState::Missing);

    ASSERT_EQ(h.client->readers().size(), 1);
    AgentReader* reader = h.client->readers().constFirst();
    EXPECT_EQ(reader->id(), QStringLiteral("/reader/0"));
    EXPECT_EQ(reader->name(), QStringLiteral("Fake Reader"));
    EXPECT_TRUE(reader->hasCard());
    EXPECT_EQ(reader->cardId(), QStringLiteral("/card/0"));

    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);
    EXPECT_EQ(reader->card(), card);
    EXPECT_EQ(card->readerId(), QStringLiteral("/reader/0"));
    EXPECT_EQ(card->capabilities(), (QStringList{QStringLiteral("Pki"), QStringLiteral("IdentityData")}));
    EXPECT_EQ(card->preReadAuth(), QStringLiteral("Can"));
}

TEST(SeamRegistry, UnavailableAgentYieldsInertClient)
{
    auto owned = std::make_unique<FakeTransportSeam>();
    owned->available = false;
    owned->installed = false;
    std::unique_ptr<AgentClient> client{ClientTestAccess::create(std::move(owned))};
    EXPECT_FALSE(client->isAvailable());
    EXPECT_EQ(client->agentState(), AgentState::Missing);
    EXPECT_TRUE(client->readers().isEmpty());
}

// The agent's state is read from views that repaint on every roster signal.
// Asking the bus each time ran a nested event loop inside those handlers; the
// state is learned once and kept current instead.
TEST(SeamAgentState, ReadingTheStateNeverReachesTheTransport)
{
    auto owned = std::make_unique<FakeTransportSeam>();
    owned->available = false;
    FakeTransportSeam* fake = owned.get();
    std::unique_ptr<AgentClient> client{ClientTestAccess::create(std::move(owned))};
    const int probesAtConstruction = fake->installedProbes;
    for (int i = 0; i < 5; ++i) {
        EXPECT_NE(client->agentState(), AgentState::Missing);
        EXPECT_EQ(client->agentState(), AgentState::Stopped);
    }
    EXPECT_EQ(fake->installedProbes, probesAtConstruction);
    EXPECT_EQ(fake->startCalls, 0);
}

TEST(SeamAgentState, FollowsTheAgentAppearingAndVanishing)
{
    auto owned = std::make_unique<FakeTransportSeam>();
    owned->available = false;
    owned->installed = false;
    FakeTransportSeam* fake = owned.get();
    std::unique_ptr<AgentClient> client{ClientTestAccess::create(std::move(owned))};
    EXPECT_EQ(client->agentState(), AgentState::Missing);

    // Installed since: still Missing until someone asks again.
    fake->installed = true;
    EXPECT_EQ(client->agentState(), AgentState::Missing);
    fake->available = true;
    client->refreshDiscovery();
    EXPECT_EQ(client->agentState(), AgentState::Ready);

    fake->available = false;
    fake->registry->onServiceUnregistered();
    EXPECT_EQ(client->agentState(), AgentState::Stopped);
    EXPECT_NE(client->agentState(), AgentState::Missing);

    fake->installed = false;
    client->refreshDiscovery();
    EXPECT_EQ(client->agentState(), AgentState::Missing);
}

// "Try again" is the only path a settings view takes after the agent was down,
// and its snapshot from then is empty. No registration notification is
// guaranteed to follow the start, so the refresh itself must say "read again".
TEST(SeamAgentState, ARefreshThatStartsTheAgentAsksForANewSnapshot)
{
    auto owned = std::make_unique<FakeTransportSeam>();
    owned->available = false;
    owned->startable = true;
    std::unique_ptr<AgentClient> client{ClientTestAccess::create(std::move(owned))};
    ASSERT_FALSE(client->isAvailable());
    int availability = 0;
    QStringList configKeys;
    QObject::connect(client.get(), &AgentClient::availabilityChanged, [&](bool) { ++availability; });
    QObject::connect(client.get(), &AgentClient::configChanged, [&](const QString& key) { configKeys.append(key); });

    client->refreshDiscovery();

    ASSERT_TRUE(client->isAvailable());
    EXPECT_EQ(availability, 1);
    ASSERT_EQ(configKeys.size(), 1);
    EXPECT_TRUE(configKeys.constFirst().isEmpty());

    // Already reachable: a second refresh re-reads the roster, nothing else.
    client->refreshDiscovery();
    EXPECT_EQ(availability, 1);
    EXPECT_EQ(configKeys.size(), 1);
}

/// Pumps a local loop the way the transport's start does, running @p call from
/// a timer that fires inside it -- a second click arriving mid-start.
void callFromTheStartsLoop(FakeTransportSeam* fake, std::function<void()> call)
{
    fake->whileStarting = [call = std::move(call)] {
        QEventLoop loop;
        QTimer::singleShot(0, &loop, [&] {
            call();
            loop.quit();
        });
        loop.exec();
    };
}

// The start waits in a local event loop, so the UI stays live and a second
// "Start service" click arrives inside the first. It must not ask the bus
// again: the start it wants is already asked for.
TEST(SeamAgentState, AStartRequestedDuringAStartAsksForNothingMore)
{
    auto owned = std::make_unique<FakeTransportSeam>();
    owned->available = false;
    owned->startable = true;
    FakeTransportSeam* fake = owned.get();
    std::unique_ptr<AgentClient> client{ClientTestAccess::create(std::move(owned))};
    int availability = 0;
    QObject::connect(client.get(), &AgentClient::availabilityChanged, [&](bool) { ++availability; });

    std::optional<AgentStartResult> nested;
    callFromTheStartsLoop(fake, [&] { nested = client->requestAgentStart(); });

    EXPECT_EQ(client->requestAgentStart(), AgentStartResult::Running);
    EXPECT_EQ(fake->startCalls, 1);
    ASSERT_TRUE(nested.has_value());
    EXPECT_EQ(*nested, AgentStartResult::Requested);
    EXPECT_EQ(client->agentState(), AgentState::Ready);
    EXPECT_EQ(availability, 1);
}

// A start that ends in an exception is over all the same: the next one must
// reach the transport rather than be taken for the start still in flight.
TEST(SeamAgentState, AStartThatThrowsDoesNotBlockTheNextOne)
{
    auto owned = std::make_unique<FakeTransportSeam>();
    owned->available = false;
    owned->startable = true;
    FakeTransportSeam* fake = owned.get();
    std::unique_ptr<AgentClient> client{ClientTestAccess::create(std::move(owned))};
    fake->whileStarting = [] { throw std::runtime_error("start aborted"); };

    EXPECT_THROW((void)client->requestAgentStart(), std::runtime_error);
    EXPECT_EQ(fake->startCalls, 1);

    EXPECT_EQ(client->requestAgentStart(), AgentStartResult::Running);
    EXPECT_EQ(fake->startCalls, 2);
    EXPECT_EQ(client->agentState(), AgentState::Ready);
}

// Every other way in starts the agent too -- a refresh, a configuration read
// -- and none of them may start a second one from inside the first.
TEST(SeamAgentState, NoCallMadeDuringAStartStartsAgain)
{
    struct Row
    {
        const char* name;
        std::function<void(AgentClient&)> call;
    };
    const Row rows[] = {
        {"refreshDiscovery", [](AgentClient& c) { c.refreshDiscovery(); }},
        {"configSnapshot", [](AgentClient& c) { EXPECT_TRUE(c.configSnapshot().isEmpty()); }},
        {"setConfigValue",
         [](AgentClient& c) {
             EXPECT_EQ(c.setConfigValue(QStringLiteral("DefaultLevel"), QStringLiteral("b-t")),
                       SyncError::CommunicationError);
         }},
    };
    for (const Row& row : rows) {
        auto owned = std::make_unique<FakeTransportSeam>();
        owned->available = false;
        owned->startable = true;
        FakeTransportSeam* fake = owned.get();
        std::unique_ptr<AgentClient> client{ClientTestAccess::create(std::move(owned))};
        bool ran = false;
        callFromTheStartsLoop(fake, [&] {
            row.call(*client);
            ran = true;
        });

        client->refreshDiscovery();

        EXPECT_TRUE(ran) << row.name;
        EXPECT_EQ(fake->startCalls, 1) << row.name;
        EXPECT_TRUE(fake->configWrites.empty()) << row.name;
        EXPECT_EQ(client->agentState(), AgentState::Ready) << row.name;
        EXPECT_TRUE(client->isAvailable()) << row.name;
    }
}

TEST(SeamAgentState, InstallHelpFollowsTheLanguage)
{
    const QString english = AgentClient::installHelpUrl(QLocale(QLocale::English));
    const QString serbian = AgentClient::installHelpUrl(QLocale(QStringLiteral("sr")));
    const QString latin = AgentClient::installHelpUrl(QLocale(QStringLiteral("sr@latin")));
    EXPECT_TRUE(english.startsWith(QStringLiteral("https://librescrs.github.io/user-guide/")));
    EXPECT_TRUE(serbian.startsWith(QStringLiteral("https://librescrs.github.io/sr/user-guide/")));
    EXPECT_EQ(latin, serbian);
}

TEST(SeamRegistry, ReadersAreSortedById)
{
    RegistrySnapshot snapshot;
    QVariantMap props;
    props.insert(QStringLiteral("Name"), QStringLiteral("B"));
    snapshot.readers.append({QStringLiteral("/reader/9"), props});
    props.insert(QStringLiteral("Name"), QStringLiteral("A"));
    snapshot.readers.append({QStringLiteral("/reader/1"), props});

    ClientOnFake h(std::move(snapshot));
    const QList<AgentReader*> readers = h.client->readers();
    ASSERT_EQ(readers.size(), 2);
    EXPECT_EQ(readers[0]->id(), QStringLiteral("/reader/1"));
    EXPECT_EQ(readers[1]->id(), QStringLiteral("/reader/9"));
}

// ---- Config1 -> seam forwarding -------------------------------------------------
//
// What only this layer can pin: the three public config methods are thin,
// verbatim forwards, the change notification re-broadcasts the seam callback,
// and a client with NO transport at all reports the never-arrived class
// rather than pretending an agent refused it. Which refusal a given key earns
// is a transport decision, exercised against the real wires in the
// integration and parity suites.

TEST(SeamConfig, PublicMethodsForwardVerbatimAndPassRefusalsBack)
{
    ClientOnFake h;
    h.fake->config.insert(QStringLiteral("DefaultLevel"), QStringLiteral("b-lt"));
    EXPECT_EQ(h.client->configSnapshot().value(QStringLiteral("DefaultLevel")).toString(), QStringLiteral("b-lt"));

    EXPECT_EQ(h.client->setConfigValue(QStringLiteral("DefaultReason"), QStringLiteral("approval")), std::nullopt);
    ASSERT_EQ(h.fake->configWrites.size(), 1U);
    EXPECT_EQ(h.fake->configWrites.front().first, QStringLiteral("DefaultReason"));
    EXPECT_EQ(h.fake->configWrites.front().second.toString(), QStringLiteral("approval"));

    h.fake->configRefusal = SyncError::NotAuthorized;
    const std::optional<SyncError> denied = h.client->setConfigValue(QStringLiteral("TslSources"), QVariantList{});
    ASSERT_TRUE(denied.has_value());
    EXPECT_EQ(*denied, SyncError::NotAuthorized);

    const std::optional<SyncError> deniedReset = h.client->resetConfigValue(QStringLiteral("TslSources"));
    ASSERT_TRUE(deniedReset.has_value());
    EXPECT_EQ(*deniedReset, SyncError::NotAuthorized);
    ASSERT_EQ(h.fake->configResets.size(), 1U);
    EXPECT_EQ(h.fake->configResets.front(), QStringLiteral("TslSources"));
}

TEST(SeamConfig, SeamNotificationReachesTheClientSignal)
{
    ClientOnFake h;
    QStringList announced;
    QObject::connect(h.client.get(), &AgentClient::configChanged, h.client.get(),
                     [&announced](const QString& key) { announced.append(key); });

    h.fake->registry->onConfigChanged(QStringLiteral("LastTsaUrl"));
    EXPECT_EQ(announced, QStringList{QStringLiteral("LastTsaUrl")});
}

TEST(SeamConfig, TransportLessClientReportsTheNeverArrivedClass)
{
    std::unique_ptr<AgentClient> client{ClientTestAccess::create(nullptr)};
    EXPECT_TRUE(client->configSnapshot().isEmpty());

    const std::optional<SyncError> write =
        client->setConfigValue(QStringLiteral("DefaultReason"), QStringLiteral("approval"));
    ASSERT_TRUE(write.has_value());
    EXPECT_EQ(*write, SyncError::CommunicationError)
        << "no transport means the write never arrived, which is not the same as a refusal";

    const std::optional<SyncError> reset = client->resetConfigValue(QStringLiteral("DefaultReason"));
    ASSERT_TRUE(reset.has_value());
    EXPECT_EQ(*reset, SyncError::CommunicationError);

    const auto imported = client->importCscaMasterList(0);
    ASSERT_FALSE(imported.has_value());
    EXPECT_EQ(imported.error(), SyncError::CommunicationError)
        << "an import with nowhere to go is the never-arrived class too — never a refusal the "
           "agent did not make";
}

// The import's forwarding, at the one layer where it is a forward and nothing
// else: the descriptor reaches the seam unmodified, an accepted state comes
// back verbatim, and a named refusal passes through as itself. Whether a
// descriptor really crosses a wire — and whether the two wires agree — is a
// TRANSPORT claim, and lives in TransportParityTest against both real ones.
TEST(SeamConfig, ImportForwardsTheDescriptorAndPassesBothOutcomesBack)
{
    ClientOnFake h;
    h.fake->importState.anchors = 212;
    h.fake->importState.issuers = 47;
    h.fake->importState.replayRefusalActive = true;

    const int fd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    ASSERT_GE(fd, 0);
    const auto accepted = h.client->importCscaMasterList(fd);
    ASSERT_TRUE(accepted.has_value());
    EXPECT_EQ(accepted->anchors, 212u);
    EXPECT_EQ(accepted->issuers, 47u);
    EXPECT_TRUE(accepted->replayRefusalActive);
    ASSERT_EQ(h.fake->importedFds.size(), 1U);
    EXPECT_EQ(h.fake->importedFds.front(), fd) << "the caller's descriptor reaches the seam unchanged";

    h.fake->importRefusal = SyncError::MasterListReplayed;
    const auto refused = h.client->importCscaMasterList(fd);
    ASSERT_FALSE(refused.has_value());
    EXPECT_EQ(refused.error(), SyncError::MasterListReplayed);
    ::close(fd);
}

// ---- SignOptions / PinVerb -> request mapping -----------------------------------

TEST(SeamMapping, SignOptionsMapToWireTokens)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    // A populated tsaUrl is gated on the "tsa-url" feature token
    // (AgentCard::startOperation) — script it so this test still exercises
    // the mapping into the wire-keyed options map, not the local refusal.
    h.fake->featureTokens = {QStringLiteral("tsa-url")};
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);

    SignOptions options;
    options.format = SignatureFormat::XAdES;
    options.level = SignatureLevel::BT;
    options.packaging = Packaging::Detached;
    options.tsaUrl = QStringLiteral("http://tsa.example");
    // displayName needs NO feature token, unlike the tsaUrl above: it is part
    // of the base sign-opts vocabulary both transports have always carried.
    options.displayName = QStringLiteral("invoice.pdf");
    options.extra.insert(QStringLiteral("reason"), QStringLiteral("approval"));

    FdHandle document{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    ASSERT_TRUE(document.valid());
    AgentOperation* op = card->sign(QStringLiteral("certid123"), std::move(document), options);
    ASSERT_NE(op, nullptr);
    EXPECT_FALSE(op->isFinished());

    ASSERT_EQ(h.fake->starts.size(), 1u);
    const auto& record = h.fake->starts.front();
    EXPECT_EQ(record.cardId, QStringLiteral("/card/0"));
    EXPECT_EQ(record.method, OperationRequest::Method::Sign);
    EXPECT_EQ(record.certId, QStringLiteral("certid123"));
    EXPECT_TRUE(record.documentValid);
    EXPECT_EQ(record.options.value(QStringLiteral("format")).toString(), QStringLiteral("xades"));
    EXPECT_EQ(record.options.value(QStringLiteral("level")).toString(), QStringLiteral("b-t"));
    EXPECT_EQ(record.options.value(QStringLiteral("packaging")).toString(), QStringLiteral("detached"));
    EXPECT_EQ(record.options.value(QStringLiteral("tsaUrl")).toString(), QStringLiteral("http://tsa.example"));
    EXPECT_EQ(record.options.value(QStringLiteral("displayName")).toString(), QStringLiteral("invoice.pdf"));
    // extra passes through untouched
    EXPECT_EQ(record.options.value(QStringLiteral("reason")).toString(), QStringLiteral("approval"));
}

TEST(SeamMapping, DefaultSignOptionsOmitOptionalKeys)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);

    FdHandle document{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    (void)card->sign(QStringLiteral("c"), std::move(document), SignOptions{});

    ASSERT_EQ(h.fake->starts.size(), 1u);
    const auto& record = h.fake->starts.front();
    EXPECT_EQ(record.options.value(QStringLiteral("format")).toString(), QStringLiteral("pades"));
    // The defaulted level is absent, not empty: on this wire an absent key
    // already means "apply the configured default", and an empty token is not
    // in the contract's requested-level group.
    EXPECT_FALSE(record.options.contains(QStringLiteral("level")));
    EXPECT_EQ(record.options.value(QStringLiteral("packaging")).toString(), QStringLiteral("enveloped"));
    EXPECT_FALSE(record.options.contains(QStringLiteral("tsaUrl")));
    EXPECT_FALSE(record.options.contains(QStringLiteral("displayName")));
    EXPECT_FALSE(record.options.contains(QStringLiteral("visualSignature")));
}

TEST(SeamMapping, AutoLevelOmitsTheKeyEntirely)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);

    SignOptions options; // level defaults to Auto
    options.format = SignatureFormat::CAdES;
    FdHandle document{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    (void)card->sign(QStringLiteral("c"), std::move(document), options);

    ASSERT_EQ(h.fake->starts.size(), 1u);
    const auto& record = h.fake->starts.front();
    EXPECT_FALSE(record.options.contains(QStringLiteral("level")));
    EXPECT_EQ(record.options.value(QStringLiteral("format")).toString(), QStringLiteral("cades"));
}

// Both sign entry points share signOptionsMap, and a batch carries ONE level
// for every document in it: a deployment configured for an archive-timestamped
// level turns a twelve-document batch into twelve archive timestamps and twelve
// timestamp round-trips. Correct — the deployment asked for that — but the
// batch path is where it costs the most, so it is pinned separately.
TEST(SeamMapping, AutoLevelOmitsTheKeyOnABatchRequestToo)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);

    h.fake->featureTokens = QStringList{QStringLiteral("batch-sign")}; // else refused locally, before the seam
    std::vector<BatchDocument> docs;
    docs.push_back({QStringLiteral("a.pdf"), FdHandle{::open("/dev/null", O_RDONLY | O_CLOEXEC)}});
    docs.push_back({QStringLiteral("b.pdf"), FdHandle{::open("/dev/null", O_RDONLY | O_CLOEXEC)}});
    (void)card->signBatch(QStringLiteral("c"), std::move(docs), SignOptions{});

    ASSERT_EQ(h.fake->starts.size(), 1u);
    EXPECT_FALSE(h.fake->starts.front().options.contains(QStringLiteral("level")));
}

// Deferring must REMOVE a colliding extra["level"], not merely skip the insert.
// signOptionsMap's contract is that the typed members override any same-named
// key in `extra`; skipping would silently invert that for `level` alone and let
// a caller-supplied token win over the typed decision to defer.
TEST(SeamMapping, AutoLevelRemovesACollidingExtraKey)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);

    SignOptions options; // Auto
    options.extra.insert(QStringLiteral("level"), QStringLiteral("b-b"));
    FdHandle document{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    (void)card->sign(QStringLiteral("c"), std::move(document), options);

    ASSERT_EQ(h.fake->starts.size(), 1u);
    EXPECT_FALSE(h.fake->starts.front().options.contains(QStringLiteral("level")));
}

TEST(SeamMapping, TypedSignOptionsOverrideCollidingExtraKeys)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);

    SignOptions options; // typed default: pades
    options.extra.insert(QStringLiteral("format"), QStringLiteral("evil"));
    FdHandle document{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    (void)card->sign(QStringLiteral("c"), std::move(document), options);

    EXPECT_EQ(h.fake->starts.front().options.value(QStringLiteral("format")).toString(), QStringLiteral("pades"));
}

// displayName follows tsaUrl's shape, not the level's: a populated typed value
// overrides a same-named `extra` key, and an empty one inserts nothing rather
// than REMOVING a colliding extra key. Both halves are pinned here because the
// second is the part a reader is likely to assume works the other way.
TEST(SeamMapping, TypedDisplayNameOverridesACollidingExtraKey)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);

    SignOptions options;
    options.displayName = QStringLiteral("typed.pdf");
    options.extra.insert(QStringLiteral("displayName"), QStringLiteral("from-extra.pdf"));
    FdHandle document{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    (void)card->sign(QStringLiteral("c"), std::move(document), options);

    ASSERT_EQ(h.fake->starts.size(), 1u);
    EXPECT_EQ(h.fake->starts.front().options.value(QStringLiteral("displayName")).toString(),
              QStringLiteral("typed.pdf"));

    SignOptions unnamed; // displayName left at its empty default
    unnamed.extra.insert(QStringLiteral("displayName"), QStringLiteral("from-extra.pdf"));
    FdHandle second{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    (void)card->sign(QStringLiteral("c"), std::move(second), unnamed);

    ASSERT_EQ(h.fake->starts.size(), 2u);
    EXPECT_EQ(h.fake->starts.back().options.value(QStringLiteral("displayName")).toString(),
              QStringLiteral("from-extra.pdf"));
}

TEST(SeamMapping, PinVerbsMapToWireTokens)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);

    (void)card->managePin(QStringLiteral("user:0x86"), PinVerb::Change);
    (void)card->managePin(QStringLiteral("user:0x86"), PinVerb::Unblock);
    const QByteArray keyA(32, '\x5a');
    const QByteArray keyB(32, '\xa5');
    (void)card->managePin(QStringLiteral("sign:0x87"), PinVerb::ActivatePin, ManagePinOptions{keyA});
    (void)card->managePin(QStringLiteral("sign:0x88"), PinVerb::ActivatePin, ManagePinOptions{keyB});
    (void)card->managePin(QStringLiteral("sign:0x89"), PinVerb::ActivatePin);

    ASSERT_EQ(h.fake->starts.size(), 5u);
    EXPECT_EQ(h.fake->starts[0].method, OperationRequest::Method::ManagePin);
    EXPECT_EQ(h.fake->starts[0].pinId, QStringLiteral("user:0x86"));
    EXPECT_EQ(h.fake->starts[0].verb, QStringLiteral("change"));
    EXPECT_TRUE(h.fake->starts[0].options.isEmpty()); // no secrets; activateKey is ActivatePin-only (below)
    EXPECT_EQ(h.fake->starts[1].verb, QStringLiteral("unblock"));
    EXPECT_TRUE(h.fake->starts[1].options.isEmpty()); // same as Change: activateKey never applies to Unblock
    EXPECT_EQ(h.fake->starts[2].verb, QStringLiteral("activate_pin"));
    EXPECT_EQ(h.fake->starts[2].pinId, QStringLiteral("sign:0x87"));
    // The wire's one structural ManagePin option actually reaches the request
    // — and only for ActivatePin (see ManagePinOptions's doc comment). Two
    // different keys on two calls ON PURPOSE: a build that stopped forwarding
    // the option fails at either; a build that sent a fixed value regardless
    // of the caller's argument fails at one of them. The third call names no
    // key, and sends no option at all.
    ASSERT_TRUE(h.fake->starts[2].options.contains(QStringLiteral("activateKey")));
    EXPECT_EQ(h.fake->starts[2].options.value(QStringLiteral("activateKey")).typeId(), QMetaType::QByteArray);
    EXPECT_EQ(h.fake->starts[2].options.value(QStringLiteral("activateKey")).toByteArray(), keyA);
    EXPECT_EQ(h.fake->starts[3].verb, QStringLiteral("activate_pin"));
    EXPECT_EQ(h.fake->starts[3].pinId, QStringLiteral("sign:0x88"));
    EXPECT_EQ(h.fake->starts[3].options.value(QStringLiteral("activateKey")).toByteArray(), keyB);
    EXPECT_EQ(h.fake->starts[4].verb, QStringLiteral("activate_pin"));
    EXPECT_TRUE(h.fake->starts[4].options.isEmpty());
}

TEST(SeamMapping, ReadMethodsMapToTheirRequests)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);

    (void)card->readIdentity();
    (void)card->getPhoto();
    (void)card->readCertificates();
    (void)card->listCredentials();
    const QByteArray key(32, '\x3c');
    (void)card->activateSigningKey(key);

    ASSERT_EQ(h.fake->starts.size(), 5u);
    EXPECT_EQ(h.fake->starts[0].method, OperationRequest::Method::ReadIdentity);
    EXPECT_EQ(h.fake->starts[1].method, OperationRequest::Method::GetPhoto);
    EXPECT_EQ(h.fake->starts[2].method, OperationRequest::Method::ReadCertificates);
    EXPECT_EQ(h.fake->starts[3].method, OperationRequest::Method::ListCredentials);
    EXPECT_EQ(h.fake->starts[4].method, OperationRequest::Method::ActivateSigningKey);
    EXPECT_EQ(h.fake->starts[4].keyIdentity, key);
}

// ---- entry refusal --------------------------------------------------------------

TEST(SeamEntryRefusal, MintsAFailedOperationWithQueuedFinished)
{
    ClientOnFake h;
    h.fake->nextOperationId.clear();
    h.fake->entryError.errorCode = ErrorCode::CapabilityMissing;
    h.fake->entryError.wireName = QStringLiteral("UnsupportedOnThisCard");
    h.fake->entryError.message = QStringLiteral("no photo on this card");

    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);
    AgentOperation* op = card->getPhoto();
    ASSERT_NE(op, nullptr); // never nullptr — the scrub's uniform failure surface

    // Polled state is terminal the moment the minting call returns...
    EXPECT_TRUE(op->isFinished());
    EXPECT_EQ(op->status(), OperationStatus::Error);
    EXPECT_EQ(op->errorCode(), ErrorCode::CapabilityMissing);
    EXPECT_EQ(op->callError(), CallError::None);
    EXPECT_EQ(op->messageFallback(), QStringLiteral("no photo on this card"));

    // ...but the signal is QUEUED so this late connect still receives it.
    int finishedCount = 0;
    QObject::connect(op, &AgentOperation::finished, op, [&finishedCount]() { ++finishedCount; });
    EXPECT_EQ(finishedCount, 0);
    spinEventLoop();
    EXPECT_EQ(finishedCount, 1);
}

TEST(SeamEntryRefusal, CallErrorRefusalsSurfaceOnCallError)
{
    ClientOnFake h;
    h.fake->nextOperationId.clear();
    h.fake->entryError.callError = CallError::InvalidArguments;
    h.fake->entryError.wireName = QStringLiteral("UnknownCredential");

    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);
    AgentOperation* op = card->managePin(QStringLiteral("stale:id"), PinVerb::Change);
    EXPECT_TRUE(op->isFinished());
    EXPECT_EQ(op->status(), OperationStatus::Error);
    EXPECT_EQ(op->callError(), CallError::InvalidArguments);
    EXPECT_EQ(op->errorCode(), ErrorCode::None);
}

// ---- live results and terminal recovery ------------------------------------------

TEST(SeamOperation, LiveResultThenFinishedYieldsPayloadAndSyncFinished)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();
    ASSERT_FALSE(op->isFinished());

    int finishedCount = 0;
    QObject::connect(op, &AgentOperation::finished, op, [&finishedCount]() { ++finishedCount; });

    OperationListener* listener = h.fake->soleOperationListener();
    ASSERT_NE(listener, nullptr);

    OperationPayload payload;
    payload.kind = OperationKind::Identity;
    FieldGroup group;
    group.key = QStringLiteral("personal");
    Field field;
    field.key = QStringLiteral("surname");
    field.value = QStringLiteral("Doe");
    group.fields.append(field);
    payload.identity.append(group);
    listener->onResult(std::move(payload));

    listener->onFinished(OperationStatus::Ok, ErrorCode::None, QString(), QString());
    // Live terminal: the consumer is connected — synchronous emit, no spin.
    EXPECT_EQ(finishedCount, 1);
    EXPECT_TRUE(op->isFinished());
    EXPECT_EQ(op->status(), OperationStatus::Ok);
    ASSERT_EQ(op->identityResult().size(), 1);
    EXPECT_EQ(op->identityResult().first().fields.first().value, QStringLiteral("Doe"));
}

// ---- stall bound -----------------------------------------------------------------

namespace {
bool spinUntil(const std::function<bool()>& done, int ms)
{
    QElapsedTimer clock;
    clock.start();
    while (!done() && clock.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(2);
    }
    return done();
}
} // namespace

TEST(SeamStall, AnAgentThatGoesQuietIsGivenUpAndCancelled)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentOperation* op = h.client->card(QStringLiteral("/card/0"))->readIdentity();
    op->setStallBudget(80);
    int finished = 0;
    QObject::connect(op, &AgentOperation::finished, op, [&finished]() { ++finished; });

    // Progress keeps it alive past one budget...
    OperationListener* listener = h.fake->soleOperationListener();
    ASSERT_NE(listener, nullptr);
    for (int i = 0; i < 3; ++i) {
        QThread::msleep(40);
        listener->onPhaseChanged(OperationPhase::Reading);
        QCoreApplication::processEvents();
    }
    EXPECT_EQ(finished, 0);

    // ...silence does not.
    ASSERT_TRUE(spinUntil([&] { return finished == 1; }, 2000));
    EXPECT_EQ(op->status(), OperationStatus::Error);
    EXPECT_EQ(op->callError(), CallError::Timeout);
    EXPECT_EQ(op->errorCode(), ErrorCode::None);
    ASSERT_EQ(h.fake->cancelled.size(), 1U);
    EXPECT_EQ(h.fake->cancelled.front(), QStringLiteral("/op/1"));

    // A terminal arriving after the give-up changes nothing.
    listener->onFinished(OperationStatus::Ok, ErrorCode::None, QString(), QString());
    EXPECT_EQ(finished, 1);
}

TEST(SeamStall, APersonAtThePromptStopsTheClock)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentOperation* op = h.client->card(QStringLiteral("/card/0"))->readIdentity();
    op->setStallBudget(60);
    OperationListener* listener = h.fake->soleOperationListener();
    ASSERT_NE(listener, nullptr);

    listener->onPhaseChanged(OperationPhase::AwaitingConsent);
    EXPECT_FALSE(spinUntil([&] { return op->isFinished(); }, 300));
    listener->onPhaseChanged(OperationPhase::Authenticating);
    EXPECT_FALSE(spinUntil([&] { return op->isFinished(); }, 300));
    EXPECT_TRUE(h.fake->cancelled.empty());

    // Back to machine work: bounded again.
    listener->onPhaseChanged(OperationPhase::Signing);
    EXPECT_TRUE(spinUntil([&] { return op->isFinished(); }, 2000));
    EXPECT_EQ(op->callError(), CallError::Timeout);
}

// Waiting behind another operation on the same reader is not a stall: the agent
// said so. Only the next report from the agent starts the clock again.
TEST(SeamStall, AQueuedReportStopsTheClockAndTheNextPhaseRestartsIt)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentOperation* op = h.client->card(QStringLiteral("/card/0"))->readIdentity();
    op->setStallBudget(60);
    OperationListener* listener = h.fake->soleOperationListener();
    ASSERT_NE(listener, nullptr);

    listener->onPhaseChanged(OperationPhase::Queued);
    EXPECT_FALSE(spinUntil([&] { return op->isFinished(); }, 300)) << "five budgets of silence while queued";
    EXPECT_TRUE(h.fake->cancelled.empty());

    listener->onPhaseChanged(OperationPhase::Connecting);
    EXPECT_TRUE(spinUntil([&] { return op->isFinished(); }, 2000));
    EXPECT_EQ(op->callError(), CallError::Timeout);
}

// The protection the queued report must not remove: an agent that holds its name
// and never reports anything at all is still given up on.
TEST(SeamStall, AnAgentThatNeverReportsAnythingIsStillGivenUp)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentOperation* op = h.client->card(QStringLiteral("/card/0"))->readIdentity();
    op->setStallBudget(60);

    EXPECT_TRUE(spinUntil([&] { return op->isFinished(); }, 2000));
    EXPECT_EQ(op->callError(), CallError::Timeout);
    ASSERT_EQ(h.fake->cancelled.size(), 1U);
}

// D-Bus: a phase emitted before the client subscribed is read back with the
// terminal state. It reaches the consumer through phaseChanged on the next turn
// of the loop (a consumer connects after the constructor returns), and it stops
// the clock like any live report.
TEST(SeamStall, AQueuedPhaseReadBackAtConstructionIsPublishedAndStopsTheClock)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    h.fake->terminal = TerminalSnapshot{false, OperationStatus::Error, ErrorCode::None, OperationPhase::Queued};
    AgentOperation* op = h.client->card(QStringLiteral("/card/0"))->readIdentity();
    op->setStallBudget(60);
    std::vector<OperationPhase> seen;
    QObject::connect(op, &AgentOperation::phaseChanged, op, [&seen](OperationPhase phase) { seen.push_back(phase); });

    EXPECT_FALSE(op->isFinished());
    ASSERT_TRUE(spinUntil([&] { return !seen.empty(); }, 1000));
    EXPECT_EQ(seen, (std::vector<OperationPhase>{OperationPhase::Queued}));
    EXPECT_FALSE(spinUntil([&] { return op->isFinished(); }, 300)) << "queued: the clock is stopped";
}

// The deferred publication of a read-back phase never overtakes the live stream:
// if a newer phase arrived before the loop turned, only that one is seen.
TEST(SeamStall, ALivePhaseBeforeTheDeferredReadBackIsNeverFollowedByTheOlderOne)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    h.fake->terminal = TerminalSnapshot{false, OperationStatus::Error, ErrorCode::None, OperationPhase::Queued};
    AgentOperation* op = h.client->card(QStringLiteral("/card/0"))->readIdentity();
    std::vector<OperationPhase> seen;
    QObject::connect(op, &AgentOperation::phaseChanged, op, [&seen](OperationPhase phase) { seen.push_back(phase); });

    h.fake->soleOperationListener()->onPhaseChanged(OperationPhase::Reading);
    spinEventLoop();
    EXPECT_EQ(seen, (std::vector<OperationPhase>{OperationPhase::Reading}));
}

// ...and never after the operation has finished: the controller contract is that
// every phase arrives before `finished`.
TEST(SeamStall, AFinishBeforeTheDeferredReadBackLeavesNoPhaseAfterIt)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    h.fake->terminal = TerminalSnapshot{false, OperationStatus::Error, ErrorCode::None, OperationPhase::Queued};
    AgentOperation* op = h.client->card(QStringLiteral("/card/0"))->readIdentity();
    int phases = 0;
    int finished = 0;
    QObject::connect(op, &AgentOperation::phaseChanged, op, [&phases](OperationPhase) { ++phases; });
    QObject::connect(op, &AgentOperation::finished, op, [&finished]() { ++finished; });

    h.fake->soleOperationListener()->onFinished(OperationStatus::Cancelled, ErrorCode::None, QString(), QString());
    spinEventLoop();
    EXPECT_EQ(finished, 1);
    EXPECT_EQ(phases, 0) << "no phaseChanged after finished";
}

TEST(SeamStall, ZeroTurnsTheBoundOff)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentOperation* op = h.client->card(QStringLiteral("/card/0"))->readIdentity();
    op->setStallBudget(40);
    op->setStallBudget(0);
    EXPECT_FALSE(spinUntil([&] { return op->isFinished(); }, 300));
    EXPECT_TRUE(h.fake->cancelled.empty());
}

TEST(SeamOperation, LostResultIsRecoveredThroughTheSeamPull)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    h.fake->recover = []() -> std::optional<OperationPayload> {
        OperationPayload payload;
        payload.kind = OperationKind::Certificates;
        CertificateInfo info;
        info.id = QStringLiteral("cert1");
        payload.certificates.append(info);
        return payload;
    };
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readCertificates();

    OperationListener* listener = h.fake->soleOperationListener();
    listener->onFinished(OperationStatus::Ok, ErrorCode::None, QString(), QString());

    EXPECT_TRUE(op->isFinished());
    EXPECT_EQ(op->status(), OperationStatus::Ok);
    ASSERT_EQ(op->certificatesResult().size(), 1);
    EXPECT_EQ(op->certificatesResult().first().id, QStringLiteral("cert1"));
}

TEST(SeamOperation, UnrecoverableLostResultFailsLoud)
{
    // Finished Ok with no delivered result and nothing to recover must NOT
    // masquerade as a silent empty success (the lifted contract).
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();

    h.fake->soleOperationListener()->onFinished(OperationStatus::Ok, ErrorCode::None, QString(), QString());

    EXPECT_TRUE(op->isFinished());
    EXPECT_EQ(op->status(), OperationStatus::Error);
    EXPECT_EQ(op->errorCode(), ErrorCode::CommunicationError);
}

TEST(SeamOperation, CredentialsSoftFailKeepsRealTerminalWithRecoveredResult)
{
    // A credentials attempt that finishes Error (invalidPin) still delivers
    // its result; the recovery pull must run for the ERROR terminal too and
    // the REAL terminal (not CommunicationError) must be reported.
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    h.fake->recover = []() -> std::optional<OperationPayload> {
        OperationPayload payload;
        payload.kind = OperationKind::Credentials;
        payload.pinResult.outcome = CredentialOutcome::InvalidPin;
        payload.pinResult.retriesLeft = 2;
        return payload;
    };
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->managePin(QStringLiteral("user:0x86"), PinVerb::Change);

    h.fake->soleOperationListener()->onFinished(OperationStatus::Error, ErrorCode::CredentialWrong, QString(),
                                                QString());

    EXPECT_TRUE(op->isFinished());
    EXPECT_EQ(op->status(), OperationStatus::Error);
    EXPECT_EQ(op->errorCode(), ErrorCode::CredentialWrong); // NOT rewritten to CommunicationError
    EXPECT_EQ(op->pinResult().outcome, CredentialOutcome::InvalidPin);
    ASSERT_TRUE(op->pinResult().retriesLeft.has_value());
    EXPECT_EQ(*op->pinResult().retriesLeft, 2);
}

TEST(SeamOperation, CtorRecoveryTerminalizesAnAlreadyFinishedOperation)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    h.fake->terminal = TerminalSnapshot{true, OperationStatus::Ok, ErrorCode::None};
    h.fake->recover = []() -> std::optional<OperationPayload> {
        OperationPayload payload;
        payload.kind = OperationKind::Identity;
        FieldGroup group;
        group.key = QStringLiteral("g");
        Field field;
        field.key = QStringLiteral("f");
        field.value = QStringLiteral("v");
        group.fields.append(field);
        payload.identity.append(group);
        return payload;
    };
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();

    // Polled state is already terminal when the minting call returns; the
    // signal arrives queued for the late-connecting consumer.
    EXPECT_TRUE(op->isFinished());
    EXPECT_EQ(op->status(), OperationStatus::Ok);
    int finishedCount = 0;
    QObject::connect(op, &AgentOperation::finished, op, [&finishedCount]() { ++finishedCount; });
    spinEventLoop();
    EXPECT_EQ(finishedCount, 1);
    EXPECT_EQ(op->identityResult().size(), 1);
}

TEST(SeamOperation, PhaseUpdatesAreStoredAndRelayed)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();

    OperationPhase seenPhase = OperationPhase::Created;
    QObject::connect(op, &AgentOperation::phaseChanged, op, [&](OperationPhase phase) { seenPhase = phase; });

    h.fake->soleOperationListener()->onPhaseChanged(OperationPhase::Reading);
    EXPECT_EQ(seenPhase, OperationPhase::Reading);
}

// Wire tolerance policy (see ClientCodec.h's file comment): OperationPhase is
// wire-frozen append-only, so a future agent may report a phase value this
// build does not name yet. The codec/D-Bus layer carries it through raw with
// no rejection; AgentOperation is the STATEFUL layer that decides what an
// unrecognised value means: the signal still fires, but the held/public
// phase never
// regresses to the unrecognised value — it holds the last known-good phase.
TEST(SeamOperation, UnknownPhaseHoldsLastKnownPhaseButStillEmits)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();

    OperationPhase seenPhase = OperationPhase::Created;
    int phaseChangedCount = 0;
    QObject::connect(op, &AgentOperation::phaseChanged, op, [&](OperationPhase phase) {
        ++phaseChangedCount;
        seenPhase = phase;
    });

    // A real, known phase first, to establish a "last known" baseline.
    h.fake->soleOperationListener()->onPhaseChanged(OperationPhase::Reading);
    EXPECT_EQ(seenPhase, OperationPhase::Reading);

    // A future value this build does not name (past Queued=8).
    h.fake->soleOperationListener()->onPhaseChanged(static_cast<OperationPhase>(99));
    EXPECT_EQ(phaseChangedCount, 2) << "the signal must still fire on an unrecognised phase";
    EXPECT_EQ(seenPhase, OperationPhase::Reading) << "the signal's own phase argument must not regress either";
}

// Wire tolerance policy: OperationStatus is wire-frozen append-only too, so a
// future agent's terminal outcome may carry a status value this build does
// not name. AgentOperation treats an unrecognised value as Error — never
// surfaced as an unnamed enumerator via the public status() getter.
TEST(SeamOperation, UnknownTerminalStatusIsTreatedAsError)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();

    h.fake->soleOperationListener()->onFinished(static_cast<OperationStatus>(7), ErrorCode::None, QString(), QString());
    EXPECT_TRUE(op->isFinished());
    EXPECT_EQ(op->status(), OperationStatus::Error);
}

TEST(SeamOperation, CancelForwardsToTheSeam)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/7");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();
    op->cancel();
    ASSERT_EQ(h.fake->cancelled.size(), 1u);
    EXPECT_EQ(h.fake->cancelled.front(), QStringLiteral("/op/7"));
}

TEST(SeamOperation, PhotosAreTakenOnce)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->getPhoto();

    OperationPayload payload;
    payload.kind = OperationKind::Photo;
    PhotoItem item;
    item.key = QStringLiteral("personal:photo");
    item.fd = FdHandle{::open("/dev/null", O_RDONLY | O_CLOEXEC)};
    payload.photos.push_back(std::move(item));
    OperationListener* listener = h.fake->soleOperationListener();
    listener->onResult(std::move(payload));
    listener->onFinished(OperationStatus::Ok, ErrorCode::None, QString(), QString());

    std::vector<PhotoItem> photos = op->takePhotos();
    ASSERT_EQ(photos.size(), 1u);
    EXPECT_EQ(photos[0].key, QStringLiteral("personal:photo"));
    EXPECT_TRUE(photos[0].fd.valid());
    EXPECT_TRUE(op->takePhotos().empty()); // move-out semantics: gone after the first take
}

// ---- best-effort certificate warm ---------------------------------------------------
//
// This seam fake sits ABOVE both transports, so what these two cases pin is
// exactly what the CLIENT emits: which seam verb a warm reaches, with which
// card id, and -- the part that matters most -- what it does NOT do. Whether a
// warm then reaches a given WIRE is a transport question, pinned once per wire
// and jointly by the parity corpus.

TEST(SeamWarm, WarmForwardsTheCardIdToTheSeam)
{
    ClientOnFake h;
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);

    card->warmCertificates();

    ASSERT_EQ(h.fake->warmed.size(), 1u);
    EXPECT_EQ(h.fake->warmed.front(), QStringLiteral("/card/0"));
    // A warm is NOT a method entry: it must not travel the minting path, so
    // the seam's own operation-entry verb stays untouched.
    EXPECT_TRUE(h.fake->starts.empty());
}

// The leak contract, at the layer that can actually see it. Operations are
// parented to the card and nothing in this library ever deletes one early, so
// an operation minted for a warm -- which by definition has no consumer to
// finish, read or cancel it -- would live, subscribed, until the card died.
// The public API therefore mints none at all, and this asserts the absence
// directly (child count) rather than by inspecting a return value that does
// not exist.
TEST(SeamWarm, WarmMintsNoOperationAndLeavesNoSubscription)
{
    ClientOnFake h;
    // Scripted so that IF a warm ever did route through the minting path, it
    // would mint a live, subscribed operation rather than an entry failure --
    // i.e. this scenario is armed to catch the regression, not blind to it.
    h.fake->nextOperationId = QStringLiteral("/op/warm");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);
    const qsizetype childrenBefore = card->children().size();

    card->warmCertificates();
    card->warmCertificates();

    EXPECT_EQ(card->children().size(), childrenBefore);
    EXPECT_TRUE(h.fake->operationSubscriptions.isEmpty());
    spinEventLoop();
    EXPECT_EQ(card->children().size(), childrenBefore);
    EXPECT_TRUE(h.fake->operationSubscriptions.isEmpty());

    // Both calls reached the seam: the debounce is a transport obligation and
    // is deliberately NOT applied here (see FakeTransportSeam::warmed).
    EXPECT_EQ(h.fake->warmed.size(), 2u);

    // The armed script really would have minted something -- proof that the
    // child-count assertions above are discriminating and not vacuous.
    AgentOperation* real = card->readCertificates();
    ASSERT_NE(real, nullptr);
    EXPECT_GT(card->children().size(), childrenBefore);
}

// ---- availability sweep -----------------------------------------------------------

TEST(SeamAvailability, AgentVanishTerminalizesInFlightOperationsLoudly)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();

    bool finishedFired = false;
    OperationStatus statusAtFinish = OperationStatus::Ok;
    ErrorCode codeAtFinish = ErrorCode::None;
    CallError callAtFinish = CallError::None;
    QObject::connect(op, &AgentOperation::finished, op, [&]() {
        finishedFired = true;
        statusAtFinish = op->status();
        codeAtFinish = op->errorCode();
        callAtFinish = op->callError();
    });

    bool sawUnavailable = false;
    QObject::connect(h.client.get(), &AgentClient::availabilityChanged, h.client.get(),
                     [&](bool available) { sawUnavailable = !available; });

    // The agent drops off the transport: the sweep must fire finished
    // SYNCHRONOUSLY (the operation is deleted with its card right after).
    h.fake->registry->onServiceUnregistered();

    EXPECT_TRUE(finishedFired);
    EXPECT_EQ(statusAtFinish, OperationStatus::Cancelled);
    EXPECT_EQ(codeAtFinish, ErrorCode::CommunicationError);
    EXPECT_EQ(callAtFinish, CallError::AgentUnavailable);
    EXPECT_TRUE(sawUnavailable);
    EXPECT_FALSE(h.client->isAvailable());
    EXPECT_TRUE(h.client->readers().isEmpty());
    EXPECT_EQ(h.client->card(QStringLiteral("/card/0")), nullptr);
}

TEST(SeamAvailability, CardRemovalTerminalizesItsOperations)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();

    bool finishedFired = false;
    ErrorCode codeAtFinish = ErrorCode::None;
    QObject::connect(op, &AgentOperation::finished, op, [&]() {
        finishedFired = true;
        codeAtFinish = op->errorCode();
    });

    QString changedId;
    QObject::connect(h.client.get(), &AgentClient::cardChanged, h.client.get(),
                     [&](const QString& objectId) { changedId = objectId; });

    h.fake->registry->onCardRemoved(QStringLiteral("/card/0"));

    EXPECT_TRUE(finishedFired);
    EXPECT_EQ(codeAtFinish, ErrorCode::CardRemoved);
    EXPECT_EQ(changedId, QStringLiteral("/card/0"));
    EXPECT_EQ(h.client->card(QStringLiteral("/card/0")), nullptr);
    EXPECT_TRUE(h.client->isAvailable()); // the agent itself is still there
}

// ---- certificateDer ---------------------------------------------------------------

TEST(SeamCertificateDer, DeliversDerAsynchronously)
{
    ClientOnFake h;
    AgentOperation* op = h.client->certificateDer(QStringLiteral("/reader/0"), QStringLiteral("certid"));
    ASSERT_NE(op, nullptr);
    EXPECT_FALSE(op->isFinished());

    ASSERT_EQ(h.fake->derRequests.size(), 1u);
    const auto& request = h.fake->derRequests.front();
    EXPECT_EQ(request.readerId, QStringLiteral("/reader/0"));
    EXPECT_EQ(request.certId, QStringLiteral("certid"));
    ASSERT_NE(request.listener, nullptr);

    int finishedCount = 0;
    QObject::connect(op, &AgentOperation::finished, op, [&finishedCount]() { ++finishedCount; });

    DerOutcome outcome;
    outcome.der = QByteArray("\x30\x82", 2);
    request.listener->onCertificateDer(request.token, std::move(outcome));

    EXPECT_EQ(finishedCount, 1);
    EXPECT_EQ(op->status(), OperationStatus::Ok);
    EXPECT_EQ(op->certificateDerResult(), QByteArray("\x30\x82", 2));
}

TEST(SeamCertificateDer, UnavailableAgentFailsTheOperation)
{
    auto owned = std::make_unique<FakeTransportSeam>();
    owned->available = false;
    FakeTransportSeam* fake = owned.get();
    std::unique_ptr<AgentClient> client{ClientTestAccess::create(std::move(owned))};

    AgentOperation* op = client->certificateDer(QStringLiteral("/reader/0"), QStringLiteral("certid"));
    EXPECT_TRUE(op->isFinished());
    EXPECT_EQ(op->status(), OperationStatus::Error);
    EXPECT_EQ(op->callError(), CallError::AgentUnavailable);
    EXPECT_TRUE(fake->derRequests.empty()); // never touched the transport

    int finishedCount = 0;
    QObject::connect(op, &AgentOperation::finished, op, [&finishedCount]() { ++finishedCount; });
    spinEventLoop();
    EXPECT_EQ(finishedCount, 1); // queued, like every pre-return terminal
}

TEST(SeamCertificateDer, FailedFetchCarriesTheMappedError)
{
    ClientOnFake h;
    AgentOperation* op = h.client->certificateDer(QStringLiteral("/reader/0"), QStringLiteral("nope"));
    const auto& request = h.fake->derRequests.front();

    DerOutcome outcome;
    outcome.error.errorCode = ErrorCode::KeyNotFound;
    outcome.error.wireName = QStringLiteral("KeyNotFound");
    request.listener->onCertificateDer(request.token, std::move(outcome));

    EXPECT_TRUE(op->isFinished());
    EXPECT_EQ(op->status(), OperationStatus::Error);
    EXPECT_EQ(op->errorCode(), ErrorCode::KeyNotFound);
}

// ---- the named-wire-error axis reaching the public getter -------------------------
//
// The classification half of this coverage (which error NAMES map to which
// enumerator, and which failures carry no name at all) is in SyncErrorTest.cpp.
// What is proven here is the CARRY: that a name settled at the seam survives
// every route to AgentOperation::syncError(), and that the routes with no name
// leave it disengaged rather than inventing one.

TEST(SeamSyncError, EntryRefusalCarriesTheNameToTheOperation)
{
    ClientOnFake h;
    h.fake->nextOperationId.clear();
    h.fake->entryError.callError = CallError::InvalidArguments;
    h.fake->entryError.syncError = SyncError::UnknownCredential;
    h.fake->entryError.wireName = QStringLiteral("UnknownCredential");

    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    ASSERT_NE(card, nullptr);
    AgentOperation* op = card->managePin(QStringLiteral("stale:id"), PinVerb::Change);
    ASSERT_TRUE(op->isFinished());
    // The two existing axes are unchanged...
    EXPECT_EQ(op->callError(), CallError::InvalidArguments);
    EXPECT_EQ(op->errorCode(), ErrorCode::None);
    // ...and the name is now reachable alongside them.
    ASSERT_TRUE(op->syncError().has_value());
    EXPECT_EQ(*op->syncError(), SyncError::UnknownCredential);
}

// The refusal that shares UnknownCredential's CallError bucket. Run as its own
// case rather than folded into the one above so a regression that hardwires ONE
// value through the carry cannot pass both.
TEST(SeamSyncError, TheOtherNameInTheSameBucketArrivesAsItself)
{
    ClientOnFake h;
    h.fake->nextOperationId.clear();
    h.fake->entryError.callError = CallError::InvalidArguments;
    h.fake->entryError.syncError = SyncError::InvalidRequest;

    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->managePin(QStringLiteral("amb:id"), PinVerb::Change);
    ASSERT_TRUE(op->syncError().has_value());
    EXPECT_EQ(*op->syncError(), SyncError::InvalidRequest);
    EXPECT_EQ(op->callError(), CallError::InvalidArguments); // still the same bucket
}

TEST(SeamSyncError, AnEntryRefusalWithNoNameLeavesItDisengaged)
{
    ClientOnFake h;
    h.fake->nextOperationId.clear();
    // A purely local, caller-side argument refusal: no wire exchange happened
    // and no wire vocabulary was borrowed.
    h.fake->entryError.callError = CallError::InvalidArguments;

    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->managePin(QStringLiteral("id"), PinVerb::Change);
    ASSERT_TRUE(op->isFinished());
    EXPECT_EQ(op->callError(), CallError::InvalidArguments);
    EXPECT_FALSE(op->syncError().has_value());
}

// The certificateDer route does NOT go through failEntry — the terminal is
// emitted straight from the asynchronous DER delivery — so it needs its own
// case or the carry would be untested on exactly the path a public-data
// consumer uses.
TEST(SeamSyncError, CertificateDerFailureCarriesTheName)
{
    ClientOnFake h;
    AgentOperation* op = h.client->certificateDer(QStringLiteral("/reader/0"), QStringLiteral("nope"));
    ASSERT_EQ(h.fake->derRequests.size(), 1u);
    const auto& request = h.fake->derRequests.front();

    DerOutcome outcome;
    outcome.error.errorCode = ErrorCode::KeyNotFound;
    outcome.error.syncError = SyncError::KeyNotFound;
    request.listener->onCertificateDer(request.token, std::move(outcome));

    ASSERT_TRUE(op->isFinished());
    EXPECT_EQ(op->errorCode(), ErrorCode::KeyNotFound);
    ASSERT_TRUE(op->syncError().has_value());
    EXPECT_EQ(*op->syncError(), SyncError::KeyNotFound);
}

// The second name on that same route, which a public-data consumer splits from
// the first: an absent card rather than an absent certificate.
TEST(SeamSyncError, CertificateDerCarriesTheAbsentCardNameToo)
{
    ClientOnFake h;
    AgentOperation* op = h.client->certificateDer(QStringLiteral("/reader/0"), QStringLiteral("certid"));
    const auto& request = h.fake->derRequests.front();

    DerOutcome outcome;
    outcome.error.errorCode = ErrorCode::UnsupportedCard;
    outcome.error.syncError = SyncError::UnknownCard;
    request.listener->onCertificateDer(request.token, std::move(outcome));

    ASSERT_TRUE(op->syncError().has_value());
    EXPECT_EQ(*op->syncError(), SyncError::UnknownCard);
}

TEST(SeamSyncError, ASuccessfulCertificateDerCarriesNoName)
{
    ClientOnFake h;
    AgentOperation* op = h.client->certificateDer(QStringLiteral("/reader/0"), QStringLiteral("certid"));
    const auto& request = h.fake->derRequests.front();

    DerOutcome outcome;
    outcome.der = QByteArray("\x30\x82", 2);
    request.listener->onCertificateDer(request.token, std::move(outcome));

    ASSERT_EQ(op->status(), OperationStatus::Ok);
    EXPECT_FALSE(op->syncError().has_value());
}

// The third arm of a public-data consumer's split, and the one that is NOT a
// wire name: an unreachable agent, discriminated by the CallError alone.
TEST(SeamSyncError, AnUnreachableAgentCarriesNoNameOnTheDerRoute)
{
    auto owned = std::make_unique<FakeTransportSeam>();
    owned->available = false;
    std::unique_ptr<AgentClient> client{ClientTestAccess::create(std::move(owned))};

    AgentOperation* op = client->certificateDer(QStringLiteral("/reader/0"), QStringLiteral("certid"));
    ASSERT_TRUE(op->isFinished());
    EXPECT_EQ(op->callError(), CallError::AgentUnavailable);
    EXPECT_FALSE(op->syncError().has_value());
}

// An operation that DID start and then failed reports the numeric taxonomy; the
// named vocabulary belongs to method entry and public-data fetches, so a
// terminal on a running operation must not manufacture one.
TEST(SeamSyncError, AnAsynchronousTerminalCarriesNoName)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();
    OperationListener* listener = h.fake->soleOperationListener();
    ASSERT_NE(listener, nullptr);

    listener->onFinished(OperationStatus::Error, ErrorCode::CardRemoved, QString(), QStringLiteral("card gone"));

    ASSERT_TRUE(op->isFinished());
    EXPECT_EQ(op->errorCode(), ErrorCode::CardRemoved);
    EXPECT_FALSE(op->syncError().has_value());
}

TEST(SeamSyncError, TheAgentVanishSweepCarriesNoName)
{
    ClientOnFake h;
    h.fake->nextOperationId = QStringLiteral("/op/1");
    AgentCard* card = h.client->card(QStringLiteral("/card/0"));
    AgentOperation* op = card->readIdentity();

    bool sawDisengaged = false;
    QObject::connect(op, &AgentOperation::finished, op, [&]() { sawDisengaged = !op->syncError().has_value(); });

    h.fake->registry->onServiceUnregistered();
    EXPECT_TRUE(sawDisengaged);
}

// ---- refresh discovery --------------------------------------------------------------

TEST(SeamRefresh, RefreshReconcilesAvailabilityAndRegistry)
{
    auto owned = std::make_unique<FakeTransportSeam>();
    owned->available = false;
    FakeTransportSeam* fake = owned.get();
    std::unique_ptr<AgentClient> client{ClientTestAccess::create(std::move(owned))};
    EXPECT_FALSE(client->isAvailable());

    // The agent appears without a liveness notification (a missed signal):
    // a manual refresh must reconcile from the transport itself.
    fake->available = true;
    fake->snapshot = oneReaderOneCard();

    bool sawAvailable = false;
    int readersChangedCount = 0;
    QObject::connect(client.get(), &AgentClient::availabilityChanged, client.get(),
                     [&](bool available) { sawAvailable = available; });
    QObject::connect(client.get(), &AgentClient::readersChanged, client.get(),
                     [&readersChangedCount]() { ++readersChangedCount; });

    client->refreshDiscovery();

    EXPECT_TRUE(sawAvailable);
    EXPECT_TRUE(client->isAvailable());
    EXPECT_GE(readersChangedCount, 1);
    EXPECT_EQ(client->readers().size(), 1);
}
