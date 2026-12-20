// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// OperationLauncher is the one place a card operation is assembled and queued
// for every host. Two properties are pinned here.
//
// Completeness: every dependency of every operation is filled from the core,
// the seams or the request. Each check binds the operation's Deps with a
// structured binding of its exact arity, so adding a member to a Deps stops
// this file compiling until the new member is checked here too -- and the
// check fails until the launcher fills it. A member with a default value is
// the case a compiler cannot see on its own.
//
// Launch: the operation runs on the reader's worker with the worker's holder,
// answers through the host's channel under the id the host was given, co-owns
// what an abandoned operation's unwind touches, honours the shutdown token,
// and a full reader queue is refused as RateLimited.
#include <LibreSCRS/Agent/AgentCore.h>
#include <LibreSCRS/Agent/Identity.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <LibreSCRS/Agent/operations/OperationArtifact.h>
#include <LibreSCRS/Agent/operations/OperationLauncher.h>
#include <LibreSCRS/Agent/operations/OperationManager.h>
#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <LibreSCRS/Auth/PaceSecretKind.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include "fakes/FakeAuthorizer.h"
#include "fakes/FakeCardViewSource.h"
#include "fakes/FakeCredentialDepositor.h"
#include "fakes/FakeCredentialManager.h"
#include "fakes/FakePrompter.h"
#include "fakes/ScratchDir.h"
#include "fakes/SigningCardFixture.h"
#include "operations/CardView.h"
#include "operations/FlowPrelude.h"

#include <LibreSCRS/Agent/backend/Authorizer.h>
#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <variant>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
using namespace std::chrono_literals;
namespace fs = std::filesystem;

namespace {

// Every card here is the signing card: an operation that resolves a key finds
// the one the requests name.
class NeutralResolver final : public CapabilityResolver
{
public:
    std::vector<std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>>
    resolveCandidates(std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) override
    {
        return candidates.empty() ? SigningCard::candidates() : candidates;
    }
    // Set before anything is launched: the card in the reader is this one.
    std::vector<std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>> candidates;
};

class StubReader final : public CardReader
{
public:
    ReadOutcome read(LibreSCRS::SmartCard::CardSession&, const CandidateList&, LibreSCRS::CancelToken,
                     GroupReadCallback = {}) override
    {
        ++reads;
        return outcome;
    }
    GroupSnapshot readTokenInfo(LibreSCRS::SmartCard::CardSession&, const CandidateList&,
                                LibreSCRS::CancelToken) override
    {
        return {};
    }
    // Set by a case before it launches anything; read on the reader's worker.
    ReadOutcome outcome;
    std::atomic<int> reads{0};
};

class StubCertReader final : public CertificateReader
{
public:
    CertReadOutcome read(const CardView&) override
    {
        return {};
    }
};

class StubTrustVerifier final : public TrustVerifier
{
public:
    TrustVerdict verify(std::span<const std::uint8_t>, std::span<const std::vector<std::uint8_t>>) override
    {
        return {};
    }
};

class StubSigner final : public Signer
{
public:
    SignOutcome sign(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&, const SignParams&, const ResolvedKey&,
                     LibreSCRS::Auth::CredentialProvider, LibreSCRS::CancelToken) override
    {
        return {};
    }
};

// A signer that asks for the card's access number, then, if it got one, for
// the signing PIN -- the two requests a real activation makes. The mapping of
// a refused request mirrors the terminal signing op: a cancel is Cancelled and
// anything else is a communication error, never AuthFailed (which would evict
// the cached secrets).
class CanThenPinSigner final : public Signer
{
public:
    SignOutcome sign(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&, const SignParams&, const ResolvedKey&,
                     LibreSCRS::Auth::CredentialProvider credentials, LibreSCRS::CancelToken) override
    {
        using Status = LibreSCRS::Auth::CredentialResult::Status;
        SignOutcome out;
        const auto can = credentials(LibreSCRS::Auth::AuthRequirement::forPaceSecret(
            LibreSCRS::Auth::PaceSecretKind::Can, LibreSCRS::LocalizedText{}));
        if (can.status != Status::Ok) {
            out.status = can.status == Status::UserCancelled ? SignOutcome::Status::Cancelled
                                                             : SignOutcome::Status::CommunicationError;
            return out;
        }
        const auto pin = credentials(LibreSCRS::Auth::AuthRequirement::forSigning());
        if (pin.status != Status::Ok) {
            out.status = pin.status == Status::UserCancelled ? SignOutcome::Status::Cancelled
                                                             : SignOutcome::Status::CommunicationError;
            return out;
        }
        out.status = SignOutcome::Status::Ok;
        out.signedDocumentBytes = {0xAA};
        return out;
    }
};

// What the operation sent back through the host's channel. Written on the
// reader's worker, read by the test thread.
struct ChannelRecord
{
    std::mutex mutex;
    std::vector<OperationStatus> finishes;
    std::vector<std::string> finishKeys;
    std::vector<ErrorCode> codes;
    int results{0};

    int finishCount()
    {
        std::lock_guard lk(mutex);
        return static_cast<int>(finishes.size());
    }
};

class RecordingChannel final : public OperationChannel
{
public:
    explicit RecordingChannel(std::shared_ptr<ChannelRecord> record) : m_record(std::move(record)) {}

    void emitPropertiesChanged() noexcept override {}
    void emitFinished(OperationStatus status, ErrorCode code, std::string_view msgKey,
                      std::string_view) noexcept override
    {
        std::lock_guard lk(m_record->mutex);
        m_record->finishes.push_back(status);
        m_record->codes.push_back(code);
        m_record->finishKeys.emplace_back(msgKey);
    }
    bool emitResult(const ResultPayload&) noexcept override
    {
        std::lock_guard lk(m_record->mutex);
        ++m_record->results;
        return true;
    }

private:
    std::shared_ptr<ChannelRecord> m_record;
};

constexpr const char* kReader = "reader-A";
const std::string kCardKey = "card-7";
const CallerToken kCaller{":1.5"};

class OperationLauncherTest : public ::testing::Test
{
protected:
    OperationLauncherTest()
    {
        core.emplace(
            resolver, authorizer, prompter, dir() / "agent.conf", dir() / "cache",
            [](const std::string&) -> std::optional<ReaderCard> { return std::nullopt; },
            [](const std::string&) -> std::optional<ObjectId> { return std::nullopt; });
        core->operationManager().setSessionFactoryForTest(
            [](const std::string& reader)
                -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
                return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(reader);
            });
        core->presenceModel().onReaderAdded(kReader);
        target = OperationTarget{
            .card = ReaderCard{.readerId = core->presenceModel().readerIdFor(kReader),
                               .readerName = kReader,
                               .cardKey = kCardKey},
            .caller = kCaller,
            .requester = "firefox",
        };
        launcher.emplace(*core, seams(), transportShare);
    }

    ~OperationLauncherTest() override
    {
        releaseWorker();
        launcher.reset();
        core.reset();
        fs::remove_all(dir());
    }

    const fs::path m_dir = LibreSCRS::Agent::Testing::makeScratchDir("libreagent-operation-launcher-");
    [[nodiscard]] const fs::path& dir() const
    {
        return m_dir;
    }

    OperationSeams seams()
    {
        return OperationSeams{
            .reader = reader,
            .cardViews = cardViews,
            .certReader = certReader,
            .trustVerifier = trustVerifier,
            .signer = signer,
            .credentials = credentials,
            .depositor = depositor,
        };
    }

    // A launcher whose signer is the one given; the rest is the fixture's.
    std::unique_ptr<OperationLauncher> launcherSigning(std::shared_ptr<Signer> with)
    {
        OperationSeams s = seams();
        s.signer = std::move(with);
        return std::make_unique<OperationLauncher>(*core, std::move(s), transportShare);
    }

    // The same card on the fixture's reader, or another card there.
    OperationTarget targetFor(const std::string& cardKey) const
    {
        OperationTarget other = target;
        other.card.cardKey = cardKey;
        return other;
    }

    OperationLauncher::ChannelFactory recordingChannel()
    {
        return [this](OperationId id, const std::shared_ptr<OperationState>& state) {
            ++channelsBuilt;
            builtIds.push_back(id);
            builtStates.push_back(state);
            return std::make_unique<RecordingChannel>(record);
        };
    }

    // Park the reader's worker inside a probe until releaseWorker(), so what is
    // launched meanwhile stays queued.
    void blockWorker()
    {
        auto started = std::make_shared<std::atomic<bool>>(false);
        ASSERT_TRUE(core->operationManager().enqueueOnReaderWorker(target.card.readerId, kReader,
                                                                   [started, gate = gate](CardSessionHolder&) {
                                                                       started->store(true);
                                                                       while (!gate->load()) {
                                                                           std::this_thread::sleep_for(1ms);
                                                                       }
                                                                   }));
        ASSERT_TRUE(waitFor([&] { return started->load(); })) << "the worker did not pick up the blocking probe";
    }

    void releaseWorker()
    {
        gate->store(true);
    }

    // Everything queued before this call has run once it returns.
    void drainWorker()
    {
        auto ran = std::make_shared<std::atomic<bool>>(false);
        // A full queue refuses the probe until the worker has made room.
        ASSERT_TRUE(waitFor([&] {
            return core->operationManager().enqueueOnReaderWorker(target.card.readerId, kReader,
                                                                  [ran](CardSessionHolder&) { ran->store(true); });
        })) << "the worker never made room";
        ASSERT_TRUE(waitFor([&] { return ran->load(); })) << "the worker did not drain";
    }

    template <class Predicate>
    static bool waitFor(Predicate done)
    {
        const auto start = std::chrono::steady_clock::now();
        while (!done()) {
            if (std::chrono::steady_clock::now() - start > 5s) {
                return false;
            }
            std::this_thread::sleep_for(2ms);
        }
        return true;
    }

    std::unique_ptr<CardSessionHolder> makeHolder()
    {
        return std::make_unique<CardSessionHolder>(
            kReader,
            [](const std::string& r)
                -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
                return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
            },
            // The card offers the key the requests name: the flow resolves it
            // before it asks the signer.
            [](std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) {
                return SigningCard::candidates();
            });
    }

    static SignParams someParams()
    {
        SignParams params;
        params.certId = SigningCard::certId();
        params.inputDocument = {0x25, 0x50, 0x44, 0x46};
        params.format = "pades";
        return params;
    }

    NeutralResolver resolver;
    FakeAuthorizer authorizer;
    std::shared_ptr<FakePrompter> prompter = std::make_shared<FakePrompter>();
    std::shared_ptr<StubReader> reader = std::make_shared<StubReader>();
    std::shared_ptr<FakeCardViewSource> cardViews = std::make_shared<FakeCardViewSource>();
    std::shared_ptr<StubCertReader> certReader = std::make_shared<StubCertReader>();
    std::shared_ptr<StubTrustVerifier> trustVerifier = std::make_shared<StubTrustVerifier>();
    std::shared_ptr<StubSigner> signer = std::make_shared<StubSigner>();
    std::shared_ptr<FakeCredentialManager> credentials = std::make_shared<FakeCredentialManager>();
    std::shared_ptr<FakeCredentialDepositor> depositor = std::make_shared<FakeCredentialDepositor>();
    std::shared_ptr<int> transportShare = std::make_shared<int>(0);
    // Declared before the core: the worker the core joins on teardown reads them.
    std::shared_ptr<std::atomic<bool>> gate = std::make_shared<std::atomic<bool>>(false);
    std::shared_ptr<ChannelRecord> record = std::make_shared<ChannelRecord>();
    std::optional<AgentCore> core;
    std::optional<OperationLauncher> launcher;
    OperationTarget target;
    int channelsBuilt{0};
    std::vector<OperationId> builtIds;
    std::vector<std::shared_ptr<OperationState>> builtStates;
};

// --- completeness ------------------------------------------------------------

TEST_F(OperationLauncherTest, AReadIdentityGetsEveryDependency)
{
    auto holder = makeHolder();
    core->credentialCache().noteRefusal(kCardKey, CredentialCache::RefusalKind::Cancelled);
    int cardTypes = 0;
    auto deps = launcher->depsFor(
        holder.get(), target, OperationLauncher::ReadIdentity{.onCardType = [&](const std::string&) { ++cardTypes; }});
    // A new member of ReadIdentityOperation::Deps is a compile error here.
    auto& [dHolder, dReader, dDepositor, dPrompter, dSerializer, dCredentials, dReadCache, dCardKey, dReaderName,
           dRequester, dArtifact, dOnCardType, dRefusalGeneration] = deps;
    EXPECT_EQ(dHolder, holder.get());
    EXPECT_EQ(&dReader, reader.get());
    EXPECT_EQ(&dDepositor, depositor.get());
    EXPECT_EQ(&dPrompter, prompter.get());
    EXPECT_EQ(&dSerializer, &core->promptSerializer());
    EXPECT_EQ(&dCredentials, &core->credentialCache());
    EXPECT_EQ(&dReadCache, &core->cardReadCache());
    EXPECT_EQ(dCardKey, kCardKey);
    EXPECT_EQ(dRefusalGeneration.value(), core->credentialCache().refusalGenerationFor(kCardKey));
    EXPECT_EQ(dReaderName, kReader);
    EXPECT_EQ(dRequester, "firefox");
    EXPECT_EQ(dArtifact, Artifact::kIdentity);
    ASSERT_TRUE(dOnCardType);
    dOnCardType("rs-eid");
    EXPECT_EQ(cardTypes, 1) << "the host's card-type sink is the one the operation calls";
}

TEST_F(OperationLauncherTest, AGetPhotoGetsEveryDependency)
{
    auto holder = makeHolder();
    core->credentialCache().noteRefusal(kCardKey, CredentialCache::RefusalKind::Cancelled);
    int cardTypes = 0;
    auto deps = launcher->depsFor(holder.get(), target,
                                  OperationLauncher::GetPhoto{.onCardType = [&](const std::string&) { ++cardTypes; }});
    auto& [dHolder, dReader, dDepositor, dPrompter, dSerializer, dCredentials, dReadCache, dCardKey, dReaderName,
           dRequester, dArtifact, dOnCardType, dRefusalGeneration] = deps;
    EXPECT_EQ(dHolder, holder.get());
    EXPECT_EQ(&dReader, reader.get());
    EXPECT_EQ(&dDepositor, depositor.get());
    EXPECT_EQ(&dPrompter, prompter.get());
    EXPECT_EQ(&dSerializer, &core->promptSerializer());
    EXPECT_EQ(&dCredentials, &core->credentialCache());
    EXPECT_EQ(&dReadCache, &core->cardReadCache());
    EXPECT_EQ(dCardKey, kCardKey);
    EXPECT_EQ(dRefusalGeneration.value(), core->credentialCache().refusalGenerationFor(kCardKey));
    EXPECT_EQ(dReaderName, kReader);
    EXPECT_EQ(dRequester, "firefox");
    EXPECT_EQ(dArtifact, Artifact::kPhoto);
    ASSERT_TRUE(dOnCardType);
    dOnCardType("rs-eid");
    EXPECT_EQ(cardTypes, 1);
}

TEST_F(OperationLauncherTest, AReadCertificatesGetsEveryDependency)
{
    auto holder = makeHolder();
    core->credentialCache().noteRefusal(kCardKey, CredentialCache::RefusalKind::Cancelled);
    auto deps = launcher->depsFor(holder.get(), target, OperationLauncher::ReadCertificates{});
    auto& [dHolder, dCardViews, dCertReader, dTrustVerifier, dPrompter, dSerializer, dCredentials, dReadCache, dCardKey,
           dReaderName, dRequester, dArtifact, dRefusalGeneration] = deps;
    EXPECT_EQ(dHolder, holder.get());
    EXPECT_EQ(&dCardViews, cardViews.get());
    EXPECT_EQ(&dCertReader, certReader.get());
    EXPECT_EQ(&dTrustVerifier, trustVerifier.get());
    EXPECT_EQ(&dPrompter, prompter.get());
    EXPECT_EQ(&dSerializer, &core->promptSerializer());
    EXPECT_EQ(&dCredentials, &core->credentialCache());
    EXPECT_EQ(&dReadCache, &core->cardReadCache());
    EXPECT_EQ(dCardKey, kCardKey);
    EXPECT_EQ(dRefusalGeneration.value(), core->credentialCache().refusalGenerationFor(kCardKey));
    EXPECT_EQ(dReaderName, kReader);
    EXPECT_EQ(dRequester, "firefox");
    EXPECT_EQ(dArtifact, Artifact::kCertificates);
}

TEST_F(OperationLauncherTest, AReadTokenInfoGetsEveryDependency)
{
    auto holder = makeHolder();
    core->credentialCache().noteRefusal(kCardKey, CredentialCache::RefusalKind::Cancelled);
    auto deps = launcher->depsFor(holder.get(), target, OperationLauncher::ReadTokenInfo{});
    auto& [dHolder, dReader, dPrompter, dSerializer, dCredentials, dCardKey, dReaderName, dRequester, dArtifact,
           dRefusalGeneration] = deps;
    EXPECT_EQ(dHolder, holder.get());
    EXPECT_EQ(&dReader, reader.get());
    EXPECT_EQ(&dPrompter, prompter.get());
    EXPECT_EQ(&dSerializer, &core->promptSerializer());
    EXPECT_EQ(&dCredentials, &core->credentialCache());
    EXPECT_EQ(dCardKey, kCardKey);
    EXPECT_EQ(dRefusalGeneration.value(), core->credentialCache().refusalGenerationFor(kCardKey));
    EXPECT_EQ(dReaderName, kReader);
    EXPECT_EQ(dRequester, "firefox");
    EXPECT_EQ(dArtifact, Artifact::kTokenInfo);
}

TEST_F(OperationLauncherTest, ASignGetsEveryDependency)
{
    auto holder = makeHolder();
    core->credentialCache().noteRefusal(kCardKey, CredentialCache::RefusalKind::Cancelled);
    auto deps = launcher->depsFor(holder.get(), target, OperationLauncher::Sign{.params = someParams()});
    auto& [dHolder, dCardViews, dSigner, dCredentialManager, dPrompter, dSerializer, dCredentials, dCardKey,
           dReaderName, dRequester, dParams, dRefusalGeneration, dMayManage, dCardChanged, dListing] = deps;
    EXPECT_EQ(dHolder, holder.get());
    EXPECT_EQ(&dCardViews, cardViews.get());
    EXPECT_EQ(&dSigner, signer.get());
    EXPECT_EQ(&dCredentialManager, credentials.get());
    EXPECT_TRUE(dMayManage);
    EXPECT_TRUE(dCardChanged);
    ASSERT_TRUE(dListing);
    EXPECT_FALSE(dListing().has_value()) << "the card was never listed";
    core->credentialSnapshotCache().put(kCardKey, CredentialSnapshot{});
    EXPECT_TRUE(dListing().has_value()) << "the listing as the agent keeps it when asked";
    EXPECT_EQ(&dPrompter, prompter.get());
    EXPECT_EQ(&dSerializer, &core->promptSerializer());
    EXPECT_EQ(&dCredentials, &core->credentialCache());
    EXPECT_EQ(dCardKey, kCardKey);
    EXPECT_EQ(dRefusalGeneration.value(), core->credentialCache().refusalGenerationFor(kCardKey));
    EXPECT_EQ(dReaderName, kReader);
    EXPECT_EQ(dRequester, "firefox");
    EXPECT_EQ(dParams.certId, SigningCard::certId());
    EXPECT_EQ(dParams.inputDocument, someParams().inputDocument);
    EXPECT_EQ(dParams.format, "pades");
}

TEST_F(OperationLauncherTest, ASignBatchGetsEveryDependency)
{
    auto holder = makeHolder();
    core->credentialCache().noteRefusal(kCardKey, CredentialCache::RefusalKind::Cancelled);
    std::vector<BatchDocumentInput> documents{{.displayName = "a.pdf", .bytes = {1}},
                                              {.displayName = "b.pdf", .bytes = {2}}};
    auto deps = launcher->depsFor(holder.get(), target,
                                  OperationLauncher::SignBatch{.params = someParams(), .documents = documents});
    auto& [dHolder, dCardViews, dSigner, dCredentialManager, dPrompter, dSerializer, dCredentials, dCardKey,
           dReaderName, dRequester, dParams, dDocuments, dRefusalGeneration, dMayManage, dCardChanged, dListing] = deps;
    EXPECT_EQ(dHolder, holder.get());
    EXPECT_EQ(&dCardViews, cardViews.get());
    EXPECT_EQ(&dSigner, signer.get());
    EXPECT_EQ(&dCredentialManager, credentials.get());
    EXPECT_TRUE(dMayManage);
    EXPECT_TRUE(dCardChanged);
    ASSERT_TRUE(dListing);
    EXPECT_FALSE(dListing().has_value()) << "the card was never listed";
    core->credentialSnapshotCache().put(kCardKey, CredentialSnapshot{});
    EXPECT_TRUE(dListing().has_value()) << "the listing as the agent keeps it when asked";
    EXPECT_EQ(&dPrompter, prompter.get());
    EXPECT_EQ(&dSerializer, &core->promptSerializer());
    EXPECT_EQ(&dCredentials, &core->credentialCache());
    EXPECT_EQ(dCardKey, kCardKey);
    EXPECT_EQ(dRefusalGeneration.value(), core->credentialCache().refusalGenerationFor(kCardKey));
    EXPECT_EQ(dReaderName, kReader);
    EXPECT_EQ(dRequester, "firefox");
    EXPECT_EQ(dParams.certId, SigningCard::certId());
    ASSERT_EQ(dDocuments.size(), 2u);
    EXPECT_EQ(dDocuments[1].displayName, "b.pdf");
}

TEST_F(OperationLauncherTest, AListCredentialsGetsEveryDependency)
{
    auto holder = makeHolder();
    core->credentialCache().noteRefusal(kCardKey, CredentialCache::RefusalKind::Cancelled);
    auto deps = launcher->depsFor(holder.get(), target, OperationLauncher::ListCredentials{});
    auto& [dHolder, dCardViews, dCredentials, dPrompter, dSerializer, dCredCache, dSnapshotCache, dCardKey, dReaderName,
           dRequester, dArtifact, dRefusalGeneration] = deps;
    EXPECT_EQ(dHolder, holder.get());
    EXPECT_EQ(&dCardViews, cardViews.get());
    EXPECT_EQ(&dCredentials, credentials.get());
    EXPECT_EQ(&dPrompter, prompter.get());
    EXPECT_EQ(&dSerializer, &core->promptSerializer());
    EXPECT_EQ(&dCredCache, &core->credentialCache());
    EXPECT_EQ(&dSnapshotCache, &core->credentialSnapshotCache());
    EXPECT_EQ(dCardKey, kCardKey);
    EXPECT_EQ(dRefusalGeneration.value(), core->credentialCache().refusalGenerationFor(kCardKey));
    EXPECT_EQ(dReaderName, kReader);
    EXPECT_EQ(dRequester, "firefox");
    EXPECT_EQ(dArtifact, Artifact::kCredentials);
}

TEST_F(OperationLauncherTest, AManagePinGetsEveryDependency)
{
    auto holder = makeHolder();
    core->credentialCache().noteRefusal(kCardKey, CredentialCache::RefusalKind::Cancelled);
    CredentialSnapshot snapshot;
    snapshot.version = 3;
    auto deps = launcher->depsFor(
        holder.get(), target,
        OperationLauncher::ManagePin{
            .request =
                PinManageRequest{.cardKey = kCardKey, .pinId = "pin-1", .verb = "change", .activateKey = std::nullopt},
            .snapshot = snapshot,
        });
    auto& [dHolder, dCardViews, dCredentials, dPrompter, dSerializer, dCredCache, dSnapshotCache, dReadCache, dCardKey,
           dReaderName, dRequester, dArtifact, dRequest, dSnapshot, dRefusalGeneration] = deps;
    EXPECT_EQ(dHolder, holder.get());
    EXPECT_EQ(&dCardViews, cardViews.get());
    EXPECT_EQ(&dCredentials, credentials.get());
    EXPECT_EQ(&dPrompter, prompter.get());
    EXPECT_EQ(&dSerializer, &core->promptSerializer());
    EXPECT_EQ(&dCredCache, &core->credentialCache());
    EXPECT_EQ(&dSnapshotCache, &core->credentialSnapshotCache());
    EXPECT_EQ(&dReadCache, &core->cardReadCache());
    EXPECT_EQ(dCardKey, kCardKey);
    EXPECT_EQ(dRefusalGeneration.value(), core->credentialCache().refusalGenerationFor(kCardKey));
    EXPECT_EQ(dReaderName, kReader);
    EXPECT_EQ(dRequester, "firefox");
    EXPECT_EQ(dArtifact, Artifact::kCredentials);
    EXPECT_EQ(dRequest.pinId, "pin-1");
    EXPECT_EQ(dRequest.verb, "change");
    EXPECT_EQ(dSnapshot.version, 3u);
}

TEST_F(OperationLauncherTest, AnActivateSigningKeyGetsEveryDependency)
{
    auto holder = makeHolder();
    core->credentialCache().noteRefusal(kCardKey, CredentialCache::RefusalKind::Cancelled);
    LibreSCRS::Plugin::KeyId key;
    key.bytes.fill(0x4B);
    auto deps = launcher->depsFor(holder.get(), target, OperationLauncher::ActivateSigningKey{.key = key});
    auto& [dHolder, dCardViews, dCredentials, dPrompter, dSerializer, dCredCache, dSnapshotCache, dReadCache, dCardKey,
           dReaderName, dRequester, dArtifact, dRefusalGeneration, dKey, dMayManage] = deps;
    EXPECT_TRUE(dMayManage);
    EXPECT_EQ(dHolder, holder.get());
    EXPECT_EQ(&dCardViews, cardViews.get());
    EXPECT_EQ(&dCredentials, credentials.get());
    EXPECT_EQ(&dPrompter, prompter.get());
    EXPECT_EQ(&dSerializer, &core->promptSerializer());
    EXPECT_EQ(&dCredCache, &core->credentialCache());
    EXPECT_EQ(&dSnapshotCache, &core->credentialSnapshotCache());
    EXPECT_EQ(&dReadCache, &core->cardReadCache());
    EXPECT_EQ(dCardKey, kCardKey);
    EXPECT_EQ(dRefusalGeneration.value(), core->credentialCache().refusalGenerationFor(kCardKey));
    EXPECT_EQ(dReaderName, kReader);
    EXPECT_EQ(dRequester, "firefox");
    EXPECT_EQ(dArtifact, Artifact::kCredentials);
    EXPECT_EQ(dKey, key) << "the key the request names";
}

// --- seams -------------------------------------------------------------------

TEST_F(OperationLauncherTest, EverySeamButTheDepositorIsRequired)
{
    const auto without = [this](auto member) {
        OperationSeams s = seams();
        s.*member = nullptr;
        return s;
    };
    EXPECT_THROW(OperationLauncher(*core, without(&OperationSeams::reader)), std::invalid_argument);
    EXPECT_THROW(OperationLauncher(*core, without(&OperationSeams::certReader)), std::invalid_argument);
    EXPECT_THROW(OperationLauncher(*core, without(&OperationSeams::trustVerifier)), std::invalid_argument);
    EXPECT_THROW(OperationLauncher(*core, without(&OperationSeams::signer)), std::invalid_argument);
    EXPECT_THROW(OperationLauncher(*core, without(&OperationSeams::credentials)), std::invalid_argument);

    const OperationLauncher noRegistry(*core, without(&OperationSeams::depositor));
    auto holder = makeHolder();
    auto deps = noRegistry.depsFor(holder.get(), target, OperationLauncher::ReadIdentity{});
    EXPECT_NE(dynamic_cast<NullCredentialDepositor*>(&deps.depositor), nullptr)
        << "without a registry a renegotiated read deposits nothing, through a well-formed seam";

    const OperationLauncher noCardViews(*core, without(&OperationSeams::cardViews));
    auto signDeps = noCardViews.depsFor(holder.get(), target, OperationLauncher::Sign{.params = someParams()});
    EXPECT_NE(dynamic_cast<LmCardViewSource*>(&signDeps.cardViews), nullptr)
        << "a host that names no card-view seam reads the card with the production resolution";
}

TEST_F(OperationLauncherTest, TheProductionSeamsAreTheMiddlewareOnes)
{
    const OperationSeams production = OperationSeams::production(*core, nullptr);
    EXPECT_NE(dynamic_cast<LmCardReader*>(production.reader.get()), nullptr);
    EXPECT_NE(dynamic_cast<LmCardViewSource*>(production.cardViews.get()), nullptr);
    EXPECT_NE(dynamic_cast<LmCertificateReader*>(production.certReader.get()), nullptr);
    EXPECT_NE(dynamic_cast<LmTrustVerifier*>(production.trustVerifier.get()), nullptr);
    EXPECT_NE(dynamic_cast<LmSigner*>(production.signer.get()), nullptr);
    EXPECT_NE(dynamic_cast<LmCredentialManager*>(production.credentials.get()), nullptr);
    EXPECT_EQ(production.depositor, nullptr) << "no registry, nothing to deposit into";
    EXPECT_NO_THROW(OperationLauncher(*core, production));
}

// --- launch ------------------------------------------------------------------

TEST_F(OperationLauncherTest, ALaunchedReadAnswersThroughTheHostsChannelUnderTheIdItReturned)
{
    // A cached read answers without card I/O: the operation found the card's
    // snapshot under the target's key in the core's own read cache.
    core->cardReadCache().put(kCardKey, CardReadSnapshot{.cardType = "rs-eid", .groups = {GroupSnapshot{}}});

    const auto launched = launcher->launch(target, recordingChannel(), OperationLauncher::ReadIdentity{});
    ASSERT_TRUE(launched.has_value());
    ASSERT_TRUE(waitFor([&] { return record->finishCount() == 1; })) << "the operation never finished";

    ASSERT_EQ(builtIds.size(), 1u);
    EXPECT_EQ(builtIds[0], *launched) << "the channel was built for the id the host was given";
    ASSERT_EQ(builtStates.size(), 1u);
    EXPECT_TRUE(builtStates[0]->completed.load()) << "the channel shares the operation's own state";
    std::lock_guard lk(record->mutex);
    EXPECT_EQ(record->results, 1);
    EXPECT_EQ(record->finishes[0], OperationStatus::Ok);
}

// --- prefetch ------------------------------------------------------------------

TEST_F(OperationLauncherTest, PrefetchQueuesOneBackgroundOnTheCardsReader)
{
    reader->outcome =
        ReadOutcome{ReadOutcome::Status::Ok, CardReadSnapshot{.cardType = "rs-eid", .groups = {GroupSnapshot{}}}, ""};
    blockWorker(); // the slot waits behind it, so the count below is not a race
    std::string cardType;

    launcher->prefetch(target.card,
                       OperationLauncher::PrefetchIdentity{.onCardType = [&](const std::string& t) { cardType = t; }},
                       0ms);

    auto& manager = core->operationManager();
    EXPECT_EQ(manager.backgroundRequestsForTest(target.card.readerId), 1u);
    EXPECT_TRUE(manager.hasBackgroundForTest(target.card.readerId));
    EXPECT_EQ(reader->reads.load(), 0) << "the slot must not run ahead of a busy worker";

    releaseWorker();
    ASSERT_TRUE(waitFor([&] { return core->cardReadCache().get(kCardKey).has_value(); }))
        << "the operation from the slot never filled the read cache";
    EXPECT_EQ(reader->reads.load(), 1);
    EXPECT_EQ(core->operationManager().backgroundRequestsForTest(target.card.readerId), 1u);
}

// The proof is the store: a read that comes back AuthFailed on a card whose CAN
// is cached must leave the CAN, the refusal count and the read cache as they
// were. The interactive identity flow would evict the CAN on that input, so
// this tells the two paths apart.
TEST_F(OperationLauncherTest, PrefetchTouchesNoSecret)
{
    using Secret = CredentialCache::Secret;
    auto& store = core->credentialCache();
    store.putCan(kCardKey, Secret{"555555"});
    const auto generationBefore = store.refusalGenerationFor(kCardKey);
    reader->outcome = ReadOutcome{ReadOutcome::Status::AuthFailed, std::nullopt, "wrong secret"};
    drainWorker(); // the reader's worker exists before a slot can be parked on it

    launcher->prefetch(target.card, OperationLauncher::PrefetchIdentity{}, 0ms);

    ASSERT_TRUE(waitFor([&] { return reader->reads.load() == 1; })) << "the prefetch never read";
    // The slot is taken when it starts; a probe queued now runs after it ends.
    ASSERT_TRUE(waitFor([&] { return !core->operationManager().hasBackgroundForTest(target.card.readerId); }));
    drainWorker();

    const auto can = store.getCan(kCardKey);
    ASSERT_TRUE(can.has_value()) << "the prefetch evicted the card's cached CAN";
    EXPECT_EQ(*can, Secret{"555555"});
    EXPECT_EQ(store.refusalGenerationFor(kCardKey), generationBefore) << "the prefetch recorded a refusal";
    EXPECT_FALSE(core->cardReadCache().get(kCardKey).has_value()) << "a failed read must leave the cache empty";
    EXPECT_TRUE(prompter->calls.empty()) << "a prefetch must never reach the prompter";
}

TEST_F(OperationLauncherTest, ALaunchedOperationRunsWithItsWorkersSessionHolder)
{
    // Not cached: the read goes through the holder. An operation built
    // without the worker's holder finishes with "op.internal".
    for (auto launch :
         {+[](OperationLauncher& l, const OperationTarget& t, const OperationLauncher::ChannelFactory& f) {
              return l.launch(t, f, OperationLauncher::ReadIdentity{});
          },
          +[](OperationLauncher& l, const OperationTarget& t, const OperationLauncher::ChannelFactory& f) {
              return l.launch(t, f, OperationLauncher::ListCredentials{});
          }}) {
        ASSERT_TRUE(launch(*launcher, target, recordingChannel()).has_value());
    }
    ASSERT_TRUE(waitFor([&] { return record->finishCount() == 2; })) << "the operations never finished";
    std::lock_guard lk(record->mutex);
    for (const std::string& key : record->finishKeys) {
        EXPECT_NE(key, "op.internal") << "an operation ran without the worker's session holder";
    }
}

TEST_F(OperationLauncherTest, EveryLaunchedOperationCoOwnsTheContextTheSeamsAndTheTransport)
{
    blockWorker();
    const long contextBefore = core->sharedCryptoContext().use_count();
    const long transportBefore = transportShare.use_count();

    const auto f = recordingChannel();
    ASSERT_TRUE(launcher->launch(target, f, OperationLauncher::ReadIdentity{}).has_value());
    ASSERT_TRUE(launcher->launch(target, f, OperationLauncher::GetPhoto{}).has_value());
    ASSERT_TRUE(launcher->launch(target, f, OperationLauncher::ReadCertificates{}).has_value());
    ASSERT_TRUE(launcher->launch(target, f, OperationLauncher::ReadTokenInfo{}).has_value());
    ASSERT_TRUE(launcher->launch(target, f, OperationLauncher::Sign{.params = someParams()}).has_value());
    ASSERT_TRUE(
        launcher->launch(target, f, OperationLauncher::SignBatch{.params = someParams(), .documents = {}}).has_value());
    ASSERT_TRUE(launcher->launch(target, f, OperationLauncher::ListCredentials{}).has_value());
    ASSERT_TRUE(launcher->launch(target, f, OperationLauncher::ManagePin{}).has_value());
    ASSERT_TRUE(launcher->launch(target, f, OperationLauncher::ActivateSigningKey{}).has_value());
    EXPECT_EQ(channelsBuilt, 9);

    EXPECT_EQ(core->sharedCryptoContext().use_count(), contextBefore + 9)
        << "each queued operation co-owns the crypto-worker context";
    EXPECT_EQ(transportShare.use_count(), transportBefore + 9) << "each queued operation co-owns the host's transport";

    // The launcher and the test let go of every seam; the queued operations
    // still hold them.
    const std::weak_ptr<StubReader> readerAlive = reader;
    const std::weak_ptr<StubSigner> signerAlive = signer;
    const std::weak_ptr<FakeCredentialManager> credentialsAlive = credentials;
    const std::weak_ptr<FakeCredentialDepositor> depositorAlive = depositor;
    reader.reset();
    signer.reset();
    credentials.reset();
    depositor.reset();
    launcher.reset();
    EXPECT_FALSE(readerAlive.expired());
    EXPECT_FALSE(signerAlive.expired());
    EXPECT_FALSE(credentialsAlive.expired());
    EXPECT_FALSE(depositorAlive.expired());

    releaseWorker();
    drainWorker();
}

TEST_F(OperationLauncherTest, AnOperationThatRunsAfterShutdownSkipsItsCompletion)
{
    core->cardReadCache().put(kCardKey, CardReadSnapshot{.cardType = "rs-eid", .groups = {GroupSnapshot{}}});
    blockWorker();
    ASSERT_TRUE(launcher->launch(target, recordingChannel(), OperationLauncher::ReadIdentity{}).has_value());
    core->requestCryptoShutdown();
    releaseWorker();
    drainWorker();

    std::lock_guard lk(record->mutex);
    EXPECT_EQ(record->results, 0) << "the shutdown token is bound: no result into a host being torn down";
    EXPECT_TRUE(record->finishes.empty()) << "the shutdown token is bound: no completion either";
}

TEST_F(OperationLauncherTest, AFullReaderQueueIsRefusedAsRateLimited)
{
    blockWorker();
    const auto f = recordingChannel();
    for (std::size_t i = 0; i < kMaxQueuedOpsPerReader; ++i) {
        ASSERT_TRUE(launcher->launch(target, f, OperationLauncher::ReadTokenInfo{}).has_value()) << "launch " << i;
    }
    const auto refused = launcher->launch(target, f, OperationLauncher::ReadTokenInfo{});
    ASSERT_FALSE(refused.has_value());
    EXPECT_EQ(refused.error(), Wire::SyncError::RateLimited);
    EXPECT_EQ(channelsBuilt, static_cast<int>(kMaxQueuedOpsPerReader)) << "no channel is built for a refused launch";
    releaseWorker();
    drainWorker();
}

TEST_F(OperationLauncherTest, AChannelFactoryThatBuildsNothingQueuesNothing)
{
    const OperationLauncher::ChannelFactory none = [](OperationId, const std::shared_ptr<OperationState>&) {
        return std::unique_ptr<OperationChannel>{};
    };
    blockWorker();
    EXPECT_THROW(static_cast<void>(launcher->launch(target, none, OperationLauncher::ReadIdentity{})),
                 std::logic_error);
    const auto next = launcher->launch(target, recordingChannel(), OperationLauncher::ReadIdentity{});
    ASSERT_TRUE(next.has_value());
    EXPECT_TRUE(core->operationManager().isIdTrackedForTest(*next));
    EXPECT_FALSE(core->operationManager().isIdTrackedForTest(OperationId{next->value() - 1}))
        << "the refused build left no operation behind";
    releaseWorker();
    drainWorker();
}

// --- a request queued behind a credential window of the same card -------------
//
// The operations are published while the worker is parked, so each carries the
// refusal generation that stood before any window opened. A window that closes
// empty then silences the ones queued behind it.

TEST_F(OperationLauncherTest, ACancelledWindowCancelsTheOperationQueuedBehindIt)
{
    prompter->canResult = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};
    auto own = launcherSigning(std::make_shared<CanThenPinSigner>());
    blockWorker();
    const auto f = recordingChannel();
    ASSERT_TRUE(own->launch(target, f, OperationLauncher::Sign{.params = someParams()}).has_value());
    ASSERT_TRUE(own->launch(target, f, OperationLauncher::Sign{.params = someParams()}).has_value());
    releaseWorker();
    ASSERT_TRUE(waitFor([&] { return record->finishCount() == 2; })) << "the operations never finished";

    EXPECT_EQ(prompter->calls, (std::vector<FakePrompter::Kind>{FakePrompter::Kind::Can}))
        << "the queued operation opened a second window";
    std::lock_guard lk(record->mutex);
    for (std::size_t i = 0; i < 2; ++i) {
        EXPECT_EQ(record->finishes[i], OperationStatus::Cancelled) << "operation " << i;
        EXPECT_EQ(record->finishKeys[i], "op.cancelled") << "operation " << i;
    }
}

TEST_F(OperationLauncherTest, AnExpiredWindowExpiresTheOperationQueuedBehindIt)
{
    prompter->canResult = PromptResult{PromptStatus::Timeout, std::nullopt, ""};
    auto own = launcherSigning(std::make_shared<CanThenPinSigner>());
    blockWorker();
    const auto f = recordingChannel();
    ASSERT_TRUE(own->launch(target, f, OperationLauncher::Sign{.params = someParams()}).has_value());
    ASSERT_TRUE(own->launch(target, f, OperationLauncher::Sign{.params = someParams()}).has_value());
    releaseWorker();
    ASSERT_TRUE(waitFor([&] { return record->finishCount() == 2; })) << "the operations never finished";

    EXPECT_EQ(prompter->calls, (std::vector<FakePrompter::Kind>{FakePrompter::Kind::Can}))
        << "the queued operation opened a second window";
    std::lock_guard lk(record->mutex);
    for (std::size_t i = 0; i < 2; ++i) {
        EXPECT_EQ(record->finishes[i], OperationStatus::Error) << "operation " << i;
        EXPECT_EQ(record->finishKeys[i], FlowPrelude::kEntryExpiredMsgKey) << "operation " << i;
    }
}

TEST_F(OperationLauncherTest, AQueuedOperationIsServedByTheEnteredCanAndStillAsksForItsPin)
{
    prompter->canResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"123456"}, ""};
    prompter->pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1234"}, ""};
    auto own = launcherSigning(std::make_shared<CanThenPinSigner>());
    blockWorker();
    const auto f = recordingChannel();
    ASSERT_TRUE(own->launch(target, f, OperationLauncher::Sign{.params = someParams()}).has_value());
    ASSERT_TRUE(own->launch(target, f, OperationLauncher::Sign{.params = someParams()}).has_value());
    releaseWorker();
    ASSERT_TRUE(waitFor([&] { return record->finishCount() == 2; })) << "the operations never finished";

    using Kind = FakePrompter::Kind;
    EXPECT_EQ(prompter->calls, (std::vector<Kind>{Kind::Can, Kind::Pin, Kind::Pin}))
        << "one access number, one PIN per operation";
    std::lock_guard lk(record->mutex);
    for (std::size_t i = 0; i < 2; ++i) {
        EXPECT_EQ(record->finishes[i], OperationStatus::Ok) << "operation " << i;
    }
}

TEST_F(OperationLauncherTest, AnOperationPublishedAfterTheCancelStillAsks)
{
    prompter->canResult = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};
    auto own = launcherSigning(std::make_shared<CanThenPinSigner>());
    const auto f = recordingChannel();
    ASSERT_TRUE(own->launch(target, f, OperationLauncher::Sign{.params = someParams()}).has_value());
    ASSERT_TRUE(waitFor([&] { return record->finishCount() == 1; })) << "the first operation never finished";
    drainWorker();

    // Published after the window closed, so it carries the newer generation.
    ASSERT_TRUE(own->launch(target, f, OperationLauncher::Sign{.params = someParams()}).has_value());
    ASSERT_TRUE(waitFor([&] { return record->finishCount() == 2; })) << "the later operation never finished";

    EXPECT_EQ(prompter->calls, (std::vector<FakePrompter::Kind>{FakePrompter::Kind::Can, FakePrompter::Kind::Can}))
        << "a request made after the cancel must ask again";
}

TEST_F(OperationLauncherTest, AnotherCardsOperationInTheSameQueueStillAsks)
{
    prompter->canResult = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};
    auto own = launcherSigning(std::make_shared<CanThenPinSigner>());
    blockWorker();
    const auto f = recordingChannel();
    ASSERT_TRUE(own->launch(target, f, OperationLauncher::Sign{.params = someParams()}).has_value());
    ASSERT_TRUE(own->launch(targetFor("card-8"), f, OperationLauncher::Sign{.params = someParams()}).has_value());
    releaseWorker();
    ASSERT_TRUE(waitFor([&] { return record->finishCount() == 2; })) << "the operations never finished";

    EXPECT_EQ(prompter->calls, (std::vector<FakePrompter::Kind>{FakePrompter::Kind::Can, FakePrompter::Kind::Can}))
        << "the cancel of one card silenced another card's request";
}

} // namespace

// --- the leave to take a step before the PIN ---------------------------------

namespace {

bool askedToManage(const FakeAuthorizer& authorizer)
{
    return std::ranges::any_of(authorizer.calls, [](const auto& call) {
        return call.first == kActionCredentialsManage && call.second == kCaller;
    });
}

} // namespace

// A client may sign and may not manage the card's PINs: the PIN that has to be
// changed first is not changed from within its signature.
TEST_F(OperationLauncherTest, SignOverTheSocketWithManageDeniedOffersNoPreparation)
{
    const auto card = CardScenarios::pinNeedsChangeChangeable();
    resolver.candidates = card.candidates();
    authorizer.allowAll = false;
    authorizer.allow(kActionSign);
    credentials->changePinResult = {.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok};
    prompter->noticeStatus = PromptStatus::Ok;
    SignParams params = someParams();
    params.certId = sha256Hex(card.certificate);

    ASSERT_TRUE(launcher->launch(target, recordingChannel(), OperationLauncher::Sign{.params = params}).has_value());
    ASSERT_TRUE(waitFor([&] { return record->finishCount() == 1; })) << "the operation never finished";

    using Kind = FakePrompter::Kind;
    EXPECT_EQ(prompter->calls, (std::vector<Kind>{Kind::Notice})) << "a notice, and no secret asked for";
    EXPECT_EQ(std::ranges::find(credentials->calls, FakeCredentialManager::Call::ChangePin), credentials->calls.end());
    EXPECT_TRUE(askedToManage(authorizer));
    std::lock_guard lk(record->mutex);
    EXPECT_EQ(record->finishes.front(), OperationStatus::Error);
    EXPECT_EQ(record->codes.front(), ErrorCode::KeyNotActive);
}

// The activation of a key is PIN management, authorized as such where it was
// asked for: a step on the key's PIN before it asks for nothing more than a
// unit of the client's budget of credential changes.
TEST_F(OperationLauncherTest, AStepBeforeAnActivationAsksNoSecondAuthorization)
{
    auto holder = makeHolder();
    auto deps = launcher->depsFor(holder.get(), target, OperationLauncher::ActivateSigningKey{});
    authorizer.allowAll = false;
    authorizer.calls.clear();

    ASSERT_TRUE(deps.mayManageCredentials);
    EXPECT_TRUE(deps.mayManageCredentials());
    EXPECT_TRUE(authorizer.calls.empty());
    // The unit is spent: the budget runs out.
    bool refused = false;
    for (std::size_t i = 0; i < RateLimiter::kMaxPerWindow && !refused; ++i) {
        refused = !deps.mayManageCredentials();
    }
    EXPECT_TRUE(refused) << "each step spends a unit of the budget";
}

TEST_F(OperationLauncherTest, SignOverTheSocketWithManageAllowedTakesTheStep)
{
    const auto card = CardScenarios::pinNeedsChangeChangeable();
    resolver.candidates = card.candidates();
    credentials->changePinResult = {.outcome = LibreSCRS::Plugin::PINResultOutcome::Ok};
    prompter->pinChangeResult =
        PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{CardScenarios::kPinValue},
                              LibreSCRS::Secure::String{CardScenarios::kNewPinValue}, ""};
    prompter->noticeStatus = PromptStatus::Ok;
    core->credentialSnapshotCache().put(kCardKey, CredentialSnapshot{});
    SignParams params = someParams();
    params.certId = sha256Hex(card.certificate);

    ASSERT_TRUE(launcher->launch(target, recordingChannel(), OperationLauncher::Sign{.params = params}).has_value());
    ASSERT_TRUE(waitFor([&] { return record->finishCount() == 1; })) << "the operation never finished";

    using Kind = FakePrompter::Kind;
    ASSERT_FALSE(prompter->calls.empty());
    EXPECT_EQ(prompter->calls.front(), Kind::PinChange);
    EXPECT_NE(std::ranges::find(credentials->calls, FakeCredentialManager::Call::ChangePin), credentials->calls.end());
    EXPECT_TRUE(askedToManage(authorizer));
    EXPECT_FALSE(core->credentialSnapshotCache().get(kCardKey).has_value())
        << "a step that reached the card drops what the agent keeps of its lists";
}
