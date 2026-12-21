// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The background identity read: it fills the per-card read cache and nothing
// else. The flow has no prompter and no secret cache to reach; the operation
// puts a snapshot only when nobody cancelled the read and the agent is not
// shutting down.
#include "operations/GroupRelay.h"
#include "operations/IdentityGroupFeed.h"
#include "operations/IdentityPrefetchFlow.h"
#include "operations/PrefetchIdentityOperation.h"

#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/OperationManager.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include "fakes/FakeLogSink.h"
#include "fakes/FakeOperationChannel.h"

#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <expected>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <thread>
#include <utility>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;
using namespace std::chrono_literals;

namespace {

std::unique_ptr<CardSessionHolder> makeHolder()
{
    auto factory = [](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [](std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) { return CandidateList{}; };
    return std::make_unique<CardSessionHolder>("FakeReader", std::move(factory), std::move(resolver));
}

class FakeReader final : public CardReader
{
public:
    ReadOutcome read(LibreSCRS::SmartCard::CardSession&, const CandidateList&, LibreSCRS::CancelToken,
                     GroupReadCallback onGroup = {}) override
    {
        ++reads;
        if (duringRead) {
            duringRead();
        }
        // Stream the groups of the outcome, as a plugin does, ahead of returning it.
        if (onGroup && outcome.snapshot) {
            for (const auto& group : outcome.snapshot->groups) {
                onGroup(group);
            }
        }
        return outcome;
    }
    GroupSnapshot readTokenInfo(LibreSCRS::SmartCard::CardSession&, const CandidateList&,
                                LibreSCRS::CancelToken) override
    {
        return {};
    }
    ReadOutcome outcome;
    int reads = 0;
    std::function<void()> duringRead; ///< runs inside the read, as a cancel racing it would
};

// A value that must never reach a log line.
constexpr const char* kSecretField = "ANA-SECRET-GIVEN-NAME";

CardReadSnapshot someSnapshot()
{
    CardReadSnapshot snap;
    snap.cardType = "rs-eid";
    snap.groups.push_back({"personal",
                           "group.personal",
                           "Personal",
                           {{"given_name", "field.given_name", "Given name", FieldType::Text, kSecretField, {}}}});
    return snap;
}

constexpr const char* kCard = "card-P";

struct Rig
{
    std::unique_ptr<CardSessionHolder> holder = makeHolder();
    FakeReader reader;
    CardReadCache readCache;
    std::string cardType;
    int cardTypeCalls = 0;
    LibreSCRS::CancelSource shutdown;

    Rig()
    {
        reader.outcome = ReadOutcome{ReadOutcome::Status::Ok, someSnapshot(), ""};
    }

    std::unique_ptr<PrefetchIdentityOperation> makeOp()
    {
        auto op = std::make_unique<PrefetchIdentityOperation>(PrefetchIdentityOperation::Deps{
            .holder = holder.get(),
            .reader = reader,
            .readCache = readCache,
            .cardKey = kCard,
            .readerName = "FakeReader",
            .onCardType =
                [this](const std::string& t) {
                    cardType = t;
                    ++cardTypeCalls;
                },
        });
        op->bindShutdownToken(shutdown.token());
        return op;
    }

    IdentityPrefetchFlow::Result runFlow(LibreSCRS::CancelToken token)
    {
        IdentityPrefetchFlow flow(IdentityPrefetchFlowDeps{
            .holder = *holder,
            .reader = reader,
            .cardKey = kCard,
            .readerName = "FakeReader",
            .token = std::move(token),
            .onCardType =
                [this](const std::string& t) {
                    cardType = t;
                    ++cardTypeCalls;
                },
        });
        return flow.run();
    }
};

} // namespace

TEST(IdentityPrefetch, SuccessFillsTheCacheAndReportsCardType)
{
    Rig rig;
    auto op = rig.makeOp();
    op->runOnWorker();

    EXPECT_EQ(rig.reader.reads, 1);
    const auto cached = rig.readCache.get(kCard);
    ASSERT_TRUE(cached.has_value());
    EXPECT_EQ(cached->groups.size(), 1u);
    EXPECT_EQ(rig.cardType, "rs-eid");
    EXPECT_EQ(rig.cardTypeCalls, 1);
}

TEST(IdentityPrefetch, CachedEntryCausesNoRead)
{
    Rig rig;
    rig.readCache.put(kCard, someSnapshot());
    auto op = rig.makeOp();
    op->runOnWorker();

    EXPECT_EQ(rig.reader.reads, 0);
    EXPECT_EQ(rig.cardTypeCalls, 0);
}

TEST(IdentityPrefetch, CancelBeforeReadReadsNothing)
{
    Rig rig;
    auto op = rig.makeOp();
    op->requestCancel();
    op->runOnWorker();

    EXPECT_EQ(rig.reader.reads, 0);
    EXPECT_FALSE(rig.readCache.get(kCard).has_value());
    EXPECT_EQ(rig.cardTypeCalls, 0);
}

TEST(IdentityPrefetch, CancelAfterReadSkipsThePut)
{
    Rig rig;
    auto op = rig.makeOp();
    rig.reader.duringRead = [&] { op->requestCancel(); };
    op->runOnWorker();

    EXPECT_EQ(rig.reader.reads, 1);
    EXPECT_FALSE(rig.readCache.get(kCard).has_value()) << "a cancelled prefetch must not write the cache";
    EXPECT_EQ(rig.cardTypeCalls, 0);
}

TEST(IdentityPrefetch, FlowReportsCancelledWhenTheTokenTripsDuringTheRead)
{
    Rig rig;
    LibreSCRS::CancelSource source;
    rig.reader.duringRead = [&] { source.requestCancel(); };
    const auto result = rig.runFlow(source.token());

    EXPECT_EQ(result.outcome, FlowOutcome::Cancelled);
    EXPECT_FALSE(result.snapshot.has_value());
    EXPECT_EQ(rig.cardTypeCalls, 0);
}

TEST(IdentityPrefetch, ShutdownAfterReadSkipsThePut)
{
    Rig rig;
    auto op = rig.makeOp();
    rig.reader.duringRead = [&] { rig.shutdown.requestCancel(); };
    op->runOnWorker();

    EXPECT_EQ(rig.reader.reads, 1);
    EXPECT_FALSE(rig.readCache.get(kCard).has_value()) << "a prefetch finished during shutdown must not write";
}

TEST(IdentityPrefetch, FailedReadSkipsThePut)
{
    Rig rig;
    rig.reader.outcome = ReadOutcome{ReadOutcome::Status::AuthFailed, std::nullopt, "wrong secret"};
    auto op = rig.makeOp();
    op->runOnWorker();

    EXPECT_EQ(rig.reader.reads, 1);
    EXPECT_FALSE(rig.readCache.get(kCard).has_value());
    EXPECT_EQ(rig.cardTypeCalls, 0);
}

TEST(IdentityPrefetch, FlowMapsAFailedReadToItsErrorCode)
{
    Rig rig;
    rig.reader.outcome = ReadOutcome{ReadOutcome::Status::AuthFailed, std::nullopt, "wrong secret"};
    const auto result = rig.runFlow(LibreSCRS::CancelToken{});

    EXPECT_EQ(result.outcome, FlowOutcome::Error);
    EXPECT_EQ(result.code, ErrorCode::AuthFailed);
    EXPECT_FALSE(result.snapshot.has_value());
}

TEST(IdentityPrefetch, PrefetchLogsWithoutFieldValues)
{
    FakeLogSink sink;
    sink.install();
    {
        Rig rig;
        rig.makeOp()->runOnWorker();
        Rig cached;
        cached.readCache.put(kCard, someSnapshot());
        cached.makeOp()->runOnWorker();
    }
    std::string all;
    for (const auto& [level, line] : sink.lines) {
        all += line;
    }
    EXPECT_NE(all.find("identity prefetch: reader=\"FakeReader\" card=card-P"), std::string::npos) << all;
    EXPECT_NE(all.find("identity prefetch done: card=card-P outcome=ok"), std::string::npos) << all;
    EXPECT_NE(all.find("identity prefetch done: card=card-P outcome=cached"), std::string::npos) << all;
    EXPECT_EQ(all.find(kSecretField), std::string::npos) << "a field value reached the log";
    EXPECT_EQ(all.find("rs-eid"), std::string::npos) << "the card type is read data too";
}

TEST(IdentityPrefetch, MissingHolderFailsAndIsLogged)
{
    FakeLogSink sink;
    sink.install();
    Rig rig;
    rig.holder.reset();
    rig.makeOp()->runOnWorker();
    std::string all;
    for (const auto& [level, line] : sink.lines) {
        all += line;
    }
    EXPECT_EQ(rig.reader.reads, 0);
    EXPECT_FALSE(rig.readCache.get(kCard).has_value());
    EXPECT_NE(all.find("identity prefetch done: card=card-P outcome=failed"), std::string::npos) << all;
}

// The background read is as unattended as a stuck card gets, so it runs under
// the same watchdog as every other operation: it arms once, at the start of the
// read. The arm is placed after the checks that do no card I/O, so a read that
// never touches the card never starts a timer.
TEST(IdentityPrefetch, TheReadArmsTheWatchdogOnce)
{
    Rig rig;
    auto op = rig.makeOp();
    op->runOnWorker();
    EXPECT_EQ(op->watchdogArmAttempts(), 1u);
}

TEST(IdentityPrefetch, ACachedEntryArmsNoWatchdog)
{
    Rig rig;
    rig.readCache.put(kCard, someSnapshot());
    auto op = rig.makeOp();
    op->runOnWorker();
    EXPECT_EQ(op->watchdogArmAttempts(), 0u);
}

TEST(IdentityPrefetch, AMissingHolderArmsNoWatchdog)
{
    Rig rig;
    rig.holder.reset();
    auto op = rig.makeOp();
    op->runOnWorker();
    EXPECT_EQ(op->watchdogArmAttempts(), 0u);
}

namespace {

class KeySink final : public GroupSink
{
public:
    void groupReady(const GroupSnapshot& group) noexcept override
    {
        keys.push_back(group.groupKey);
    }
    std::vector<std::string> keys;
};

} // namespace

// The background read streams each group into its feed as the reader produces it,
// so an operation attached while the read runs gets them.
TEST(IdentityPrefetch, AReleasedRelayAttachedAfterTheReadBeganGetsTheGroups)
{
    Rig rig;
    auto op = rig.makeOp();
    KeySink sink;
    auto relay = std::make_shared<GroupRelay>(sink);
    const auto feed = op->identityGroupFeed();
    ASSERT_TRUE(feed);
    EXPECT_EQ(feed->cardKey(), kCard);
    bool attached = false;
    rig.reader.duringRead = [&] {
        attached = feed->attach(relay);
        relay->release();
    };
    op->runOnWorker();

    EXPECT_TRUE(attached) << "the feed must be open once the read has begun";
    EXPECT_EQ(sink.keys, (std::vector<std::string>{"personal"}));
    EXPECT_EQ(rig.reader.reads, 1);
}

TEST(IdentityPrefetch, ACachedCardNeverOpensTheFeed)
{
    Rig rig;
    rig.readCache.put(kCard, someSnapshot());
    auto op = rig.makeOp();
    const auto feed = op->identityGroupFeed();
    KeySink sink;
    op->runOnWorker();
    EXPECT_FALSE(feed->attach(std::make_shared<GroupRelay>(sink))) << "a cached card must leave the feed shut";
    EXPECT_EQ(rig.reader.reads, 0);
}

TEST(IdentityPrefetch, TheFeedIsClosedWhenTheReadEnds)
{
    KeySink sink;
    {
        Rig rig;
        auto op = rig.makeOp();
        const auto feed = op->identityGroupFeed();
        op->runOnWorker();
        EXPECT_FALSE(feed->attach(std::make_shared<GroupRelay>(sink))) << "closed after a successful read";
    }
    {
        Rig rig;
        rig.reader.outcome = ReadOutcome{ReadOutcome::Status::AuthFailed, std::nullopt, "wrong secret"};
        auto op = rig.makeOp();
        const auto feed = op->identityGroupFeed();
        op->runOnWorker();
        EXPECT_FALSE(feed->attach(std::make_shared<GroupRelay>(sink))) << "closed after a failed read";
    }
    {
        Rig rig;
        auto op = rig.makeOp();
        const auto feed = op->identityGroupFeed();
        rig.reader.duringRead = [&] { op->requestCancel(); };
        op->runOnWorker();
        EXPECT_FALSE(feed->attach(std::make_shared<GroupRelay>(sink))) << "closed after a cancelled read";
    }
}

// The feed is shut only after the cache is written: an operation that finds the
// feed closed must find the snapshot.
TEST(IdentityPrefetch, TheCacheIsFilledBeforeTheFeedCloses)
{
    Rig rig;
    auto op = rig.makeOp();
    const auto feed = op->identityGroupFeed();
    KeySink sink;
    auto relay = std::make_shared<GroupRelay>(sink);
    bool cachedWhileOpen = true;
    rig.reader.duringRead = [&] {
        EXPECT_TRUE(feed->attach(relay));
        cachedWhileOpen = rig.readCache.get(kCard).has_value();
    };
    op->runOnWorker();
    EXPECT_FALSE(cachedWhileOpen) << "nothing is cached while the read is still running";
    EXPECT_TRUE(rig.readCache.get(kCard).has_value());
}

// When the background read comes due on a real worker. The slot is parked with
// a short settle and real time passes, read by the same steady clock the worker
// times the slot with. An operation lands well inside the settle; whether it
// worked with the card decides whether the read waits a full settle after it.
namespace {

using SteadyClock = std::chrono::steady_clock;

// Long enough that the gap between "due at install" and "due after the
// operation" is far beyond any scheduling delay.
constexpr auto kSettle = 600ms;
constexpr auto kOperationAt = 300ms;
constexpr auto kWait = 5s;

// An operation that never touches the card -- what a cache hit is to the worker.
class CardFreeOp final : public OperationBase
{
public:
    explicit CardFreeOp(std::atomic<SteadyClock::rep>& endedAt)
        : OperationBase(std::make_unique<FakeOperationChannel>(), std::make_shared<OperationState>()),
          m_endedAt(endedAt)
    {}

protected:
    void doWork() override
    {
        m_endedAt.store(SteadyClock::now().time_since_epoch().count());
        finish(OperationStatus::Ok, ErrorCode::None, "ok", "ok");
    }

private:
    std::atomic<SteadyClock::rep>& m_endedAt;
};

// The manager is the LAST member: its worker is joined before the reader, the
// cache and the holder the slot uses are freed.
struct DueRig
{
    std::unique_ptr<CardSessionHolder> holder = makeHolder();
    FakeReader reader;
    CardReadCache readCache;
    std::atomic<SteadyClock::rep> readAt{0};
    std::unique_ptr<OperationManager> mgr = std::make_unique<OperationManager>();

    static ObjectId readerId()
    {
        return ObjectId{1};
    }

    DueRig()
    {
        reader.outcome = ReadOutcome{ReadOutcome::Status::Ok, someSnapshot(), ""};
        reader.duringRead = [this] { readAt.store(SteadyClock::now().time_since_epoch().count()); };
        // The worker's own holder opens a detached session, never a reader.
        mgr->setSessionFactoryForTest(
            [](const std::string& r)
                -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
                return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
            });
    }

    void parkPrefetch()
    {
        mgr->setBackgroundForTest(readerId(),
                                  std::make_unique<PrefetchIdentityOperation>(PrefetchIdentityOperation::Deps{
                                      .holder = holder.get(),
                                      .reader = reader,
                                      .readCache = readCache,
                                      .cardKey = kCard,
                                      .readerName = "FakeReader",
                                      .onCardType = {},
                                  }),
                                  kSettle);
    }

    [[nodiscard]] static bool waitSet(const std::atomic<SteadyClock::rep>& at)
    {
        const auto deadline = SteadyClock::now() + kWait;
        while (at.load() == 0) {
            if (SteadyClock::now() > deadline) {
                return false;
            }
            std::this_thread::sleep_for(1ms);
        }
        return true;
    }

    [[nodiscard]] static SteadyClock::time_point at(const std::atomic<SteadyClock::rep>& rep)
    {
        return SteadyClock::time_point{SteadyClock::duration{rep.load()}};
    }
};

} // namespace

// A user operation that opened the card pushes the background read back: it
// starts no sooner than a full settle after that operation ended.
TEST(Prefetch, WaitsForUserIdleAfterAnOperationThatUsedTheCard)
{
    DueRig rig;
    rig.parkPrefetch();
    std::this_thread::sleep_for(kOperationAt);

    std::atomic<SteadyClock::rep> endedAt{0};
    std::atomic<std::uint64_t> countBefore{0};
    std::atomic<std::uint64_t> countAfter{0};
    rig.mgr->enqueueHolderProbeForTest(DueRig::readerId(), [&](CardSessionHolder& h) {
        countBefore.store(h.acquireCount());
        ASSERT_TRUE(h.acquire());
        countAfter.store(h.acquireCount());
        endedAt.store(SteadyClock::now().time_since_epoch().count());
    });

    ASSERT_TRUE(DueRig::waitSet(endedAt)) << "the operation never ran";
    ASSERT_TRUE(DueRig::waitSet(rig.readAt)) << "the background read never ran";
    EXPECT_EQ(countAfter.load(), countBefore.load() + 1) << "a successful acquire is counted";
    EXPECT_GE(DueRig::at(rig.readAt) - DueRig::at(endedAt), kSettle)
        << "the background read started before the user had been idle for a settle";
}

// An operation that never opened the card (a cache hit) leaves the read where
// it was: due a settle after it was parked, not after the operation.
TEST(Prefetch, CacheHitsDoNotPostponeIt)
{
    DueRig rig;
    rig.parkPrefetch();
    std::this_thread::sleep_for(kOperationAt);

    std::atomic<SteadyClock::rep> endedAt{0};
    rig.mgr->enqueueForTest(DueRig::readerId(), std::make_unique<CardFreeOp>(endedAt));

    ASSERT_TRUE(DueRig::waitSet(endedAt)) << "the operation never ran";
    ASSERT_TRUE(DueRig::waitSet(rig.readAt)) << "the background read never ran";
    EXPECT_LT(DueRig::at(rig.readAt) - DueRig::at(endedAt), kSettle)
        << "an operation that did not use the card postponed the background read";
}
