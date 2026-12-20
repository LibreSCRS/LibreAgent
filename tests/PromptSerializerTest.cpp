// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// AT MOST ONE live prompter interaction is allowed agent-wide. The
// agent runs one worker per reader, so two readers can drive two credential
// prompts concurrently; without a gate they would stack two dialogs (a
// consent-integrity hazard: which secret authorizes which artifact?).
//
// These tests pin the gate's contract:
//   1. Two concurrent prompts SERIALIZE — the second never overlaps the first
//      (asserted via a recording fake prompter that tracks live concurrency).
//   2. A worker queued behind a live prompt is woken by cancellation and
//      surrenders WITHOUT ever raising a dialog (CancelCurrent / watchdog /
//      reader-removal all trip the op's CancelToken).
//   3. The in-flight holder is unaffected by a queued waiter's cancel.

#include <LibreSCRS/Agent/backend/PromptTypes.h>
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/backend/PrompterClientBase.h>
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include "operations/SerializingPrompter.h"

#include "fakes/FakePrompter.h"

#include <LibreSCRS/CancelToken.h>
#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <thread>
#include <vector>

using LibreSCRS::Agent::PinChangePromptResult;
using LibreSCRS::Agent::PromptOptions;
using LibreSCRS::Agent::PromptResult;
using LibreSCRS::Agent::PromptStatus;
using LibreSCRS::Agent::Operations::PrompterClientBase;
using LibreSCRS::Agent::Operations::PromptSerializer;
using LibreSCRS::Agent::Operations::SerializingPrompter;
using namespace std::chrono_literals;

namespace {

// Recording fake prompter that detects any overlap between two concurrent
// prompter interactions. requestCan/Mrz/Pin increment a live-concurrency
// counter, hold for a beat, then decrement; maxConcurrent records the high
// water mark. The gate must keep it at 1.
class RecordingFakePrompter final : public PrompterClientBase
{
public:
    std::atomic<int> live{0};
    std::atomic<int> maxConcurrent{0};
    std::atomic<int> totalCalls{0};

    // When set, the first entrant blocks on this gate until the test releases
    // it, so a second thread is guaranteed to be queued behind it.
    std::mutex holdMutex;
    std::condition_variable holdCv;
    bool releaseHold{false};
    bool firstEntered{false};

    PromptResult requestCan(const PromptOptions&) override
    {
        return enter();
    }
    PromptResult requestMrz(const PromptOptions&) override
    {
        return enter();
    }
    PromptResult requestPin(const PromptOptions&) override
    {
        return enter();
    }
    // The two-secret change prompt shares the SAME concurrency machinery, so a
    // test can prove it is gated exactly like the single-secret requests.
    PinChangePromptResult requestPinChange(const PromptOptions&) override
    {
        track();
        PinChangePromptResult r;
        r.status = PromptStatus::Ok;
        r.current = LibreSCRS::Secure::String{"1111"};
        r.newPin = LibreSCRS::Secure::String{"2222"};
        return r;
    }
    // A notice holds the slot through the same machinery: it is a dialog.
    PromptStatus showNotice(LibreSCRS::PrompterWire::NoticeKind, const PromptOptions&) override
    {
        track();
        return PromptStatus::Ok;
    }

private:
    // Concurrency tracking + first-entrant park, shared by every request* so the
    // change prompt is measured on the same single-slot high-water mark.
    void track()
    {
        const int now = live.fetch_add(1) + 1;
        int prevMax = maxConcurrent.load();
        while (now > prevMax && !maxConcurrent.compare_exchange_weak(prevMax, now)) {
        }
        totalCalls.fetch_add(1);

        {
            std::unique_lock lock(holdMutex);
            if (!firstEntered) {
                firstEntered = true;
                holdCv.notify_all();
                // The first entrant parks until released, guaranteeing it owns
                // the single slot while a second worker queues.
                holdCv.wait(lock, [&] { return releaseHold; });
            }
        }

        live.fetch_sub(1);
    }

    PromptResult enter()
    {
        track();
        PromptResult r;
        r.status = PromptStatus::Ok;
        r.secret = LibreSCRS::Secure::String{"123456"};
        return r;
    }
};

// Every PIN dialog names its purpose; the gate raises none that does not.
PromptOptions pinRequest()
{
    PromptOptions options;
    options.purpose = LibreSCRS::PrompterWire::PromptPurpose::Use;
    return options;
}
PromptOptions changeRequest()
{
    PromptOptions options;
    options.purpose = LibreSCRS::PrompterWire::PromptPurpose::Change;
    return options;
}

PromptResult onCancelled()
{
    return PromptResult{PromptStatus::Cancelled, std::nullopt, ""};
}

} // namespace

TEST(PromptSerializer, SecondConcurrentPromptBlocksUntilFirstCompletes)
{
    // Drive two concurrent prompts through the gate via SerializingPrompter
    // (the production decorator). The recording prompter blocks the first
    // entrant; the test confirms the second cannot proceed while the first
    // holds the slot, then releases and confirms both complete with the
    // concurrency high-water mark pinned at 1.
    PromptSerializer serializer;
    RecordingFakePrompter inner;

    LibreSCRS::CancelSource src1;
    LibreSCRS::CancelSource src2;
    SerializingPrompter gated1{serializer, inner, src1.token(), "card-A"};
    SerializingPrompter gated2{serializer, inner, src2.token(), "card-A"};

    std::atomic<bool> firstDone{false};
    std::atomic<bool> secondDone{false};

    PromptOptions opts;
    std::thread t1([&] {
        auto r = gated1.requestCan(opts);
        EXPECT_EQ(r.status, PromptStatus::Ok);
        firstDone = true;
    });

    // Wait until the first entrant is parked inside the prompter (holding the
    // single slot).
    {
        std::unique_lock lock(inner.holdMutex);
        ASSERT_TRUE(inner.holdCv.wait_for(lock, 2s, [&] { return inner.firstEntered; }))
            << "first prompt must enter the slot";
    }

    std::thread t2([&] {
        auto r = gated2.requestCan(opts);
        EXPECT_EQ(r.status, PromptStatus::Ok);
        secondDone = true;
    });

    // While the first holds the slot, the second must NOT have run the
    // prompter: exactly one call so far, and the second thread is blocked.
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(inner.totalCalls.load(), 1) << "second prompt must queue, not stack a second dialog";
    EXPECT_FALSE(secondDone.load()) << "second prompt must block behind the live one";
    EXPECT_FALSE(firstDone.load()) << "first prompt is still parked in the slot";

    // Release the first; both then drain through the single slot in turn.
    {
        std::lock_guard lock(inner.holdMutex);
        inner.releaseHold = true;
        inner.holdCv.notify_all();
    }
    t1.join();
    t2.join();

    EXPECT_TRUE(firstDone.load());
    EXPECT_TRUE(secondDone.load());
    EXPECT_EQ(inner.totalCalls.load(), 2);
    EXPECT_EQ(inner.maxConcurrent.load(), 1) << "the gate must never let two prompts run at once";
}

TEST(PromptSerializer, QueuedWaiterCancelledBreaksOutWithoutPrompting)
{
    // A worker queued behind a live prompt must break out of the wait when its
    // op is cancelled (CancelCurrent / watchdog / reader removal) and return
    // the cancelled result WITHOUT ever invoking the prompter.
    PromptSerializer serializer;
    RecordingFakePrompter inner;

    LibreSCRS::CancelSource src1;
    LibreSCRS::CancelSource src2;
    SerializingPrompter gated1{serializer, inner, src1.token(), "card-A"};
    SerializingPrompter gated2{serializer, inner, src2.token(), "card-A"};

    PromptOptions opts;
    std::thread t1([&] {
        auto r = gated1.requestCan(opts);
        EXPECT_EQ(r.status, PromptStatus::Ok);
    });

    {
        std::unique_lock lock(inner.holdMutex);
        ASSERT_TRUE(inner.holdCv.wait_for(lock, 2s, [&] { return inner.firstEntered; }));
    }

    std::atomic<PromptStatus> secondStatus{PromptStatus::Ok};
    std::atomic<bool> secondReturned{false};
    std::thread t2([&] {
        auto r = gated2.requestCan(opts);
        secondStatus = r.status;
        secondReturned = true;
    });

    // Let the second thread reach the queued wait, then cancel its op.
    std::this_thread::sleep_for(150ms);
    EXPECT_FALSE(secondReturned.load()) << "second prompt is queued behind the live one";
    src2.requestCancel();

    // The queued waiter must return promptly (cancelled) without prompting,
    // even though the first prompt is still holding the slot.
    for (int i = 0; i < 200 && !secondReturned.load(); ++i) {
        std::this_thread::sleep_for(5ms);
    }
    EXPECT_TRUE(secondReturned.load()) << "cancel must break the queued waiter out of the wait";
    EXPECT_EQ(secondStatus.load(), PromptStatus::Cancelled);
    EXPECT_EQ(inner.totalCalls.load(), 1) << "the cancelled queued waiter must NEVER reach the prompter";

    // The in-flight holder is unaffected; release it and confirm it completes.
    {
        std::lock_guard lock(inner.holdMutex);
        inner.releaseHold = true;
        inner.holdCv.notify_all();
    }
    t1.join();
    t2.join();
    EXPECT_EQ(inner.totalCalls.load(), 1) << "still exactly one real prompt overall";
}

TEST(PromptSerializer, CancelledBeforeAcquireNeverPrompts)
{
    // A token already cancelled when serialize() is called returns the
    // cancelled result immediately without raising a dialog.
    PromptSerializer serializer;
    RecordingFakePrompter inner;
    LibreSCRS::CancelSource src;
    src.requestCancel();

    SerializingPrompter gated{serializer, inner, src.token(), "card-A"};
    PromptOptions opts;
    auto r = gated.requestCan(opts);

    EXPECT_EQ(r.status, PromptStatus::Cancelled);
    EXPECT_EQ(inner.totalCalls.load(), 0) << "a pre-cancelled op must never prompt";
}

TEST(PromptSerializer, PinChangePromptQueuesBehindLivePrompt)
{
    // The two-secret change prompt must go through the SAME single-slot gate as
    // requestPin/Can/Mrz: a change dialog must never stack on top of another
    // reader's live prompt (which secret authorizes which change?). The recording
    // prompter parks a first entrant (requestCan); a second worker's
    // requestPinChange must queue, not fire, until the first is released.
    PromptSerializer serializer;
    RecordingFakePrompter inner;

    LibreSCRS::CancelSource src1;
    LibreSCRS::CancelSource src2;
    SerializingPrompter gated1{serializer, inner, src1.token(), "card-A"};
    SerializingPrompter gated2{serializer, inner, src2.token(), "card-A"};

    std::atomic<bool> changeDone{false};

    PromptOptions opts = changeRequest();
    std::thread t1([&] {
        auto r = gated1.requestCan(opts);
        EXPECT_EQ(r.status, PromptStatus::Ok);
    });

    {
        std::unique_lock lock(inner.holdMutex);
        ASSERT_TRUE(inner.holdCv.wait_for(lock, 2s, [&] { return inner.firstEntered; }))
            << "first prompt must enter the slot";
    }

    std::thread t2([&] {
        auto r = gated2.requestPinChange(opts);
        EXPECT_EQ(r.status, PromptStatus::Ok);
        changeDone = true;
    });

    // While the first holds the slot, the change prompt must NOT have run.
    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(inner.totalCalls.load(), 1) << "the change prompt must queue behind the live prompt, not stack a dialog";
    EXPECT_FALSE(changeDone.load()) << "the change prompt must block behind the live one";

    {
        std::lock_guard lock(inner.holdMutex);
        inner.releaseHold = true;
        inner.holdCv.notify_all();
    }
    t1.join();
    t2.join();

    EXPECT_TRUE(changeDone.load());
    EXPECT_EQ(inner.totalCalls.load(), 2);
    EXPECT_EQ(inner.maxConcurrent.load(), 1) << "the gate must never let the change prompt overlap another prompt";
}

TEST(PromptSerializer, PinChangeCancelledBeforeAcquireNeverPrompts)
{
    // A token already cancelled when the change prompt is requested returns a
    // Cancelled-shaped result immediately without ever raising the dialog.
    PromptSerializer serializer;
    RecordingFakePrompter inner;
    LibreSCRS::CancelSource src;
    src.requestCancel();

    SerializingPrompter gated{serializer, inner, src.token(), "card-A"};
    PromptOptions opts = changeRequest();
    auto r = gated.requestPinChange(opts);

    EXPECT_EQ(r.status, PromptStatus::Cancelled);
    EXPECT_EQ(inner.totalCalls.load(), 0) << "a pre-cancelled op must never raise the change dialog";
}

TEST(PromptSerializer, ThreeConcurrentPromptsSerializeFifoNoOverlap)
{
    // Stress: many workers contend for the single slot; none may overlap, all
    // must eventually run. The recording prompter does not park here (release
    // is pre-armed) so each call runs to completion and frees the slot.
    PromptSerializer serializer;
    RecordingFakePrompter inner;
    inner.releaseHold = true; // never park; just record concurrency
    inner.firstEntered = true;

    constexpr int kThreads = 8;
    std::vector<std::thread> threads;
    std::vector<LibreSCRS::CancelSource> sources(kThreads);
    threads.reserve(kThreads);
    for (int i = 0; i < kThreads; ++i) {
        threads.emplace_back([&, i] {
            SerializingPrompter gated{serializer, inner, sources[static_cast<std::size_t>(i)].token(), "card-A"};
            PromptOptions opts;
            auto r = gated.requestCan(opts);
            EXPECT_EQ(r.status, PromptStatus::Ok);
        });
    }
    for (auto& t : threads) {
        t.join();
    }
    EXPECT_EQ(inner.totalCalls.load(), kThreads);
    EXPECT_EQ(inner.maxConcurrent.load(), 1) << "the gate must serialize every prompt";
}

// The reason the gate is keyed at all. Two DIFFERENT cards must be able to
// prompt at the same time: the gate used to be agent-wide, and because the
// per-operation watchdog arms before a worker queues here, an unanswered dialog
// on one reader did not merely delay the others — after the watchdog budget
// elapsed their operations died with WatchdogTimeout and took their pages with
// them. One card waiting for a CAN cost the user every other card in the
// machine.
//
// Concurrency is asserted positively: the second prompt must be observed INSIDE
// the first one's dialog, not merely complete eventually. A gate that still
// serialized would leave the second entrant parked and this test would time out
// on the latch rather than pass slowly.
TEST(PromptSerializer, PromptsForDifferentCardsRunConcurrently)
{
    // The reason the gate is keyed at all. Two DIFFERENT cards must prompt at
    // the same time. The gate used to be agent-wide, and because the
    // per-operation watchdog arms BEFORE a worker queues here, an unanswered
    // dialog on one reader did not merely delay the others: once the watchdog
    // budget elapsed their operations died with WatchdogTimeout and took their
    // pages with them. One card waiting for a CAN cost every other card in the
    // machine.
    PromptSerializer serializer;
    RecordingFakePrompter inner;

    LibreSCRS::CancelSource srcA;
    LibreSCRS::CancelSource srcB;
    SerializingPrompter gatedA{serializer, inner, srcA.token(), "card-A"};
    SerializingPrompter gatedB{serializer, inner, srcB.token(), "card-B"};

    std::atomic<bool> secondDone{false};
    PromptOptions opts;

    // A enters and parks inside its dialog, holding card-A's slot.
    std::thread t1([&] { (void)gatedA.requestCan(opts); });
    {
        std::unique_lock lock(inner.holdMutex);
        ASSERT_TRUE(inner.holdCv.wait_for(lock, 2s, [&] { return inner.firstEntered; }))
            << "first prompt must enter the slot";
    }

    // B is a DIFFERENT card: it must reach the prompter while A is still parked,
    // rather than queueing behind it.
    std::thread t2([&] {
        auto r = gatedB.requestCan(opts);
        EXPECT_EQ(r.status, PromptStatus::Ok);
        secondDone = true;
    });

    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (!secondDone.load() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(5ms);
    }
    EXPECT_TRUE(secondDone.load()) << "a prompt for card-B waited on card-A's dialog — the gate is still agent-wide, "
                                      "so one unanswered dialog starves every other reader";
    EXPECT_EQ(inner.totalCalls.load(), 2) << "both cards must have reached the prompter";
    EXPECT_EQ(inner.maxConcurrent.load(), 2) << "the two dialogs must have been live at the same moment";

    {
        std::lock_guard lock(inner.holdMutex);
        inner.releaseHold = true;
        inner.holdCv.notify_all();
    }
    t1.join();
    t2.join();
}

// -- SerializingPrompter's optional still-wanted re-check (Can/Mrz only) ----
//
// CredentialCache::requestCredential silences an operation queued behind a
// same-card sibling whose window closed WHILE this one waited its turn — a
// case a check made only before reaching this gate can never see, because the
// wait for the slot can itself outlast the sibling's whole prompt. The
// predicate below is what makes that possible: re-evaluated AFTER acquire()
// returns, BEFORE the inner prompter is ever invoked.

TEST(PromptSerializer, StillWantedPredicateSkipsPromptOnceFalseAfterAcquire)
{
    // Deterministic by construction: the predicate is flipped to false by the
    // TEST thread while the second operation is confirmed still queued (not
    // yet woken), so there is no dependency on how fast the second thread
    // wakes relative to anything else -- this isolates the mechanism itself
    // from any timing question about WHEN a real refusal becomes visible
    // (that integration is covered by
    // CredentialCacheRequest.AConcurrentlyQueuedOperationIsNeverPromptedAfterASiblingsRefusal).
    PromptSerializer serializer;
    RecordingFakePrompter inner;

    LibreSCRS::CancelSource src1;
    LibreSCRS::CancelSource src2;
    SerializingPrompter gated1{serializer, inner, src1.token(), "card-A"};
    std::atomic<bool> stillWanted{true};
    SerializingPrompter gated2{serializer, inner, src2.token(), "card-A", [&] { return stillWanted.load(); }};

    PromptOptions opts;
    std::thread t1([&] {
        auto r = gated1.requestCan(opts);
        EXPECT_EQ(r.status, PromptStatus::Ok);
    });

    {
        std::unique_lock lock(inner.holdMutex);
        ASSERT_TRUE(inner.holdCv.wait_for(lock, 2s, [&] { return inner.firstEntered; }))
            << "first prompt must enter the slot";
    }

    std::atomic<PromptStatus> secondStatus{PromptStatus::Ok};
    std::atomic<bool> secondReturned{false};
    std::thread t2([&] {
        auto r = gated2.requestCan(opts);
        secondStatus = r.status;
        secondReturned = true;
    });

    // Confirm the second op is genuinely queued (not yet acquired the slot)
    // before flipping the predicate — this is the "parked in the serializer"
    // shape a sequential test cannot represent.
    std::this_thread::sleep_for(150ms);
    ASSERT_FALSE(secondReturned.load()) << "second op must still be queued behind the live prompt";
    EXPECT_EQ(inner.totalCalls.load(), 1) << "only the first op has reached the prompter so far";

    // Mirrors a sibling's refusal landing while this op sat queued.
    stillWanted = false;

    // Release the first; the second wakes, acquires the slot, and must find
    // itself no longer wanted -- WITHOUT ever reaching the inner prompter.
    {
        std::lock_guard lock(inner.holdMutex);
        inner.releaseHold = true;
        inner.holdCv.notify_all();
    }
    t1.join();
    t2.join();

    EXPECT_TRUE(secondReturned.load());
    EXPECT_EQ(inner.totalCalls.load(), 1)
        << "the second op acquired the slot but must never reach the prompter once no longer wanted";
    EXPECT_NE(secondStatus.load(), PromptStatus::Ok) << "a skipped prompt cannot report Ok";
}

TEST(PromptSerializer, StillWantedPredicateNeverConsultedForPin)
{
    // The predicate is installed on the SAME decorator instance used for
    // requestPin below: gated() (used by requestPin/requestPinChange) must
    // never consult it, or an operational PIN prompt would be silently gated
    // by a generation concept that belongs to the cacheable CAN/MRZ secret
    // alone. A predicate that always returns false makes this unambiguous —
    // if requestPin ever consulted it, the prompt would be skipped and this
    // test would fail.
    PromptSerializer serializer;
    RecordingFakePrompter inner;
    // The fake's first entrant otherwise parks until released (used elsewhere
    // to force a queued second waiter); nothing else in THIS test needs that,
    // so release it up front and call from the test thread directly.
    inner.releaseHold = true;
    LibreSCRS::CancelSource src;
    SerializingPrompter gated{serializer, inner, src.token(), "card-A", [] { return false; }};

    PromptOptions opts = pinRequest();
    auto r = gated.requestPin(opts);
    EXPECT_EQ(r.status, PromptStatus::Ok) << "requestPin must never consult the still-wanted predicate";
    EXPECT_EQ(inner.totalCalls.load(), 1);
}

// -- an Ok answer with nothing typed ----------------------------------------
//
// Every secret prompt passes through SerializingPrompter. An empty secret is
// never a credential (an empty PIN handed to a plugin erases its deposit, an
// empty VERIFY is a status query, an empty CAN or MRZ opens no channel), so
// the decorator reports it exactly as a dismissed dialog -- save the new PIN
// of a change dialog: "ok" with an empty one is an error, since "keep the
// PIN" has its own answer.

TEST(PromptSerializer, AnEmptyAnswerIsADismissedPrompt)
{
    PromptSerializer serializer;
    LibreSCRS::Agent::Operations::FakePrompter inner;
    LibreSCRS::CancelSource src;
    SerializingPrompter gated{serializer, inner, src.token(), "card-A"};
    const PromptOptions opts = pinRequest();
    const PromptOptions change = changeRequest();
    const PromptResult empty{PromptStatus::Ok, LibreSCRS::Secure::String{}, ""};

    inner.pinResult = empty;
    inner.canResult = empty;
    inner.mrzResult = empty;
    for (const auto& r : {gated.requestPin(opts), gated.requestCan(opts), gated.requestMrz(opts)}) {
        EXPECT_EQ(r.status, PromptStatus::Cancelled);
        EXPECT_FALSE(r.secret.has_value());
    }

    inner.pinChangeResult =
        PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{}, LibreSCRS::Secure::String{"2222"}, ""};
    auto changed = gated.requestPinChange(change);
    EXPECT_EQ(changed.status, PromptStatus::Cancelled) << "an empty current PIN";
    EXPECT_FALSE(changed.current.has_value());
    EXPECT_FALSE(changed.newPin.has_value());

    inner.pinChangeResult =
        PinChangePromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1111"}, LibreSCRS::Secure::String{}, ""};
    const auto emptyNew = gated.requestPinChange(change);
    EXPECT_EQ(emptyNew.status, PromptStatus::Error) << "an empty new PIN with ok is an error";
    EXPECT_FALSE(emptyNew.current.has_value()) << "nothing of it is passed on";
    EXPECT_FALSE(emptyNew.newPin.has_value());

    // Control: a typed answer passes through untouched.
    inner.pinResult = PromptResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1234"}, ""};
    const auto typed = gated.requestPin(opts);
    EXPECT_EQ(typed.status, PromptStatus::Ok);
    ASSERT_TRUE(typed.secret.has_value());
    EXPECT_EQ(typed.secret->view(), "1234");
}

// A notice is a window like any other: while one stands for a card, no PIN
// dialog for that card stacks on top of it, and a notice waits its turn
// behind a live prompt the same way.
TEST(PromptSerializer, NoticeHoldsTheSingleDialogSlot)
{
    PromptSerializer serializer;
    RecordingFakePrompter inner;

    LibreSCRS::CancelSource src1;
    LibreSCRS::CancelSource src2;
    SerializingPrompter gated1{serializer, inner, src1.token(), "card-A"};
    SerializingPrompter gated2{serializer, inner, src2.token(), "card-A"};

    std::atomic<bool> noticeDone{false};
    std::atomic<bool> pinDone{false};

    std::thread t1([&] {
        EXPECT_EQ(gated1.showNotice(LibreSCRS::PrompterWire::NoticeKind::PinBlocked, PromptOptions{}),
                  PromptStatus::Ok);
        noticeDone = true;
    });

    {
        std::unique_lock lock(inner.holdMutex);
        ASSERT_TRUE(inner.holdCv.wait_for(lock, 2s, [&] { return inner.firstEntered; }))
            << "the notice must enter the slot";
    }

    std::thread t2([&] {
        PromptOptions opts;
        opts.purpose = LibreSCRS::PrompterWire::PromptPurpose::Use;
        EXPECT_EQ(gated2.requestPin(opts).status, PromptStatus::Ok);
        pinDone = true;
    });

    std::this_thread::sleep_for(200ms);
    EXPECT_EQ(inner.totalCalls.load(), 1) << "the PIN dialog must queue behind the notice, not stack on it";
    EXPECT_FALSE(pinDone.load());
    EXPECT_FALSE(noticeDone.load()) << "the notice is still standing";

    {
        std::lock_guard lock(inner.holdMutex);
        inner.releaseHold = true;
        inner.holdCv.notify_all();
    }
    t1.join();
    t2.join();

    EXPECT_TRUE(noticeDone.load());
    EXPECT_TRUE(pinDone.load());
    EXPECT_EQ(inner.totalCalls.load(), 2);
    EXPECT_EQ(inner.maxConcurrent.load(), 1) << "a notice and a PIN dialog never stand at once for one card";
}
