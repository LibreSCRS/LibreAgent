// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/value/ErrorTaxonomy.h>
#include <LibreSCRS/Agent/Identity.h>                 // OperationId
#include <LibreSCRS/Agent/backend/OperationChannel.h> // OperationChannel, ResultPayload
#include <LibreSCRS/Agent/OperationPhase.h>           // OperationPhase, OperationStatus
#include <LibreSCRS/Agent/OperationState.h>           // OperationState
#include <LibreSCRS/Agent/operations/Seams.h>         // OperationPhaseSink
#include <LibreSCRS/CancelToken.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

namespace LibreSCRS::Agent::Operations {

class GroupRelay;
class IdentityGroupFeed;

class OperationBase : public OperationPhaseSink, public GroupSink
{
public:
    // Construct with the shared OperationState BEFORE the channel is
    // built; the backend factory passes the same shared_ptr to both the
    // channel and this ctor. No post-construction rebind.
    OperationBase(std::unique_ptr<OperationChannel> channel, std::shared_ptr<OperationState> state);

    // Variant that takes a prompter-cancel callback. requestCancel
    // invokes the callback when the op is currently in
    // OperationPhase::AwaitingConsent so the prompter dismisses its modal.
    // Production wiring sets the callback to the backend prompter client's cancel();
    // tests pass an empty callback (default ctor) or a recording fake.
    OperationBase(std::unique_ptr<OperationChannel> channel, std::shared_ptr<OperationState> state,
                  std::function<void()> prompterCancelCallback);

    virtual ~OperationBase();

    OperationBase(const OperationBase&) = delete;
    OperationBase& operator=(const OperationBase&) = delete;

    // Public entry-point invoked by the per-reader worker thread.
    void runOnWorker();

    // Value-own an arbitrary shared collaborator for this op's whole lifetime.
    // A read/sign worker abandoned while blocked in the consent prompt is
    // detached to the process-lifetime zombie list and outlives the composition
    // that owned its collaborators; co-owning the prompter + the prompt gate
    // here keeps exactly the two members the post-unblock unwind touches
    // unconditionally alive until this op (and its blocked call) finally drains,
    // rather than dereferencing freed memory. The backend additionally co-owns the
    // op's bus connection through this seam, so the channel's adaptor emit +
    // unregister at zombie drain touch a live connection (the vector is destroyed
    // AFTER m_channel — see its declaration). Held as shared_ptr<void> so the op
    // stays agnostic to the collaborator types. Call before the op is enqueued.
    void keepAlive(std::shared_ptr<void> owner);

    // Bind the agent-wide shutdown-cancel token: when the backend begins
    // teardown it cancels that token, which trips THIS op's cancel source so the
    // flow returns Cancelled at its post-prompt gate BEFORE touching any
    // torn-down collaborator (credentials / lease / broker / terminal seam). It
    // deliberately does NOT dismiss the prompter modal a second time — the
    // backend's cross-connection CancelCurrent owns that, and a second dismiss
    // would put two threads on the one prompter connection a wedged worker is
    // pumping inline. shutdownRequested() then lets doWork() skip the wire
    // completion. Call before the op is enqueued; a default (never-cancellable)
    // token is a no-op.
    void bindShutdownToken(LibreSCRS::CancelToken shutdownToken) noexcept;

    // Reclaim this op's per-op auxiliary thread (the watchdog) once it is
    // terminal, WITHOUT destroying the op (it stays exported for the cleanup
    // grace). Called by the per-reader worker thread after runOnWorker()
    // returns, and by the manager's bus, cleanup and card-removal (host
    // monitor) threads for an op it ends without running (its watchdog is
    // then never armed). NEVER from the watchdog thread itself: it would
    // join itself. Idempotent.
    void quiesce() noexcept;

    // Bus thread -> worker: trips the cancel flag in the shared state.
    // Idempotent. Used both by Operation1.Cancel() dispatch and by the
    // OperationManager's drain / NameOwnerChanged paths.
    void requestCancel() noexcept;

    // Trips the cancel exactly like requestCancel(), but does NOT dismiss the
    // prompter: when the op was waiting at a consent prompt it returns a COPY of
    // the dismissal callback for the caller to invoke, empty otherwise. For a
    // caller that holds a lock the dismissal must not run under (it can be a
    // synchronous IPC call). The callbacks the operations pass capture only
    // agent-lifetime pointers (prompter, serializer) and the card key by value,
    // so invoking the copy after this op was destroyed is safe. If the copy
    // cannot be made the dismissal runs inline and the result is empty.
    [[nodiscard]] std::function<void()> cancelWithoutDismissing() noexcept;

    // Auto-cancel finish: drain loop on ReaderRemoved / CardRemoved calls
    // this to terminate queued ops with errorCode = CardRemoved instead of
    // a vanilla Cancelled (errorCode = None).
    void finishCardRemoved() noexcept;

    // Cancel finish for an op that never started: the manager takes it out of
    // the reader's queue and ends it here, so a client's cancel does not wait
    // for the op ahead of it. Trips cancel, then finishes Cancelled/None with
    // the message the running flows give a cancel.
    void finishCancelled() noexcept;

    // Watchdog finish: per-op timer expired before the worker observed
    // its cancel + finish on its own. Trips cancel and finishes with
    // ErrorCode::WatchdogTimeout. Idempotent via the same std::once_flag
    // gate as finish(): if doWork has already finished, this is a no-op.
    void finishWatchdogTimeout() noexcept;

    // Called by abandonOrJoin on the IN-FLIGHT op just before its wedged worker
    // is detached to the never-joined zombie list. The default is a no-op. An op
    // that parks a separate thread on its completion may override this to release
    // that waiter NOW, so the thread is not parked until the detached worker's
    // uncancellable doWork (wedged in an SCardTransmit) finally returns — which it
    // may never do. The deferred-async PKCS#11 ops carry no such waiter (their
    // reply is released by the closure's fail-closed destructor when the op is
    // destroyed), so the hook is a no-op for them today; it remains a defensive
    // extension point, exercised by the abandon unit test. MUST be idempotent +
    // safe to race the detached worker. Called on the bus/monitor thread.
    virtual void onAbandoned() noexcept {}

    // Has finish() already fired? Observed by the OperationManager (the
    // watchdog-firing path needs to decide whether to replace a worker
    // that may still be stuck in doWork).
    [[nodiscard]] bool isFinished() const noexcept
    {
        return m_finished.load(std::memory_order_acquire);
    }

    // Terminal property mirrors. Valid (race-free) only AFTER finish() has
    // run; a client reads them within the cleanup grace window to recover a
    // Finished signal it may have missed (see the XML doc block).
    [[nodiscard]] bool completed() const noexcept
    {
        return m_state && m_state->completed.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::uint32_t terminalStatus() const noexcept
    {
        return m_state ? m_state->terminalStatus.load(std::memory_order_acquire) : 0u;
    }
    [[nodiscard]] std::uint32_t terminalErrorCode() const noexcept
    {
        return m_state ? m_state->terminalErrorCode.load(std::memory_order_acquire) : 0u;
    }
    [[nodiscard]] bool isCancelled() const noexcept
    {
        return m_state && m_state->cancelled.load(std::memory_order_acquire);
    }
    [[nodiscard]] const LibreSCRS::CancelToken& cancelTokenForTest() const noexcept
    {
        return m_token;
    }

    // Did the watchdog time this op out? Latched before the op is finished, so a
    // true answer means the op is (or is about to be) finished as WatchdogTimeout
    // even if its doWork() has not returned.
    [[nodiscard]] bool watchdogFired() const noexcept
    {
        return m_watchdogFired.load(std::memory_order_acquire);
    }

    // The op's current phase (an OperationPhase value), as last set.
    [[nodiscard]] std::uint32_t phase() const noexcept
    {
        return m_state ? m_state->phase.load(std::memory_order_acquire) : 0u;
    }

    // Test-only observer: how many phase transitions PASSED the watchdog arm-phase
    // filter (Connecting/Authenticating/Reading) — counted before the arm CAS, so
    // it counts *accepted arms*, not *fired timers*. The contract is ONE PER
    // MACHINE-PHASE ENTRY: an op that never prompts arms once, while an op that
    // returns to Authenticating/Reading after each AwaitingConsent arms once per
    // return (the consent entry disarms; see disarmWatchdog()). That makes the "a
    // non-arming phase does not arm" property genuinely testable — the count would
    // exceed the number of machine-phase entries if, say, Timestamping were ever
    // added to the filter — which the CAS-gated single fire alone cannot prove.
    [[nodiscard]] unsigned watchdogArmAttempts() const noexcept
    {
        return m_watchdogArmAttempts.load(std::memory_order_acquire);
    }

    // The opaque operation id this op is tracked under. Stamped by the
    // OperationManager right after the op is recorded in its tracking tables
    // (m_byId / m_senderToOps), so the manager can scrub those tables by id when
    // an op is destroyed off the normal cleanup path (a destructive worker
    // teardown). Empty (==0) until stamped (the bus-less test enqueue path never
    // stamps it, and never records the op in the tables either).
    void setId(OperationId id) noexcept
    {
        m_id = id;
    }
    [[nodiscard]] OperationId id() const noexcept
    {
        return m_id;
    }

    // OperationPhaseSink override -- public surface so IdentityReadFlow
    // (which holds an OperationPhaseSink&) can drive transitions through
    // AwaitingConsent and Authenticating from outside this class. Calls
    // are forwarded to the same internal setPhase the worker uses.
    void setPhase(std::uint32_t phase) noexcept override;

    // OperationPhaseSink override: retires the running watchdog, starts one
    // with the full budget and reports the current phase to the client again.
    // Worker thread only, like setPhase.
    void restartMachineDeadline() noexcept override;

    // GroupSink override -- public surface so IdentityReadFlow (which holds a
    // GroupSink&) can push each field group from outside this class, exactly
    // like setPhase above. Forwarded one hop to the channel's emitGroup.
    //
    // Called on the worker thread inside this op's own doWork() -- and, for an op
    // attached to another op's background read (see followIdentityGroupFeed), on
    // the reader's thread of THAT op or on a bus thread (GroupRelay::release),
    // while this op is still queued. The attaching op's GroupRelay keeps this
    // object alive for the duration of any such call: the manager defers the end
    // of an attached op until the relay is idle, and doWork() closes the relay
    // before it emits anything itself. Never call it without that guarantee.
    void groupReady(const GroupSnapshot& group) noexcept override;

    // The groups this op's background read has produced and the relays following
    // it, or null for an op that has none (the default). Called only by
    // OperationManager, under the worker's mutex, on the op the worker is
    // running; it emits nothing.
    [[nodiscard]] virtual std::shared_ptr<IdentityGroupFeed> identityGroupFeed() const noexcept
    {
        return {};
    }

    // Offered the feed of the op the worker is running, while this op is queued
    // behind it: an op that reads the same card attaches a parked relay over
    // itself and returns it; the default and every mismatch return null. Called
    // only by OperationManager, under the worker's mutex; it emits nothing and
    // installs nothing -- the caller releases the relay once the client can
    // receive (see OperationManager::enqueueLocked).
    [[nodiscard]] virtual std::shared_ptr<GroupRelay> followIdentityGroupFeed(IdentityGroupFeed& /*feed*/)
    {
        return {};
    }

    // The relay this op was attached through, or null. Called by the manager's
    // paths that end a queued op, on any thread and without a lock, and by tests.
    [[nodiscard]] virtual std::shared_ptr<GroupRelay> groupRelay() const noexcept
    {
        return {};
    }

    // Whether this op's channel loses a group emitted before the client has read
    // the op's state (see OperationChannel::groupsAwaitObserver), and the shared
    // state the host marks observed. For the manager, which decides when to
    // release a relay.
    [[nodiscard]] bool channelAwaitsObserver() const noexcept
    {
        return m_channel && m_channel->groupsAwaitObserver();
    }
    [[nodiscard]] std::shared_ptr<OperationState> sharedState() const noexcept
    {
        return m_state;
    }

protected:
    // Subclass implements the actual work. Runs on the worker thread.
    virtual void doWork() = 0;

    // Test-only: replaces the watchdog timer's stop-token wait. Its return is not
    // a verdict (libstdc++ can return false when the stop lands inside the wait),
    // so a test can force that false on every run. Set before the op runs.
    using WatchdogWait = std::function<bool(std::unique_lock<std::mutex>&, std::stop_token, std::chrono::seconds,
                                            const std::function<bool()>&)>;
    void setWatchdogWaitForTest(WatchdogWait wait)
    {
        m_watchdogWaitForTest = std::move(wait);
    }

    // True once the agent-wide shutdown-cancel token bound via
    // bindShutdownToken() has fired. doWork() consults it AFTER the flow returns
    // to SKIP the wire completion (finish / Result emit): the reply channel + the
    // broker are being torn down, so the client observes agent-gone via the
    // dropped connection rather than a completion into freed memory.
    [[nodiscard]] bool shutdownRequested() const noexcept;

    [[nodiscard]] LibreSCRS::CancelToken token() const noexcept
    {
        return m_token;
    }

    // Subclass-driven terminal transition. Idempotent via std::once_flag.
    // setPhase(Done) is implicit.
    void finish(OperationStatus status, ErrorCode code, std::string msgKey, std::string msgFallback) noexcept;

    // Emit the operation's high-level result (Identity1/Certificates1/Photo1/
    // Sign1.Result) through the backend channel, fired BEFORE finish() per the
    // strict Result-before-Finished ordering contract. The channel selects and
    // marshals the matching variant arm. Returns false when a required
    // large-result seal failed (Photo1/Sign1 memfd): the Sign/GetPhoto ops turn
    // that into finish(Error, CommunicationError, "op.memfd_failed") so a seal
    // failure never leaks as Finished(Ok) with no result signal. Returns true
    // otherwise — including a null channel (test/no-bus), which is a no-op
    // success. Identity/Certificates deliver inline and discard the always-true
    // status.
    [[nodiscard]] bool emitResult(const ResultPayload& result) noexcept
    {
        return m_channel ? m_channel->emitResult(result) : true;
    }

private:
    // Arms the watchdog timer on a transition into Connecting, Authenticating
    // or Reading while no timer is running. Further transitions inside that
    // phase set are no-ops (only one timer runs at a time). Wakes via the
    // per-op condition_variable + stop_token; the cv is notified by finish()
    // so the timer thread observes the op completing early and exits without
    // firing the timeout finish.
    void armWatchdogIfNeeded(std::uint32_t newPhase);

    // Starts the timer with the full budget unless one is already running.
    void startWatchdog();

    // Stop and JOIN the running watchdog, clearing the armed flag so a later
    // machine phase can arm a fresh one. Joining is not optional: the arm was
    // one-shot precisely so timer threads could not stack (see the comment on
    // armWatchdogIfNeeded), and a re-armable watchdog that did not join would
    // reintroduce that hazard once per retry rather than once per operation.
    // Called on the worker thread only, from setPhase(AwaitingConsent) and
    // restartMachineDeadline().
    void disarmWatchdog() noexcept;

    // Shutdown-cancel of THIS op's token only: trip the cancel source + the
    // shared cancelled flag, invoked from the bound shutdown token's callback.
    // Unlike requestCancel() it does NOT invoke the prompter-cancel callback (see
    // bindShutdownToken()).
    void requestShutdownCancel() noexcept;

    // Prompter-cancel callback (the backend prompter client's cancel forwarder in
    // production; may be empty in tests that do not exercise the path).
    std::function<void()> m_prompterCancelCallback;

    std::shared_ptr<OperationState> m_state;
    // Shared collaborators this op value-owns for its whole lifetime (see
    // keepAlive()). Declared BEFORE m_channel so it is destroyed AFTER it: a
    // co-owned bus connection (the backend keepAlives the typed op's connection
    // share here) must still be alive when m_channel's adaptor unregisters against
    // it at op destruction — a zombie op abandoned past teardown may be the last
    // owner, so releasing the connection before the channel unregister would be a
    // use-after-free.
    std::vector<std::shared_ptr<void>> m_keepAlives;
    std::unique_ptr<OperationChannel> m_channel;
    // The op's opaque operation id (empty == 0 until OperationManager stamps it
    // via setId on the production enqueue path).
    OperationId m_id;
    // Propagates the shared cancel flag into the LM CancelToken the seam
    // layer consumes. Wired in the ctor body so bus-side Cancel and
    // worker-side token observation share a single cancellation signal.
    LibreSCRS::CancelSource m_cancelSource;
    LibreSCRS::CancelToken m_token;
    std::once_flag m_finishOnce;
    // Mirror of the std::once_flag for external observation. Stored AFTER
    // emitFinished completes (i.e. inside the call_once body) so a
    // concurrent isFinished() reader never reports "true" before the
    // channel has actually emitted Finished.
    std::atomic<bool> m_finished{false};

    // Watchdog: armed on a Connecting/Authenticating/Reading entry, disarmed
    // on entry to AwaitingConsent, so it measures MACHINE time only and never
    // the holder; restartMachineDeadline() replaces it with a fresh one.
    // m_watchdogArmed gates the arm path (one live timer at a time).
    // m_watchdogCv (condition_variable_any so it supports stop_token wait)
    // wakes the timer thread early when finish() runs to completion, and when
    // disarmWatchdog() retires it.
    std::atomic<bool> m_watchdogArmed{false};
    // Latched by finishWatchdogTimeout() BEFORE it trips cancel, and read by
    // finish() to force the terminal outcome. Without it the timeout is a race
    // it can lose: tripping cancel wakes a cooperating doWork, which reaches
    // finish() with its own Cancelled/None first and takes the once_flag, so a
    // hung operation the watchdog killed reports as an ordinary cancellation
    // with no error code — indistinguishable from the user cancelling it, which
    // is exactly what this error code exists to say. Once the watchdog has
    // decided to time out, that decision is the outcome regardless of which
    // thread reaches finish() first.
    std::atomic<bool> m_watchdogFired{false};
    // Test-only: counts phase transitions that passed the arm-phase filter, before
    // the arm CAS (see watchdogArmAttempts()). Not on any wire/ABI surface.
    std::atomic<unsigned> m_watchdogArmAttempts{0};
    std::mutex m_watchdogMutex;
    std::condition_variable_any m_watchdogCv;
    std::jthread m_watchdog;
    WatchdogWait m_watchdogWaitForTest;

    // Agent-wide shutdown-cancel token (default = never-cancellable). Observed by
    // shutdownRequested(); its callback trips this op's cancel source. Declared
    // LAST so the registration is torn down (waiting out any in-flight callback)
    // before the cancel source + state the callback touches.
    LibreSCRS::CancelToken m_shutdownToken;
    LibreSCRS::CancelToken::Registration m_shutdownReg;
};

} // namespace LibreSCRS::Agent::Operations
