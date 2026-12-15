// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
//
// A loader in miniature, for the moments a PKCS#11 module does not choose: the
// loader calling it from its own exit handler, the process exiting while a call
// is in flight on another thread, the process forking, another library in the
// process exporting the module's entry point, and the question of what the
// module leaves registered to run at exit. It is a plain program and not a test
// case, because the thing measured is the order of exit handlers: the handler
// below is registered BEFORE the module is loaded, so it runs AFTER everything
// the module and its libraries registered -- which is how an application that
// shuts its crypto library down from atexit() reaches a module.
//
// One source for every transport: the host that builds a module compiles this
// into its own program, from exactly ONE translation unit, and points it at its
// own module and agent double.
//
// Usage: <probe> <module-path> exit-sessions|exit-rpc|exit-abandon|exit-held|exit-fork|fork|fork-finalize
//        <probe> <module-path> interposed <library-exporting-C_GetFunctionList>
//        <probe> <module-path> registrations <count-the-module-registers-at-load>
// Exit status: 0 with PROBE-OK on stdout; 77 when the mode cannot be measured in
// this build; anything else names the check that failed.
// Env (fork-finalize): LIBRESCRS_PROBE_AGENT_LOG, the file the agent double
// writes `CONNECTIONS opened=<n> closed=<m>` lines to.

#include <LibreSCRS/Agent/pkcs11/pkcs11.h>

#include <dlfcn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <thread>

#if defined(__SANITIZE_ADDRESS__)
#define LIBRESCRS_LIFETIME_PROBE_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define LIBRESCRS_LIFETIME_PROBE_ASAN 1
#endif
#endif
#if defined(__linux__) && !defined(LIBRESCRS_LIFETIME_PROBE_ASAN)
#define LIBRESCRS_LIFETIME_PROBE_SPIES 1
#endif

namespace LibreSCRS::Pkcs11Agent::Testing::LifetimeProbe {

// Trivially destructible on purpose: nothing of the probe's own may be torn down
// between exit() and the late calls.
inline CK_FUNCTION_LIST_PTR g_fn = nullptr;
inline CK_SLOT_ID g_slot = 0;
inline CK_SESSION_HANDLE g_session = 0;
inline CK_SESSION_HANDLE g_secondSession = 0;
inline std::atomic<bool> g_signDone{false};
inline std::atomic<CK_RV> g_signRv{CKR_VENDOR_DEFINED};
inline CK_OBJECT_HANDLE g_certificate = CK_INVALID_HANDLE;
inline std::atomic<bool> g_lateCallsDone{false};
inline std::atomic<CK_RV> g_lateSignRv{CKR_VENDOR_DEFINED};
inline std::atomic<CK_RV> g_lateValueRv{CKR_VENDOR_DEFINED};
inline std::atomic<CK_RV> g_lateInfoRv{CKR_VENDOR_DEFINED};
inline std::atomic<CK_STATE> g_lateInfoState{0};
inline std::atomic<bool> g_heldDone{false};
inline std::chrono::steady_clock::time_point g_exitStarted{};
inline std::atomic<bool> g_forkDone{false};
inline std::atomic<int> g_forkStatus{-1};

// What the handler that runs last expects to find.
enum class Late {
    Sessions,  // sessions open, nothing in flight
    Signature, // a signature in flight, and more calls started while exiting
    Abandoned, // a signature that outlasts the module's patience
    Held,      // the same, and a second call holding the module's lock behind it
    Fork,      // a signature in flight, and a fork while exiting
};
inline Late g_late = Late::Sessions;

// Every exit registration the process makes once the probe is running, with the
// image it came from. Phases: 0 before the module, 1 its dlopen, 2 the first
// C_Initialize, 3 use, 4 C_Finalize and a second C_Initialize.
struct Registration
{
    int phase;
    const void* imageBase;
    char image[160];
};
inline constexpr int kMaxRegistrations = 128;
inline Registration g_registrations[kMaxRegistrations];
// Atomic: a transport's own thread may register too, alongside the caller's.
inline std::atomic<int> g_registrationCount{0};
inline std::atomic<int> g_phase{0};

inline void noteRegistration(void* where)
{
    const int slot = g_registrationCount.fetch_add(1);
    if (slot >= kMaxRegistrations)
        return;
    Registration& r = g_registrations[slot];
    r.phase = g_phase.load();
    Dl_info info{};
    const bool known = dladdr(where, &info) != 0 && info.dli_fname != nullptr;
    r.imageBase = known ? info.dli_fbase : nullptr;
    std::snprintf(r.image, sizeof(r.image), "%s", known ? info.dli_fname : "?");
}

[[noreturn]] inline void fail(int code, const char* what, CK_RV rv)
{
    std::fprintf(stderr, "probe: %s (rv=0x%lx)\n", what, static_cast<unsigned long>(rv));
    std::fflush(stderr);
    _exit(code);
}

inline void expect(CK_RV got, CK_RV want, int code, const char* what)
{
    if (got != want)
        fail(code, what, got);
}

inline CK_OBJECT_HANDLE findFirst(CK_OBJECT_CLASS cls)
{
    CK_ATTRIBUTE tmpl[] = {{CKA_CLASS, &cls, sizeof(cls)}};
    CK_OBJECT_HANDLE obj = CK_INVALID_HANDLE;
    CK_ULONG n = 0;
    if (g_fn->C_FindObjectsInit(g_session, tmpl, 1) != CKR_OK)
        return CK_INVALID_HANDLE;
    (void)g_fn->C_FindObjects(g_session, &obj, 1, &n);
    (void)g_fn->C_FindObjectsFinal(g_session);
    return n == 1 ? obj : CK_INVALID_HANDLE;
}

inline CK_RV openSession(CK_SESSION_HANDLE& session)
{
    return g_fn->C_OpenSession(g_slot, CKF_SERIAL_SESSION, nullptr, nullptr, &session);
}

// The double may still be seating its card: ask until a token shows, bounded.
inline bool waitForToken()
{
    for (int i = 0; i < 50; ++i) {
        CK_ULONG n = 1;
        if (g_fn->C_GetSlotList(CK_TRUE, &g_slot, &n) == CKR_OK && n >= 1)
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    return false;
}

inline bool waitFor(const std::atomic<bool>& done, std::chrono::seconds budget)
{
    const auto until = std::chrono::steady_clock::now() + budget;
    while (!done.load()) {
        if (std::chrono::steady_clock::now() > until)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    return true;
}

// Runs from exit(), after everything the module and its libraries registered.
inline void lateCalls()
{
    CK_ULONG n = 0;
    if (g_late == Late::Sessions) {
        // Each of these reaches the agent in an initialized module. This late it must not.
        expect(g_fn->C_GetSlotList(CK_FALSE, nullptr, &n), CKR_CRYPTOKI_NOT_INITIALIZED, 20, "late C_GetSlotList");
        CK_SESSION_HANDLE s = 0;
        expect(openSession(s), CKR_CRYPTOKI_NOT_INITIALIZED, 21, "late C_OpenSession");
        CK_SESSION_INFO info{};
        expect(g_fn->C_GetSessionInfo(g_session, &info), CKR_CRYPTOKI_NOT_INITIALIZED, 22, "late C_GetSessionInfo");
        expect(g_fn->C_CloseAllSessions(g_slot), CKR_CRYPTOKI_NOT_INITIALIZED, 26, "late C_CloseAllSessions");
        expect(g_fn->C_Finalize(nullptr), CKR_CRYPTOKI_NOT_INITIALIZED, 27, "late C_Finalize");
        // A new client now would start a thread over libraries that are shutting down.
        expect(g_fn->C_Initialize(nullptr), CKR_FUNCTION_FAILED, 28, "late C_Initialize");
    } else if (g_late == Late::Held) {
        // One call owns the agent's connection for longer than the module waits
        // at exit, and a second one holds the module's lock while it waits for
        // that connection. The module let go on time all the same, and what is
        // called now answers without waiting for that lock.
        const auto sinceExit = [] { return std::chrono::steady_clock::now() - g_exitStarted; };
        if (sinceExit() > std::chrono::seconds{40})
            fail(80, "the exit waited past the module's bound", 0);
        if (g_signDone.load())
            fail(81, "the call that owns the connection had already returned", 0);
        if (g_heldDone.load())
            fail(82, "the call meant to hold the module's lock had already returned", 0);
        expect(g_fn->C_GetSlotList(CK_FALSE, nullptr, &n), CKR_CRYPTOKI_NOT_INITIALIZED, 83,
               "late C_GetSlotList beside a held lock");
        expect(g_fn->C_CloseAllSessions(g_slot), CKR_CRYPTOKI_NOT_INITIALIZED, 84, "late C_CloseAllSessions");
        expect(g_fn->C_Finalize(nullptr), CKR_CRYPTOKI_NOT_INITIALIZED, 85, "late C_Finalize beside a held lock");
        expect(g_fn->C_Initialize(nullptr), CKR_FUNCTION_FAILED, 86, "late C_Initialize beside a held lock");
        if (sinceExit() > std::chrono::seconds{40})
            fail(87, "a late call waited for the module's lock", 0);
    } else {
        if (g_late == Late::Abandoned) {
            // The module stopped waiting and let go: uninitialized for everyone
            // else, while the call it could not wait out is still in the agent.
            if (g_signDone.load())
                fail(35, "the call to be abandoned returned before the module let go", 0);
            expect(g_fn->C_GetSlotList(CK_FALSE, nullptr, &n), CKR_CRYPTOKI_NOT_INITIALIZED, 36,
                   "late C_GetSlotList beside an abandoned call");
        }
        // The call that was in flight when the process began to exit still ends well.
        if (!waitFor(g_signDone, std::chrono::seconds{g_late == Late::Abandoned ? 15 : 5}))
            fail(24, "the signature in flight at exit never returned", 0);
        expect(g_signRv.load(), CKR_OK, 25, "the signature in flight at exit");
        if (g_late == Late::Signature) {
            // No new call to the agent starts in a process that is exiting:
            // not one that runs beside the other calls, not one that holds
            // them all up while it reads, and a question about the session is
            // answered from what the module already knows.
            if (!waitFor(g_lateCallsDone, std::chrono::seconds{8}))
                fail(37, "the calls started while exiting never returned", 0);
            expect(g_lateSignRv.load(), CKR_CRYPTOKI_NOT_INITIALIZED, 38, "a signature started while exiting");
            expect(g_lateValueRv.load(), CKR_DEVICE_REMOVED, 57, "a certificate read started while exiting");
            expect(g_lateInfoRv.load(), CKR_OK, 58, "C_GetSessionInfo while exiting");
            if (g_lateInfoState.load() != CKS_RO_USER_FUNCTIONS)
                fail(59, "C_GetSessionInfo while exiting lost the login", g_lateInfoState.load());
        }
        if (g_late == Late::Fork) {
            if (!waitFor(g_forkDone, std::chrono::seconds{15}))
                fail(55, "the fork made while exiting never finished", 0);
            if (g_forkStatus.load() != 0)
                fail(56, "the child forked while exiting failed", static_cast<CK_RV>(g_forkStatus.load()));
        }
        expect(g_fn->C_Finalize(nullptr), CKR_CRYPTOKI_NOT_INITIALIZED, 23, "late C_Finalize after a signature");
    }
    std::fputs("PROBE-OK\n", stdout);
    std::fflush(stdout);
}

inline CK_MECHANISM_TYPE firstSignMechanism()
{
    CK_MECHANISM_TYPE mechs[32];
    CK_ULONG n = 32;
    expect(g_fn->C_GetMechanismList(g_slot, mechs, &n), CKR_OK, 30, "C_GetMechanismList");
    for (const CK_MECHANISM_TYPE want : {CK_MECHANISM_TYPE{CKM_RSA_PKCS}, CK_MECHANISM_TYPE{CKM_ECDSA}})
        for (CK_ULONG i = 0; i < n; ++i)
            if (mechs[i] == want)
                return want;
    fail(31, "the token offers no signing mechanism", 0);
}

// Logs in and arms a signature on @p session; the key is the token's first.
inline void loginAndSignInit(CK_SESSION_HANDLE session)
{
    const CK_OBJECT_HANDLE key = findFirst(CKO_PRIVATE_KEY);
    if (key == CK_INVALID_HANDLE)
        fail(32, "no private key", 0);
    const CK_RV login = g_fn->C_Login(session, CKU_USER, nullptr, 0);
    if (login != CKR_OK && login != CKR_USER_ALREADY_LOGGED_IN)
        fail(33, "C_Login", login);
    CK_MECHANISM mech{firstSignMechanism(), nullptr, 0};
    expect(g_fn->C_SignInit(session, &mech, key), CKR_OK, 34, "C_SignInit");
}

inline CK_RV signOn(CK_SESSION_HANDLE session)
{
    CK_BYTE data[32] = {0x11};
    CK_BYTE sig[1024];
    CK_ULONG sigLen = sizeof(sig);
    return g_fn->C_Sign(session, data, sizeof(data), sig, &sigLen);
}

// Parks one signature inside the agent (the double answers late) on its own thread.
inline void startSignature()
{
    loginAndSignInit(g_session);
    std::thread([] {
        g_signRv.store(signOn(g_session));
        g_signDone.store(true);
    }).detach();
}

// Calls on a session of their own, made once the process is already exiting
// and the first signature is still out: a signature, the first read of a
// certificate's value (nothing has read it yet, so it would be a question to
// the agent), and the session's state, late enough after the login that the
// module would ask the agent whether the login still holds.
inline void startCallsWhileExiting()
{
    expect(openSession(g_secondSession), CKR_OK, 15, "second C_OpenSession");
    g_certificate = findFirst(CKO_CERTIFICATE);
    if (g_certificate == CK_INVALID_HANDLE)
        fail(16, "no certificate", 0);
    loginAndSignInit(g_secondSession);
    std::thread([] {
        std::this_thread::sleep_for(std::chrono::milliseconds{1300});
        g_lateSignRv.store(signOn(g_secondSession));
        CK_ATTRIBUTE value{CKA_VALUE, nullptr, 0};
        g_lateValueRv.store(g_fn->C_GetAttributeValue(g_secondSession, g_certificate, &value, 1));
        CK_SESSION_INFO info{};
        g_lateInfoRv.store(g_fn->C_GetSessionInfo(g_secondSession, &info));
        g_lateInfoState.store(info.state);
        g_lateCallsDone.store(true);
    }).detach();
}

// The first read of a certificate's value, made while the signature owns the
// agent's connection: it takes the module's lock and waits for that connection
// with the lock held.
inline void startReadBehindTheSignature()
{
    std::this_thread::sleep_for(std::chrono::milliseconds{200}); // the signature has the connection now
    std::thread([] {
        CK_ATTRIBUTE value{CKA_VALUE, nullptr, 0};
        (void)g_fn->C_GetAttributeValue(g_session, g_certificate, &value, 1);
        g_heldDone.store(true);
    }).detach();
}

// A child is not the application that initialized the module -- not even one
// forked while that application is on its way out. It leaves through _exit(),
// and that is all this says about how a child may leave: one forked while its
// parent is inside exit() inherits the C library's exit lock locked (glibc 2.41
// and later), and its own exit() would never return. No module can change that.
[[noreturn]] inline void childAfterFork()
{
    CK_ULONG n = 0;
    expect(g_fn->C_GetSlotList(CK_FALSE, nullptr, &n), CKR_CRYPTOKI_NOT_INITIALIZED, 40,
           "child C_GetSlotList before its own C_Initialize");
    expect(g_fn->C_Finalize(nullptr), CKR_CRYPTOKI_NOT_INITIALIZED, 41, "child C_Finalize before C_Initialize");
    // Its own C_Initialize gives it a module that works: a token, an object, a read through the agent.
    const auto t0 = std::chrono::steady_clock::now();
    expect(g_fn->C_Initialize(nullptr), CKR_OK, 42, "child C_Initialize");
    if (!waitForToken())
        fail(43, "the child sees no token after its own C_Initialize", 0);
    expect(openSession(g_session), CKR_OK, 44, "child C_OpenSession");
    const CK_OBJECT_HANDLE cert = findFirst(CKO_CERTIFICATE);
    if (cert == CK_INVALID_HANDLE)
        fail(45, "the child finds no certificate", 0);
    CK_ATTRIBUTE value{CKA_VALUE, nullptr, 0};
    expect(g_fn->C_GetAttributeValue(g_session, cert, &value, 1), CKR_OK, 46, "child CKA_VALUE");
    expect(g_fn->C_Finalize(nullptr), CKR_OK, 47, "child C_Finalize");
    if (std::chrono::steady_clock::now() - t0 > std::chrono::seconds{10})
        fail(48, "the child waited for a call that only the parent is in", 0);
    _exit(0);
}

// Forks from a thread of its own once the process is already exiting.
inline void startForkWhileExiting()
{
    std::thread([] {
        std::this_thread::sleep_for(std::chrono::milliseconds{800});
        const pid_t pid = fork();
        if (pid == 0)
            childAfterFork();
        int status = 0;
        const bool exited = pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status);
        g_forkStatus.store(exited ? WEXITSTATUS(status) : 255);
        g_forkDone.store(true);
    }).detach();
}

inline int forkWithACallInFlight()
{
    const pid_t pid = fork();
    if (pid < 0)
        fail(39, "fork", 0);
    if (pid == 0)
        childAfterFork();
    int status = 0;
    if (waitpid(pid, &status, 0) != pid)
        fail(49, "waitpid for the forked child", 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        fail(50, "the forked child failed", static_cast<CK_RV>(WIFEXITED(status) ? WEXITSTATUS(status) : 255));
    if (!waitFor(g_signDone, std::chrono::seconds{5}))
        fail(51, "the parent's signature never returned", 0);
    expect(g_signRv.load(), CKR_OK, 52, "the parent's signature across the fork");
    CK_SESSION_INFO info{};
    expect(g_fn->C_GetSessionInfo(g_session, &info), CKR_OK, 53, "the parent's session after the fork");
    expect(g_fn->C_Finalize(nullptr), CKR_OK, 54, "the parent's C_Finalize");
    std::fputs("PROBE-OK\n", stdout);
    return 0;
}

// The double's last word on its connections; false until it has said one.
inline bool agentConnections(const char* logPath, int& opened, int& closed)
{
    std::FILE* log = std::fopen(logPath, "r");
    if (log == nullptr)
        return false;
    bool any = false;
    char line[128];
    while (std::fgets(line, sizeof(line), log) != nullptr) {
        int o = 0;
        int c = 0;
        if (std::sscanf(line, "CONNECTIONS opened=%d closed=%d", &o, &c) == 2) {
            opened = o;
            closed = c;
            any = true;
        }
    }
    std::fclose(log);
    return any;
}

// A child that never execs and never calls the module -- a worker a server
// forks -- outlives the parent's use of the module. The agent ends a login when
// the connection it was made on ends, so the parent's C_Finalize has to end
// that connection at the agent even while such a child is alive: the child must
// not be holding a copy of it.
inline int finalizeBesideALiveChild()
{
    const char* logPath = std::getenv("LIBRESCRS_PROBE_AGENT_LOG");
    if (logPath == nullptr || *logPath == '\0')
        fail(90, "LIBRESCRS_PROBE_AGENT_LOG is not set", 0);
    int opened = 0;
    int closed = 0;
    // The parent's connection is up and the double has said so.
    for (int i = 0; i < 100 && !(agentConnections(logPath, opened, closed) && opened > closed); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds{50});
    if (opened <= closed)
        fail(91, "the agent double reports no open connection before the fork", static_cast<CK_RV>(opened));

    int alive[2];
    if (pipe(alive) != 0)
        fail(92, "pipe", 0);
    const pid_t pid = fork();
    if (pid < 0)
        fail(39, "fork", 0);
    if (pid == 0) {
        // Lives until the parent has its verdict, or is gone: the read ends
        // when the last writing end closes.
        (void)close(alive[1]);
        char byte = 0;
        (void)read(alive[0], &byte, 1);
        _exit(0);
    }
    (void)close(alive[0]);
    expect(g_fn->C_Finalize(nullptr), CKR_OK, 93, "the parent's C_Finalize beside a live child");
    bool ended = false;
    for (int i = 0; i < 100 && !ended; ++i) {
        ended = agentConnections(logPath, opened, closed) && opened == closed;
        if (!ended)
            std::this_thread::sleep_for(std::chrono::milliseconds{50});
    }
    if (!ended)
        fail(94, "the parent's connection is still open at the agent: the live child holds it",
             static_cast<CK_RV>(opened - closed));
    (void)close(alive[1]);
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        fail(95, "the child that only waited did not leave cleanly", 0);
    std::fputs("PROBE-OK\n", stdout);
    return 0;
}

inline void loadModule(const char* path, const void*& moduleBase)
{
    void* handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr)
        fail(10, dlerror(), 0);
    void* entry = dlsym(handle, "C_GetFunctionList");
    Dl_info info{};
    if (entry == nullptr || dladdr(entry, &info) == 0)
        fail(11, "C_GetFunctionList", 0);
    moduleBase = info.dli_fbase;
    if (reinterpret_cast<CK_C_GetFunctionList>(entry)(&g_fn) != CKR_OK || g_fn == nullptr)
        fail(11, "C_GetFunctionList", 0);
}

// What the module, and everything it loads, registers to run at exit -- counted
// as it happens, so the form of the instruction that registers cannot hide one.
inline int measureRegistrations(const char* modulePath, int expectedAtLoad)
{
#if !defined(LIBRESCRS_LIFETIME_PROBE_SPIES)
    (void)modulePath;
    (void)expectedAtLoad;
    std::fputs("probe: exit registrations cannot be observed in this build; not measured\n", stderr);
    return 77;
#else
    const void* moduleBase = nullptr;
    g_phase = 1;
    loadModule(modulePath, moduleBase);
    g_phase = 2;
    expect(g_fn->C_Initialize(nullptr), CKR_OK, 12, "C_Initialize");
    g_phase = 3;
    if (!waitForToken())
        fail(13, "no token present", 0);
    expect(openSession(g_session), CKR_OK, 14, "C_OpenSession");
    for (const CK_OBJECT_CLASS cls : {CK_OBJECT_CLASS{CKO_CERTIFICATE}, CK_OBJECT_CLASS{CKO_PUBLIC_KEY}}) {
        const CK_OBJECT_HANDLE obj = findFirst(cls);
        if (obj == CK_INVALID_HANDLE)
            fail(60, "an object is missing", cls);
        // Whatever each class reads from the agent: the DER, the public key.
        for (const CK_ATTRIBUTE_TYPE type :
             {CK_ATTRIBUTE_TYPE{CKA_VALUE}, CK_ATTRIBUTE_TYPE{CKA_MODULUS}, CK_ATTRIBUTE_TYPE{CKA_EC_POINT}}) {
            CK_ATTRIBUTE attr{type, nullptr, 0};
            (void)g_fn->C_GetAttributeValue(g_session, obj, &attr, 1);
        }
    }
    loginAndSignInit(g_session);
    expect(signOn(g_session), CKR_OK, 61, "C_Sign");
    expect(g_fn->C_CloseAllSessions(g_slot), CKR_OK, 62, "C_CloseAllSessions");
    g_phase = 4;
    expect(g_fn->C_Finalize(nullptr), CKR_OK, 63, "C_Finalize");
    expect(g_fn->C_Initialize(nullptr), CKR_OK, 64, "second C_Initialize");
    if (!waitForToken())
        fail(65, "no token after the second C_Initialize", 0);
    expect(g_fn->C_Finalize(nullptr), CKR_OK, 66, "second C_Finalize");
    g_phase = 5;

    const int count = std::min(g_registrationCount.load(), kMaxRegistrations);
    int atLoad = 0;
    int lastOfModule = -1;
    int afterInit = 0;
    for (int i = 0; i < count; ++i) {
        const Registration& r = g_registrations[i];
        const bool mine = r.imageBase == moduleBase;
        std::printf("probe: registration phase=%d %s%s\n", r.phase, r.image, mine ? " (the module)" : "");
        if (mine && r.phase == 1)
            ++atLoad;
        if (mine && r.phase == 2)
            lastOfModule = i;
        if (r.phase >= 3)
            ++afterInit;
    }
    // The listing is the evidence for a verdict below that leaves through _exit().
    std::fflush(stdout);
    if (atLoad != expectedAtLoad)
        fail(70, "the module registered a different number of exit handlers at load", static_cast<CK_RV>(atLoad));
    // The module's own exit handler: registered in the first C_Initialize, and
    // the LAST registration of the process. Whatever registers after it is torn
    // down before it, while the module still runs.
    if (lastOfModule < 0)
        fail(71, "C_Initialize registered no exit handler", 0);
    if (lastOfModule != count - 1 || afterInit != 0)
        fail(72, "something registered an exit handler after the module's own", static_cast<CK_RV>(afterInit));
    std::fputs("PROBE-OK\n", stdout);
    return 0;
#endif
}

inline int run(int argc, char** argv)
{
    const std::string_view mode = argc >= 3 ? argv[2] : "";
    const bool withExtra = mode == "interposed" || mode == "registrations";
    const bool atExit = mode == "exit-rpc" || mode == "exit-abandon" || mode == "exit-held" || mode == "exit-fork";
    const bool withCall = atExit || mode == "fork";
    const bool plain = mode == "exit-sessions" || mode == "fork-finalize";
    if (!(plain || withCall || withExtra) || argc != (withExtra ? 4 : 3)) {
        std::fputs("usage: <probe> <module-path> exit-sessions|exit-rpc|exit-abandon|exit-held|exit-fork|"
                   "fork|fork-finalize|interposed <lib>|registrations <n>\n",
                   stderr);
        return 2;
    }
    if (mode == "registrations")
        return measureRegistrations(argv[1], std::atoi(argv[3]));

    // BEFORE dlopen: this handler then runs after everything the module registers.
    if (mode != "fork" && mode != "fork-finalize" && std::atexit(lateCalls) != 0)
        return 2;
    // Another library that exports the entry point, ahead of the module in the
    // global scope: what a process that links p11-kit looks like to the module.
    if (mode == "interposed" && dlopen(argv[3], RTLD_NOW | RTLD_GLOBAL) == nullptr)
        fail(9, dlerror(), 0);

    const void* moduleBase = nullptr;
    loadModule(argv[1], moduleBase);
    expect(g_fn->C_Initialize(nullptr), CKR_OK, 12, "C_Initialize");
    if (!waitForToken())
        fail(13, "no token present", 0);
    expect(openSession(g_session), CKR_OK, 14, "C_OpenSession");

    if (mode == "exit-sessions" || mode == "interposed")
        std::exit(0); // sessions open, no C_Finalize
    if (mode == "fork-finalize")
        return finalizeBesideALiveChild();
    if (mode == "exit-rpc")
        startCallsWhileExiting();
    if (mode == "exit-held") {
        g_certificate = findFirst(CKO_CERTIFICATE);
        if (g_certificate == CK_INVALID_HANDLE)
            fail(16, "no certificate", 0);
    }
    startSignature();
    if (mode == "exit-held")
        startReadBehindTheSignature();
    if (mode == "exit-fork")
        startForkWhileExiting();
    std::this_thread::sleep_for(std::chrono::milliseconds{300}); // the first signature is in the agent now
    if (mode == "fork")
        return forkWithACallInFlight();
    g_late = mode == "exit-rpc"       ? Late::Signature
             : mode == "exit-abandon" ? Late::Abandoned
             : mode == "exit-held"    ? Late::Held
                                      : Late::Fork;
    g_exitStarted = std::chrono::steady_clock::now();
    std::exit(0); // a call in flight on another thread
}

} // namespace LibreSCRS::Pkcs11Agent::Testing::LifetimeProbe

#if defined(LIBRESCRS_LIFETIME_PROBE_SPIES)
// The probe's own __cxa_atexit, ahead of libc's for every image loaded after
// it: static destructors, function-local statics and atexit() all arrive here.
// Needs the program linked to export its symbols. Not available under ASan (its
// runtime owns this name) or where a library's calls bind to libc directly.
extern "C" __attribute__((visibility("default"), used)) int __cxa_atexit(void (*fn)(void*), void* arg,
                                                                         void* dso) noexcept
{
    using Real = int (*)(void (*)(void*), void*, void*);
    static const Real real = reinterpret_cast<Real>(dlsym(RTLD_NEXT, "__cxa_atexit"));
    LibreSCRS::Pkcs11Agent::Testing::LifetimeProbe::noteRegistration(dso != nullptr ? dso
                                                                                    : reinterpret_cast<void*>(fn));
    return real(fn, arg, dso);
}
#endif
