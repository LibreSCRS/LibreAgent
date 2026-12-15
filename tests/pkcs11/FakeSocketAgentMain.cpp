// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Standalone process that stands the socket agent double up on a path given to
// it, and idles until killed. Used by the pkcs11-tool integration test so an
// EXTERNAL consumer can drive the real C_* ABI against a fake card backend,
// exactly as a deployed application would drive it against the real agent.
//
// Argv: <socket-path> [hasCard(0|1)] [preReadAuth(None|Mrz|Can)] [signDelayMs]
//
// Stdout: READY once it listens, then a line `CONNECTIONS opened=<n> closed=<m>`
// each time a connection is accepted or ends.

#include "fakes/FakeSocketAgent.h"

#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>
#include <system_error>

namespace {
volatile std::sig_atomic_t g_stop = 0;
void onSignal(int)
{
    g_stop = 1;
}
} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fputs("usage: FakeSocketAgentMain <socket-path> [hasCard] [preReadAuth] [signDelayMs]\n", stderr);
        return 2;
    }
    namespace T = LibreSCRS::Agent::Test;
    namespace W = LibreSCRS::Agent::Wire;

    const bool hasCard = argc < 3 || std::strcmp(argv[2], "0") != 0;
    const std::string preRead = argc >= 4 ? argv[3] : "None";
    const W::PreReadAuth auth = (preRead == "Can")   ? W::PreReadAuth::Can
                                : (preRead == "Mrz") ? W::PreReadAuth::Mrz
                                                     : W::PreReadAuth::None;

    // SIGPIPE would take this process down when a consumer disconnects
    // mid-reply, which is an ordinary thing for a consumer to do.
    std::signal(SIGPIPE, SIG_IGN);
    std::signal(SIGTERM, onSignal);
    std::signal(SIGINT, onSignal);

    T::FakeSocketAgent fake;
    fake.setPath(argv[1]);
    if (hasCard) {
        fake.addReader(T::kReader0, /*hasCard=*/true, T::kCard0, auth);
        fake.addCert(T::kCard0, T::kCertId, /*signingCapable=*/true, T::kDecryptableKeyUsage);
    } else {
        fake.addReader(T::kReader0);
    }
    // A signature that answers late lets a consumer be caught mid-call.
    if (argc >= 5) {
        const std::string_view text = argv[4];
        int delayMs = 0;
        const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), delayMs);
        if (ec != std::errc{} || end != text.data() + text.size() || delayMs < 0) {
            std::fputs("usage: signDelayMs must be a non-negative integer of milliseconds\n", stderr);
            return 2;
        }
        fake.delayCall(T::Call::PkSignRaw, std::chrono::milliseconds{delayMs});
    }
    fake.start();

    // Readiness on stdout, so the harness waits on an event rather than a sleep.
    std::fputs("READY\n", stdout);
    std::fflush(stdout);

    int opened = 0;
    int closed = 0;
    while (g_stop == 0) {
        const timespec ts{0, 50 * 1000 * 1000};
        nanosleep(&ts, nullptr);
        // What a consumer cannot see from its own side: whether the agent's
        // end of a connection has ended.
        const int nowOpened = fake.connectionsOpened();
        const int nowClosed = fake.connectionsClosed();
        if (nowOpened != opened || nowClosed != closed) {
            opened = nowOpened;
            closed = nowClosed;
            std::printf("CONNECTIONS opened=%d closed=%d\n", opened, closed);
            std::fflush(stdout);
        }
    }
    fake.stop();
    return 0;
}
