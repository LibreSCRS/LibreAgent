#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 hirashix0
#
# Drives the lifetime probe against the real module with the socket agent
# double as the card backend: a loader that calls the module from its own exit
# handler, exits while a call is in flight, forks, finalizes beside a child it
# forked, shares the process with
# another exporter of the entry point, or counts what the module registers to
# run at exit. The probe is built in this tree, so unlike the pkcs11-tool run
# this one has no reason to skip under a sanitizer.
#
# Args: $1 FakeSocketAgentMain  $2 module  $3 probe  $4.. the probe's mode and its argument
# Env:  LIBRESCRS_PROBE_SIGN_DELAY_MS -- how late the double answers a signature (default 2500)
#       LIBRESCRS_PROBE_AGENT_LOG is set here for the probe: the double's stdout
set -euo pipefail

FAKE_AGENT="$1"
MODULE="$2"
PROBE="$3"
shift 3

# Short on purpose: sun_path is 104 bytes on Darwin.
SOCK="${TMPDIR:-/tmp}/lp11-life-$$.sock"
OUT="$(mktemp "${TMPDIR:-/tmp}/lp11-life.XXXXXX")"
rm -f "${SOCK}"
export LIBRESCRS_AGENT_SOCK="${SOCK}"
# Where the double says which of its connections have ended (fork-finalize).
export LIBRESCRS_PROBE_AGENT_LOG="${OUT}"

# The double answers a signature late, so the probe can be caught mid-call.
"${FAKE_AGENT}" "${SOCK}" 1 None "${LIBRESCRS_PROBE_SIGN_DELAY_MS:-2500}" >"${OUT}" &
FAKE_PID=$!
cleanup() {
    # Killed outright: asked to stop, the double first waits out a late answer
    # it still owes, which no check here is waiting for.
    kill -KILL "${FAKE_PID}" 2>/dev/null || true
    wait "${FAKE_PID}" 2>/dev/null || true
    rm -f "${SOCK}" "${OUT}"
}
trap cleanup EXIT

ready=0
for _ in $(seq 1 50); do
    if grep -q '^READY$' "${OUT}"; then ready=1; break; fi
    sleep 0.1
done
if [[ "${ready}" -ne 1 ]]; then
    echo "the agent double never reported READY" >&2
    exit 1
fi

rc=0
RESULT="$("${PROBE}" "${MODULE}" "$@")" || rc=$?
echo "${RESULT}"
if [[ "${rc}" -eq 77 ]]; then
    exit 77 # the probe says why on stderr
fi
if [[ "${rc}" -ne 0 ]]; then
    echo "probe $*: exit status ${rc}" >&2
    exit 1
fi
# The status alone is not the verdict: a probe whose late calls never ran exits 0 too.
if ! grep -q '^PROBE-OK$' <<<"${RESULT}"; then
    echo "probe $*: exited 0 without reaching its last check" >&2
    exit 1
fi
