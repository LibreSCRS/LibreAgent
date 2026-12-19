// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <array>
#include <string_view>

/// @file
/// @brief Single source of truth for the agent's optional feature-token
///        vocabulary — served verbatim on both wires (D-Bus `Manager1.Features`,
///        socket `HelloAck.features`) and consumed by the Qt client
///        (`AgentClient::features()` / `hasFeature()`).
///
/// Std-only by design (no LM, no Qt, no sdbus-c++): reachable from a
/// `LIBREAGENT_BUILD_CORE=OFF` configuration and from
/// the LibreDarwin socket daemon (a Core consumer, via FetchContent) alike, the
/// same dependency-light rule `wire/PreReadAuth.h` and `wire/OperationPhase.h`
/// follow. It sits directly under `include/LibreSCRS/Agent/` (not `wire/`)
/// because it is not itself a wire-shape mirror — it is the CATALOG both wires
/// and the client read from — but it ships in the same physical `include/`
/// tree Core/Wire/ClientQt already share, so no extra install-rule plumbing is
/// needed for it to reach any of them (see cmake/InstallExport.cmake).

namespace LibreSCRS::Agent {

/// @brief The feature tokens THIS build actually serves — i.e. the token's
///        serving surface exists in this repo (or, for a token another repo
///        serves, that repo re-points at this header instead of a local
///        literal). ONLY a token whose surface exists may appear here: a task
///        that lands a new surface moves its token from the `kPlannedFeatures`
///        list below into this array, in the SAME commit that lands the
///        surface — never advertise a capability before it exists.
///
/// Append-only, order not wire-significant (both wires carry it as an
/// unordered set; a client checks membership via `hasFeature()`, never
/// position). Kept in lockstep with the CDDL comment documenting the same
/// vocabulary (`wire/librescrs-agent.cddl`, near `hello-ack`) by a guard test
/// (`tests/wire/FeatureTokensGuardTest.cpp`) — update both together.
///
/// `"ec-keys"` (@since 5.0): EC keys end to end on both wires -- every
/// certificate's key facts (`keyId`, `keyType`, `keyBits`, `canDerive`), the
/// EC arm of `Pkcs11.PublicKey`, the required `mech` on `Pkcs11.SignRaw` and
/// `Pkcs11.Decrypt`, and `Pkcs11.Derive`. A client sends `Pkcs11.Derive` only to
/// an agent that serves this token: one without it drops the connection on
/// the unknown request.
///
/// `"login-state"` (@since 5.0): `Pkcs11.LoginState` -- whether a caller's
/// lease on a card still holds, asked without extending it. The socket
/// PKCS#11 module sends it only to an agent that serves this token, because
/// one without it drops the connection on the unknown request. The D-Bus
/// module calls `LoginState` without checking: an older agent answers
/// `UnknownMethod`, which the module reads as no answer.
///
/// `"key-identity"` (@since 5.0): keys addressed by their identity, the SHA-256
/// of the key's canonical SubjectPublicKeyInfo -- every certificate's
/// `pairing` and, when it names a key, its `keyIdentity`; the `keys` part of
/// the certificate listing; the raw operations and key activation by key
/// identity; a PIN's `pinId` derived from the PIN's own identity on the card.
/// A client that does not see it knows, before its first call, that the
/// agent was not built from the client's pinned release.
inline constexpr std::array<std::string_view, 10> kAgentFeatures{
    "credentials",    "card-type",  "token-info", "tsa-url",     "visual-sign",
    "layout-preview", "batch-sign", "ec-keys",    "login-state", "key-identity",
};

// kPlannedFeatures — reserved tokens with NO serving surface yet, so they are
// deliberately NOT compiled into kAgentFeatures above (pre-advertising a
// capability before its surface exists would let a client believe a request
// family works when the agent would still refuse it). Each entry moves into
// kAgentFeatures in the same commit that lands its serving surface.
//
// Empty today — every token this catalog has ever named has a serving
// surface. When a future increment reserves a new token ahead of its
// surface, it is declared here the SAME way (a same-sized
// std::array<std::string_view, N> literal), moved into kAgentFeatures once
// the surface lands.

} // namespace LibreSCRS::Agent
