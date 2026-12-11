// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include <string>

namespace LibreSCRS::Agent {

// The exact set of per-card caches dropped when a card (or its reader) is
// removed, all keyed on the card object path. This is the SINGLE source of truth
// shared by the AgentService card-removal hook (setOnKeyRemoved) and its
// regression test, so *which* caches are invalidated on removal is genuinely
// under test rather than re-mirrored by hand: dropping one from here breaks both
// production and the test together.
//
// The reader half is releaseReaderOnCardRemoved() in
// presence/CardResolutionPolicy.h; the PKCS#11 login-lease revocation stays in
// the hook itself — it needs the frontend.
inline void invalidateCardRemovalCaches(CredentialCache& credentialCache, CardReadCache& cardReadCache,
                                        CredentialSnapshotCache& snapshotCache, const std::string& cardPath)
{
    // retire, not invalidate, in all three: an operation still running on the
    // reader's worker (or a slot queued for this card) writes after this hook,
    // and the key is dead (a re-insert gets a new key).
    // CAN/MRZ secrets and the card's refusal history.
    credentialCache.retire(cardPath);
    // The identity/certificate read cache.
    cardReadCache.retire(cardPath);
    // The per-card ListCredentials snapshot: its id namespace is void once the
    // card is gone.
    snapshotCache.retire(cardPath);
}

} // namespace LibreSCRS::Agent
