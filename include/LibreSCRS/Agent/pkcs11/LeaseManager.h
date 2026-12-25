// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/Identity.h> // CallerToken, ObjectId
#include <chrono>
#include <map>
#include <mutex>
#include <set>
#include <string>

namespace LibreSCRS::Agent::Pkcs11 {

// Lease scope: the connecting peer's opaque identity (caller) + the card's
// opaque identity (card). Both are neutral newtypes minted by the backend; the
// manager only compares them.
// caller = the CallerToken the wiring layer mints for the connecting peer.
// card   = the ObjectId the backend minted for the inserted card.
struct LeaseKey
{
    CallerToken caller;
    ObjectId card;
    [[nodiscard]] bool operator<(const LeaseKey& o) const noexcept
    {
        return caller < o.caller || (caller == o.caller && card < o.card);
    }
};

struct LeaseConfig
{
    std::chrono::seconds idleTimeout{std::chrono::minutes(10)}; // primary bound
    std::chrono::seconds maxLifetime{std::chrono::hours(8)};    // hard cap; 0 = none
};

// Pure lease state with an injected clock (steady_clock::time_point passed in).
// Thread-safe: a single internal mutex (the agent calls this from the bus
// thread, but card-remove signals may arrive on a monitor thread).
class LeaseManager
{
public:
    explicit LeaseManager(LeaseConfig config) : m_config(config) {}

    // Create/refresh a lease (called on a successful Pkcs11_1.Login). Resets
    // both the idle clock and (on first grant) the lifetime origin.
    void grant(const LeaseKey& key, std::chrono::steady_clock::time_point now);

    // True iff a non-expired lease exists for @p key at @p now.
    [[nodiscard]] bool isActive(const LeaseKey& key, std::chrono::steady_clock::time_point now);

    // If active, bump the idle clock and return true; else false (caller maps to
    // CKR_USER_NOT_LOGGED_IN). Called by SignRaw/Decrypt before the card op.
    [[nodiscard]] bool touch(const LeaseKey& key, std::chrono::steady_clock::time_point now);

    // An operation begun under the lease has just succeeded: the idle clock runs
    // from now, however long the operation took. Unlike touch, it does not ask
    // whether the idle bound passed meanwhile -- the operation was the use.
    // A lease that is gone stays gone, one past its maximum lifetime is not
    // extended, and what was verified in the lease is left as it is.
    void renew(const LeaseKey& key, std::chrono::steady_clock::time_point now);

    // PIN-as-consent verified state, scoped to the lease (NOT the PIN itself —
    // only which PINs, each by the pinId it goes by on the wire). The
    // raw-crypto flow prompts for a key's PIN on the first op of a lease with
    // a key under it, then calls markPinVerified with that pinId; subsequent
    // ops with a key under the same PIN query isPinVerified and skip the
    // re-prompt (the card keeps its verified state on the held session, and
    // for an ordinary key the plugin keeps the PIN deposited for that
    // session; this set decides who may use either). A PIN verified in the
    // lease never stands for another PIN of the card. Every PIN is forgotten
    // on grant/revoke, so a fresh login always re-verifies. Returns false for
    // an absent lease.
    [[nodiscard]] bool isPinVerified(const LeaseKey& key, const std::string& pinId);
    void markPinVerified(const LeaseKey& key, const std::string& pinId);
    // True iff the lease holds any verified PIN; false for an absent lease.
    // The raw-crypto flow asks it before the card is read: a lease with none
    // prompts for every key under a PIN.
    [[nodiscard]] bool anyPinVerified(const LeaseKey& key);
    // Forget one verified PIN WITHOUT dropping the lease — used by the
    // raw-crypto flow when a verify-skipped op finds the held channel was
    // silently dropped (the lease idle-timeout outlives the holder's idle-close),
    // so the next op with a key under that PIN re-prompts + re-verifies. No-op
    // for an absent lease.
    void clearPinVerified(const LeaseKey& key, const std::string& pinId);

    void revoke(const LeaseKey& key);             // C_Logout for one (caller,card)
    void revokeCard(ObjectId card);               // card removed
    void revokeCaller(const CallerToken& caller); // last session closed / client disconnect

    [[nodiscard]] std::chrono::seconds idleTimeout() const noexcept
    {
        return m_config.idleTimeout;
    }

private:
    struct Entry
    {
        std::chrono::steady_clock::time_point lastUse;
        std::chrono::steady_clock::time_point origin; // grant time (for maxLifetime)
        std::set<std::string> pinVerified;            // pinIds verified as consent in this lease
    };
    [[nodiscard]] bool isActiveLocked(const Entry& e, std::chrono::steady_clock::time_point now) const noexcept;

    LeaseConfig m_config;
    std::mutex m_mutex;
    std::map<LeaseKey, Entry> m_leases;
};

} // namespace LibreSCRS::Agent::Pkcs11
