// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// SessionState — the module's per-process session/object/cursor bookkeeping
// behind the C_* ABI. Holds the live slot model (built from an AgentClient
// snapshot), the slotID<->reader mapping, opaque object handles, and per-session
// find / sign / decrypt cursors. It performs NO D-Bus and NO crypto: Module.cpp
// owns the AgentClient and feeds snapshots in; SessionState answers the pure
// handle/cursor questions. An object's handle is looked up by what the object
// is -- its slot, its token's serial, its class and its certificate id or key
// identity -- so it stays with the object across refreshes and is never given
// to another one.

#pragma once

#include <LibreSCRS/Agent/KeyIdentity.h>
#include <LibreSCRS/Agent/KeyType.h>
#include <LibreSCRS/Agent/crypto/Mechanism.h>
#include "pkcs11/DerivedKeys.h"
#include <LibreSCRS/Agent/pkcs11/ObjectModel.h>
#include <LibreSCRS/Agent/pkcs11/pkcs11.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace LibreSCRS::Pkcs11Agent {

/// @brief A live sign operation initialised by C_SignInit.
struct SignCursor
{
    bool active = false;
    std::string reader;
    LibreSCRS::Agent::KeyIdentityBytes key{}; ///< The key the operation runs with.
    std::uint32_t keyBits = 0;
    CK_MECHANISM_TYPE mechanism = CKM_RSA_PKCS; ///< As C_SignInit admitted it.
    /// What the agent is asked to run, resolved once by C_SignInit: for
    /// CKM_RSA_PKCS_PSS it depends on the parameters, which are not kept.
    /// None until then -- a cursor that names no mechanism signs nothing.
    std::optional<LibreSCRS::Agent::Mechanism> agentMechanism;
    /// CKM_RSA_PKCS_PSS only: the digest length the input must have exactly; 0 otherwise.
    std::size_t pssDigestLength = 0;
    LibreSCRS::Agent::KeyType keyType = LibreSCRS::Agent::KeyType::Other;
    std::vector<std::uint8_t> accumulated; ///< For the C_SignUpdate multi-part path.
};

/// @brief A live decrypt operation initialised by C_DecryptInit.
struct DecryptCursor
{
    bool active = false;
    std::string reader;
    LibreSCRS::Agent::KeyIdentityBytes key{}; ///< The key the operation runs with.
    std::uint32_t keyBits = 0;
    std::vector<std::uint8_t> accumulated; ///< For the C_DecryptUpdate multi-part path.
};

/// @brief A live C_FindObjects enumeration.
struct FindCursor
{
    bool active = false;
    std::vector<CK_OBJECT_HANDLE> matches;
    std::size_t next = 0;
};

/// @brief One open PKCS#11 session.
struct Session
{
    CK_SLOT_ID slot = 0;
    CK_FLAGS flags = 0;
    FindCursor find;
    SignCursor sign;
    DecryptCursor decrypt;
    /// @brief A blocking agent RPC (login / sign / decrypt) is in flight on this
    ///        session, with the global lock RELEASED. Re-entrant blocking calls
    ///        on the same session are refused (CKR_OPERATION_ACTIVE) so the op
    ///        cursors cannot be mutated under the running RPC.
    bool rpcInFlight = false;
};

/// @brief Serves one attribute of a card object by the module's buffer protocol:
///        what C_GetAttributeValue answers for it.
using ObjectAttributeReader = std::function<CK_RV(const Object&, CK_ATTRIBUTE&)>;

/// @brief Where the two handle counters of a SessionState start: the card
///        objects' and the derived keys'.
struct HandleCounters
{
    std::uint64_t nextObject = 1;
    std::uint64_t nextDerived = 1;
};

/// @brief Per-process session/object state behind the C_* ABI.
class SessionState
{
public:
    /// @brief A state whose handle counters start at @p start.
    explicit SessionState(HandleCounters start = {}) : m_counters(start) {}

    /// @brief The handle counters as they stand now: where a later state
    ///        starts so that it gives out none of this one's handles.
    [[nodiscard]] HandleCounters counters() const noexcept
    {
        return m_counters;
    }

    /// @brief Replace the slot model from a fresh agent snapshot. Slot IDs are
    ///        assigned by reader-path order and kept STABLE across refreshes so
    ///        a slot id a caller holds keeps meaning the same reader.
    ///
    /// An object the same token showed before keeps its handle; a new one gets
    /// the next one, and an object no handle is left for is not exposed. A
    /// token that left or was replaced by another (its serial differs) takes
    /// its handles and its sessions with it, as PKCS#11 has it for a removed
    /// token. A token that names no serial cannot be told from the next one:
    /// every refresh gives its objects new handles and ends its login, and its
    /// sessions stay. A handle of the old token is therefore invalid from the
    /// first call that refreshes the model, not before.
    void setModel(ObjectModel model);

    [[nodiscard]] const ObjectModel& model() const noexcept
    {
        return m_model;
    }

    /// @brief All slot IDs (optionally only token-present ones).
    [[nodiscard]] std::vector<CK_SLOT_ID> slotIds(bool tokenPresentOnly) const;

    /// @brief Resolve a slot id to its model slot (nullptr if unknown).
    [[nodiscard]] const Slot* slotById(CK_SLOT_ID id) const;

    // --- sessions ----------------------------------------------------------
    [[nodiscard]] CK_SESSION_HANDLE openSession(CK_SLOT_ID slot, CK_FLAGS flags);
    [[nodiscard]] Session* session(CK_SESSION_HANDLE h);
    bool closeSession(CK_SESSION_HANDLE h);
    void closeAllSessions(CK_SLOT_ID slot);
    /// @brief Slot ids that still have at least one open session.
    [[nodiscard]] bool slotHasSessions(CK_SLOT_ID slot) const;

    // --- login ---------------------------------------------------------------
    // PKCS#11 v2.40 section 5.6: a login belongs to the application on the
    // token, so every session of a slot shares it, the ones opened later too.

    /// @brief How often the module asks the agent whether a login still holds:
    ///        NSS asks the module no more often than this (LOGIN_DELAY_TIME).
    static constexpr std::chrono::seconds kLoginCheckInterval{1};

    [[nodiscard]] bool isLoggedIn(CK_SLOT_ID slot) const;
    /// @brief Every session of @p slot is a user session from now on. The agent
    ///        has just granted the login, so it counts as checked at @p now.
    void setLoggedIn(CK_SLOT_ID slot, std::chrono::steady_clock::time_point now);
    /// @brief Every session of @p slot is public again, and the token's private
    ///        session objects go with the login. Idempotent.
    void endLogin(CK_SLOT_ID slot);
    /// @brief Counts the logins of @p slot, so an answer about an earlier one
    ///        is not taken for the current one.
    [[nodiscard]] std::uint64_t loginGeneration(CK_SLOT_ID slot) const;
    /// @brief @p slot is logged in and was last checked with the agent at least
    ///        kLoginCheckInterval before @p now.
    [[nodiscard]] bool loginCheckDue(CK_SLOT_ID slot, std::chrono::steady_clock::time_point now) const;
    void markLoginChecked(CK_SLOT_ID slot, std::chrono::steady_clock::time_point now);

    // --- objects -----------------------------------------------------------
    /// @brief The object @p h names on @p slot; nullptr for a handle the
    ///        current model does not expose there.
    [[nodiscard]] const Object* resolveObject(CK_SLOT_ID slot, CK_OBJECT_HANDLE h) const;

    /// @brief Object handles on @p slot that serve every attribute of @p tmpl with exactly its bytes
    ///        (see TemplateMatch.h): the card's objects, read through @p read, then the derived keys
    ///        @p session may see.
    /// @return The handles, or the first error a read failed with that is the device's or the token's
    ///         state (TemplateMatch.h stopsSearch): an object that could not be read just now is not
    ///         reported as absent. Any other failed read is no match.
    [[nodiscard]] std::expected<std::vector<CK_OBJECT_HANDLE>, CK_RV>
    findMatches(CK_SESSION_HANDLE session, CK_SLOT_ID slot, CK_ATTRIBUTE_PTR tmpl, CK_ULONG count,
                const ObjectAttributeReader& read) const;

    // --- derived keys (C_DeriveKey) -----------------------------------------
    /// @brief The high bit marks a derived key's handle. A card object's
    ///        handle is 1 ... 2^63 - 1 and never has it; a derived key's is the
    ///        bit with n in 1 ... 2^63 - 2, so it is never ~0
    ///        (CK_UNAVAILABLE_INFORMATION). Neither is given twice while the
    ///        module is in the process.
    static constexpr CK_OBJECT_HANDLE kDerivedHandleBit = CK_OBJECT_HANDLE{1} << 63;
    [[nodiscard]] static bool isDerivedHandle(CK_OBJECT_HANDLE h) noexcept
    {
        return (h & kDerivedHandleBit) != 0;
    }
    /// @brief Keep @p key, under a handle never given before.
    /// @return The handle; nullopt when the range is spent, and the key (its
    ///         secret wiped) is not kept.
    [[nodiscard]] std::optional<CK_OBJECT_HANDLE> addDerivedKey(DerivedKey key);
    /// @brief The derived key @p h as @p session sees it: the same slot, and
    ///        only while that slot is logged in (it is a private object).
    [[nodiscard]] const DerivedKey* derivedKey(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE h) const;
    bool destroyDerivedKey(CK_OBJECT_HANDLE h);
    void destroyDerivedKeysOfSlot(CK_SLOT_ID slot);

private:
    ObjectModel m_model;
    std::map<std::string, CK_SLOT_ID> m_readerToSlot; ///< stable reader-path -> slot id
    CK_SLOT_ID m_nextSlotId = 0;
    std::map<CK_SLOT_ID, std::size_t> m_slotIndex; ///< slot id -> index into m_model.slots
    std::map<CK_SESSION_HANDLE, Session> m_sessions;
    CK_SESSION_HANDLE m_nextSession = 1;
    struct SlotLogin
    {
        bool loggedIn = false;
        std::uint64_t generation = 0;
        std::chrono::steady_clock::time_point checkedAt{};
    };
    std::map<CK_SLOT_ID, SlotLogin> m_logins;
    std::map<CK_OBJECT_HANDLE, DerivedKey> m_derived;
    HandleCounters m_counters;

    // What a card object is, as its handle is looked up: the token it is on,
    // its class, and its certId (a certificate) or key identity (a key).
    struct ObjectKey
    {
        CK_SLOT_ID slot = 0;
        std::string tokenSerial;
        CK_OBJECT_CLASS cls = CKO_DATA;
        std::string tag;
        auto operator<=>(const ObjectKey&) const = default;
    };
    // Where an exposed handle's object is in the current model.
    struct ObjectAt
    {
        CK_SLOT_ID slot = 0;
        std::size_t index = 0;
    };
    std::map<ObjectKey, CK_OBJECT_HANDLE> m_handles;                   ///< every handle given, by object
    std::map<CK_OBJECT_HANDLE, ObjectAt> m_objectAt;                   ///< the handles the model exposes
    std::map<CK_SLOT_ID, std::vector<CK_OBJECT_HANDLE>> m_slotHandles; ///< per slot, in object order

    void destroyDerivedKeysOfSession(CK_SESSION_HANDLE creator);
    void forgetHandlesOf(CK_SLOT_ID slot);
    void assignHandles();
};

static_assert(sizeof(CK_OBJECT_HANDLE) == 8, "the derived-key handle bit needs a 64-bit handle");

} // namespace LibreSCRS::Pkcs11Agent
