// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "pkcs11/SessionState.h"

#include "pkcs11/TemplateMatch.h"

#include <string>
#include <utility>

namespace LibreSCRS::Pkcs11Agent {

namespace {

// The last value of each range. A card object's handle stays below the derived
// keys' bit; a derived key's n stops one short of making the handle ~0.
constexpr std::uint64_t kLastObjectHandle = (std::uint64_t{1} << 63) - 1;
constexpr std::uint64_t kLastDerivedIndex = (std::uint64_t{1} << 63) - 2;

// The part of an object's identity its class does not give: the certificate a
// CKO_CERTIFICATE is, the key a key object is.
std::string tagOf(const Object& o)
{
    if (o.cls == CKO_CERTIFICATE)
        return o.certId;
    return std::string(o.keyIdentity.begin(), o.keyIdentity.end());
}

} // namespace

void SessionState::setModel(ObjectModel model)
{
    // The token each slot showed before this refresh: a session, a login and a
    // derived key belong to the card they were made with, and go when that
    // card does.
    struct Token
    {
        bool present = false;
        std::string serial;
    };
    std::map<CK_SLOT_ID, Token> before;
    for (const auto& [id, idx] : m_slotIndex) {
        const Slot& s = m_model.slots[idx];
        before.emplace(id, Token{s.tokenPresent, s.tokenPresent ? s.tokenSerial : std::string{}});
    }

    m_model = std::move(model);
    m_slotIndex.clear();
    for (std::size_t i = 0; i < m_model.slots.size(); ++i) {
        const std::string& reader = m_model.slots[i].readerPath;
        auto it = m_readerToSlot.find(reader);
        CK_SLOT_ID id;
        if (it == m_readerToSlot.end()) {
            id = m_nextSlotId++;
            m_readerToSlot.emplace(reader, id);
        } else {
            id = it->second;
        }
        m_slotIndex[id] = i;
    }

    for (const auto& [id, was] : before) {
        const Slot* now = slotById(id);
        const bool same =
            was.present && !was.serial.empty() && now != nullptr && now->tokenPresent && now->tokenSerial == was.serial;
        if (same)
            continue;
        if (was.present && !was.serial.empty()) {
            // The token left, or another one is seated: its handles and its
            // sessions go with it (PKCS#11: removing a token closes its sessions).
            forgetHandlesOf(id);
            closeAllSessions(id);
        } else {
            // A token that named no serial cannot be told from the next one, so
            // its handles, login and keys do not survive a refresh at all; its
            // sessions stay, or the slot could not be used between two refreshes.
            forgetHandlesOf(id);
            endLogin(id);
        }
    }
    assignHandles();
}

void SessionState::forgetHandlesOf(CK_SLOT_ID slot)
{
    std::erase_if(m_handles, [slot](const auto& entry) { return entry.first.slot == slot; });
}

void SessionState::assignHandles()
{
    m_objectAt.clear();
    m_slotHandles.clear();
    for (const auto& [id, idx] : m_slotIndex) {
        Slot& slot = m_model.slots[idx];
        std::vector<Object> exposed;
        std::vector<CK_OBJECT_HANDLE> handles;
        for (Object& obj : slot.objects) {
            const ObjectKey key{id, slot.tokenSerial, obj.cls, tagOf(obj)};
            CK_OBJECT_HANDLE h = CK_INVALID_HANDLE;
            if (const auto it = m_handles.find(key); it != m_handles.end()) {
                h = it->second;
            } else if (m_counters.nextObject != 0 && m_counters.nextObject <= kLastObjectHandle) {
                h = m_counters.nextObject++;
                m_handles.emplace(key, h);
            } else {
                continue; // no handle left to give it: not exposed
            }
            if (m_objectAt.contains(h))
                continue; // a second object of one identity: a handle names one object
            m_objectAt.emplace(h, ObjectAt{id, exposed.size()});
            handles.push_back(h);
            exposed.push_back(std::move(obj));
        }
        slot.objects = std::move(exposed);
        m_slotHandles.emplace(id, std::move(handles));
    }
}

std::vector<CK_SLOT_ID> SessionState::slotIds(bool tokenPresentOnly) const
{
    std::vector<CK_SLOT_ID> ids;
    for (const auto& [id, idx] : m_slotIndex) {
        if (tokenPresentOnly && !m_model.slots[idx].tokenPresent)
            continue;
        ids.push_back(id);
    }
    return ids;
}

const Slot* SessionState::slotById(CK_SLOT_ID id) const
{
    auto it = m_slotIndex.find(id);
    if (it == m_slotIndex.end())
        return nullptr;
    return &m_model.slots[it->second];
}

CK_SESSION_HANDLE SessionState::openSession(CK_SLOT_ID slot, CK_FLAGS flags)
{
    const CK_SESSION_HANDLE h = m_nextSession++;
    Session s;
    s.slot = slot;
    s.flags = flags;
    m_sessions.emplace(h, std::move(s));
    return h;
}

Session* SessionState::session(CK_SESSION_HANDLE h)
{
    auto it = m_sessions.find(h);
    return it == m_sessions.end() ? nullptr : &it->second;
}

bool SessionState::closeSession(CK_SESSION_HANDLE h)
{
    destroyDerivedKeysOfSession(h);
    const auto it = m_sessions.find(h);
    if (it == m_sessions.end())
        return false;
    const CK_SLOT_ID slot = it->second.slot;
    m_sessions.erase(it);
    // The login ends with the application's last session on the token.
    if (!slotHasSessions(slot))
        endLogin(slot);
    return true;
}

void SessionState::closeAllSessions(CK_SLOT_ID slot)
{
    endLogin(slot);
    for (auto it = m_sessions.begin(); it != m_sessions.end();) {
        if (it->second.slot == slot)
            it = m_sessions.erase(it);
        else
            ++it;
    }
}

bool SessionState::slotHasSessions(CK_SLOT_ID slot) const
{
    for (const auto& [h, s] : m_sessions)
        if (s.slot == slot)
            return true;
    return false;
}

bool SessionState::isLoggedIn(CK_SLOT_ID slot) const
{
    const auto it = m_logins.find(slot);
    return it != m_logins.end() && it->second.loggedIn;
}

void SessionState::setLoggedIn(CK_SLOT_ID slot, std::chrono::steady_clock::time_point now)
{
    SlotLogin& l = m_logins[slot];
    l.loggedIn = true;
    ++l.generation;
    l.checkedAt = now;
}

void SessionState::endLogin(CK_SLOT_ID slot)
{
    if (auto it = m_logins.find(slot); it != m_logins.end())
        it->second.loggedIn = false;
    destroyDerivedKeysOfSlot(slot);
}

std::uint64_t SessionState::loginGeneration(CK_SLOT_ID slot) const
{
    const auto it = m_logins.find(slot);
    return it == m_logins.end() ? 0 : it->second.generation;
}

bool SessionState::loginCheckDue(CK_SLOT_ID slot, std::chrono::steady_clock::time_point now) const
{
    const auto it = m_logins.find(slot);
    return it != m_logins.end() && it->second.loggedIn && now - it->second.checkedAt >= kLoginCheckInterval;
}

void SessionState::markLoginChecked(CK_SLOT_ID slot, std::chrono::steady_clock::time_point now)
{
    if (auto it = m_logins.find(slot); it != m_logins.end())
        it->second.checkedAt = now;
}

const Object* SessionState::resolveObject(CK_SLOT_ID slot, CK_OBJECT_HANDLE h) const
{
    const auto at = m_objectAt.find(h);
    if (at == m_objectAt.end() || at->second.slot != slot)
        return nullptr;
    const Slot* s = slotById(slot);
    if (!s || at->second.index >= s->objects.size())
        return nullptr;
    return &s->objects[at->second.index];
}

std::expected<std::vector<CK_OBJECT_HANDLE>, CK_RV> SessionState::findMatches(CK_SESSION_HANDLE session,
                                                                              CK_SLOT_ID slot, CK_ATTRIBUTE_PTR tmpl,
                                                                              CK_ULONG count,
                                                                              const ObjectAttributeReader& read) const
{
    std::vector<CK_OBJECT_HANDLE> out;
    const Slot* s = slotById(slot);
    const auto handles = m_slotHandles.find(slot);
    if (!s || handles == m_slotHandles.end())
        return out;

    for (std::size_t i = 0; i < s->objects.size() && i < handles->second.size(); ++i) {
        const Object& obj = s->objects[i];
        bool matched = false;
        if (const CK_RV rv = matchTemplate(
                tmpl, count, [&](CK_ATTRIBUTE& attr) { return read(obj, attr); }, matched);
            rv != CKR_OK)
            return std::unexpected(rv);
        if (matched)
            out.push_back(handles->second[i]);
    }

    // The application's derived keys on this slot, private: only a logged-in
    // session sees them.
    for (const auto& [h, key] : m_derived) {
        if (derivedKey(session, h) == nullptr)
            continue;
        bool matched = false;
        if (const CK_RV rv = matchDerivedKey(key, tmpl, count, matched); rv != CKR_OK)
            return std::unexpected(rv);
        if (matched)
            out.push_back(h);
    }
    return out;
}

std::optional<CK_OBJECT_HANDLE> SessionState::addDerivedKey(DerivedKey key)
{
    if (m_counters.nextDerived == 0 || m_counters.nextDerived > kLastDerivedIndex)
        return std::nullopt; // the range is spent; ~DerivedKey wipes the secret
    const CK_OBJECT_HANDLE h = kDerivedHandleBit | m_counters.nextDerived++;
    m_derived.emplace(h, std::move(key));
    return h;
}

const DerivedKey* SessionState::derivedKey(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE h) const
{
    const auto s = m_sessions.find(session);
    const auto k = m_derived.find(h);
    if (s == m_sessions.end() || k == m_derived.end())
        return nullptr;
    if (k->second.slot != s->second.slot || !isLoggedIn(s->second.slot))
        return nullptr;
    return &k->second;
}

bool SessionState::destroyDerivedKey(CK_OBJECT_HANDLE h)
{
    return m_derived.erase(h) > 0; // ~DerivedKey wipes the value
}

void SessionState::destroyDerivedKeysOfSlot(CK_SLOT_ID slot)
{
    std::erase_if(m_derived, [slot](const auto& entry) { return entry.second.slot == slot; });
}

void SessionState::destroyDerivedKeysOfSession(CK_SESSION_HANDLE creator)
{
    std::erase_if(m_derived, [creator](const auto& entry) { return entry.second.creator == creator; });
}

} // namespace LibreSCRS::Pkcs11Agent
