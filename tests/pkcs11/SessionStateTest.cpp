// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The handles SessionState gives the card's objects: one per object, kept for
// as long as the token is the same one, and never given to another object.
#include "pkcs11/DerivedKeys.h"
#include "pkcs11/SessionState.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace LibreSCRS::Pkcs11Agent;

namespace {

// The last handle of each range: a card object's handle stays below the
// derived keys' bit, and a derived key's never reaches ~0.
constexpr std::uint64_t kLastObject = (std::uint64_t{1} << 63) - 1;
constexpr std::uint64_t kLastDerived = (std::uint64_t{1} << 63) - 2;

LibreSCRS::Agent::KeyIdentityBytes identityFilledWith(std::uint8_t b)
{
    LibreSCRS::Agent::KeyIdentityBytes id{};
    id.fill(b);
    return id;
}

// The three objects of one pair: a certificate, and the key it offers.
std::vector<Object> pairOf(const std::string& certId, std::uint8_t key)
{
    std::vector<Object> out;
    for (const CK_OBJECT_CLASS cls : {CKO_CERTIFICATE, CKO_PUBLIC_KEY, CKO_PRIVATE_KEY}) {
        Object o;
        o.cls = cls;
        o.certId = certId;
        o.label = certId;
        o.ckaId = {key};
        o.keyIdentity = identityFilledWith(key);
        out.push_back(std::move(o));
    }
    return out;
}

Slot slotWith(std::string reader, std::string serial, std::vector<Object> objects)
{
    Slot s;
    s.readerPath = std::move(reader);
    s.tokenPresent = true;
    s.tokenSerial = std::move(serial);
    s.objects = std::move(objects);
    return s;
}

ObjectModel modelOf(std::vector<Slot> slots)
{
    ObjectModel m;
    m.slots = std::move(slots);
    return m;
}

std::vector<Object> concat(std::vector<Object> a, const std::vector<Object>& b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

// Every handle of @p slot's card objects, as a search with no template finds them.
std::vector<CK_OBJECT_HANDLE> handlesOn(const SessionState& st, CK_SLOT_ID slot)
{
    const auto found =
        st.findMatches(0, slot, nullptr, 0, [](const Object&, CK_ATTRIBUTE&) { return CK_RV{CKR_GENERAL_ERROR}; });
    EXPECT_TRUE(found.has_value());
    return found.value_or(std::vector<CK_OBJECT_HANDLE>{});
}

// What each handle of @p slot stands for: the object's class and its certId
// (a certificate) or key identity (a key).
std::map<std::pair<CK_OBJECT_CLASS, std::string>, CK_OBJECT_HANDLE> handleOfEachObject(const SessionState& st,
                                                                                       CK_SLOT_ID slot)
{
    std::map<std::pair<CK_OBJECT_CLASS, std::string>, CK_OBJECT_HANDLE> out;
    for (const CK_OBJECT_HANDLE h : handlesOn(st, slot)) {
        const Object* o = st.resolveObject(slot, h);
        EXPECT_NE(o, nullptr);
        if (o == nullptr)
            continue;
        const std::string tag =
            o->cls == CKO_CERTIFICATE ? o->certId : std::string(o->keyIdentity.begin(), o->keyIdentity.end());
        out.emplace(std::pair{o->cls, tag}, h);
    }
    return out;
}

DerivedKey derivedOn(CK_SLOT_ID slot)
{
    DerivedKey key;
    key.slot = slot;
    key.value.assign(4, 0x5A);
    return key;
}

bool disjoint(const std::vector<CK_OBJECT_HANDLE>& a, const std::vector<CK_OBJECT_HANDLE>& b)
{
    const std::set<CK_OBJECT_HANDLE> sa(a.begin(), a.end());
    return std::ranges::none_of(b, [&sa](CK_OBJECT_HANDLE h) { return sa.contains(h); });
}

} // namespace

// A counter at the end of its range gives out its last handle and then none:
// a handle is never given twice, and ~0 (CK_UNAVAILABLE_INFORMATION) never.
TEST(SessionStateHandles, ACounterAtItsEndNeverRepeatsAHandle)
{
    SessionState st{{.nextObject = kLastObject, .nextDerived = kLastDerived}};
    st.setModel(modelOf({slotWith("a", "card-a", concat(pairOf("c1", 0x01), pairOf("c2", 0x02)))}));

    const Slot* slot = st.slotById(0);
    ASSERT_NE(slot, nullptr);
    EXPECT_EQ(slot->objects.size(), 1u) << "an object no handle is left for is not exposed";
    EXPECT_EQ(handlesOn(st, 0), std::vector<CK_OBJECT_HANDLE>{kLastObject});
    EXPECT_NE(st.resolveObject(0, kLastObject), nullptr);

    const std::optional<CK_OBJECT_HANDLE> first = st.addDerivedKey(derivedOn(0));
    ASSERT_TRUE(first.has_value());
    EXPECT_EQ(*first, SessionState::kDerivedHandleBit | kLastDerived);
    EXPECT_NE(*first, ~CK_OBJECT_HANDLE{0});
    EXPECT_EQ(st.addDerivedKey(derivedOn(0)), std::nullopt) << "the range is spent";
    EXPECT_NE(*first, kLastObject);
}

// A counter that starts at 0 gives out no handle at all: 0 is
// CK_INVALID_HANDLE, which names no object.
TEST(SessionStateHandles, ACounterAtZeroNeverGivesTheInvalidHandle)
{
    SessionState st{{.nextObject = 0}};
    st.setModel(modelOf({slotWith("a", "card-a", pairOf("c1", 0x01))}));

    const Slot* slot = st.slotById(0);
    ASSERT_NE(slot, nullptr);
    EXPECT_TRUE(slot->objects.empty()) << "an object no handle is left for is not exposed";
    for (const CK_OBJECT_HANDLE h : handlesOn(st, 0))
        EXPECT_NE(h, CK_OBJECT_HANDLE{CK_INVALID_HANDLE});
    EXPECT_EQ(st.resolveObject(0, CK_INVALID_HANDLE), nullptr);
}

// A state made with an earlier state's counters gives out none of its handles:
// what C_Finalize and the next C_Initialize do.
TEST(SessionStateHandles, TheCountersCarryOverToTheNextState)
{
    const ObjectModel model = modelOf({slotWith("a", "card-a", concat(pairOf("c1", 0x01), pairOf("c2", 0x02)))});
    SessionState a;
    a.setModel(model);
    const std::vector<CK_OBJECT_HANDLE> before = handlesOn(a, 0);
    const std::optional<CK_OBJECT_HANDLE> derivedBefore = a.addDerivedKey(derivedOn(0));
    ASSERT_EQ(before.size(), 6u);
    ASSERT_TRUE(derivedBefore.has_value());

    SessionState b{a.counters()};
    b.setModel(model);
    const std::vector<CK_OBJECT_HANDLE> after = handlesOn(b, 0);
    const std::optional<CK_OBJECT_HANDLE> derivedAfter = b.addDerivedKey(derivedOn(0));
    ASSERT_EQ(after.size(), 6u);
    ASSERT_TRUE(derivedAfter.has_value());
    EXPECT_TRUE(disjoint(before, after)) << "a handle of the earlier state was given again";
    EXPECT_NE(*derivedBefore, *derivedAfter);
}

// A token that names no serial cannot be told from the next one: every refresh
// gives its objects new handles, and the old ones resolve to nothing. Its
// sessions stay, as they stay when its login ends on every refresh.
TEST(SessionStateHandles, ATokenWithoutASerialGetsNewHandlesOnEveryRefresh)
{
    const ObjectModel model = modelOf({slotWith("a", "", pairOf("c1", 0x01))});
    SessionState st;
    st.setModel(model);
    const CK_SESSION_HANDLE session = st.openSession(0, CKF_SERIAL_SESSION);
    const std::vector<CK_OBJECT_HANDLE> before = handlesOn(st, 0);
    ASSERT_EQ(before.size(), 3u);

    st.setModel(model);
    const std::vector<CK_OBJECT_HANDLE> after = handlesOn(st, 0);
    EXPECT_EQ(after.size(), 3u);
    EXPECT_TRUE(disjoint(before, after));
    for (const CK_OBJECT_HANDLE h : before)
        EXPECT_EQ(st.resolveObject(0, h), nullptr) << h;
    EXPECT_NE(st.session(session), nullptr) << "the session stays";
}

// The same token listed in another order keeps the handle of every object.
TEST(SessionStateHandles, TheSameObjectKeepsItsHandleAcrossARefresh)
{
    std::vector<Object> objects = concat(pairOf("c1", 0x01), pairOf("c2", 0x02));
    SessionState st;
    st.setModel(modelOf({slotWith("a", "card-a", objects)}));
    const auto before = handleOfEachObject(st, 0);
    ASSERT_EQ(before.size(), 6u);

    std::ranges::reverse(objects);
    st.setModel(modelOf({slotWith("a", "card-a", objects)}));
    EXPECT_EQ(handleOfEachObject(st, 0), before);
}
