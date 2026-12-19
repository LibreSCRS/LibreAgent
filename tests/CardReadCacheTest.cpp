// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <LibreSCRS/Agent/cache/CardReadCache.h>
#include <LibreSCRS/Agent/value/CardReadSnapshot.h>
#include <LibreSCRS/Agent/value/CertSnapshot.h>
#include "util/Sha256Hex.h"

#include <gtest/gtest.h>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using LibreSCRS::Agent::CardReadCache;
using LibreSCRS::Agent::CardReadSnapshot;
using LibreSCRS::Agent::CertSnapshot;
using LibreSCRS::Agent::FieldType;
using LibreSCRS::Agent::RetiredKeys;
using namespace std::chrono_literals;

namespace {

std::vector<CertSnapshot> makeCerts(std::string certId)
{
    CertSnapshot cert;
    cert.certId = std::move(certId);
    cert.signingCapable = true;
    cert.ekuOids = {"1.3.6.1.5.5.7.3.4"};
    cert.chainSubjectCns = {"ANA ANIC"};
    // A field group with a text value so the cert scrub branch is exercised on drop.
    cert.fields.push_back({.groupKey = "subject",
                           .labelKey = "g.subject",
                           .labelFallback = "Subject",
                           .fields = {{.fieldKey = "cn",
                                       .labelKey = "f.cn",
                                       .labelFallback = "CN",
                                       .type = FieldType::Text,
                                       .textValue = "ANA ANIC",
                                       .binaryValue = {}}}});
    std::vector<CertSnapshot> certs;
    certs.push_back(std::move(cert));
    return certs;
}

CardReadSnapshot makeSnap(std::string cardType)
{
    CardReadSnapshot snap;
    snap.cardType = std::move(cardType);
    snap.groups.push_back({.groupKey = "personal",
                           .labelKey = "g.personal",
                           .labelFallback = "Personal",
                           .fields = {{.fieldKey = "name",
                                       .labelKey = "f.name",
                                       .labelFallback = "Name",
                                       .type = FieldType::Text,
                                       .textValue = "ANA",
                                       .binaryValue = {}},
                                      // A non-empty photo field so the binary
                                      // (photo) zeroize branch of scrub() is
                                      // actually exercised on drop.
                                      {.fieldKey = "photo",
                                       .labelKey = "f.photo",
                                       .labelFallback = "Photo",
                                       .type = FieldType::Photo,
                                       .textValue = {},
                                       .binaryValue = {0xFF, 0xD8, 0xFF, 0xE0}}}});
    return snap;
}

// Two certificates with their DER, each certId the SHA-256 of its DER as a real
// read produces it: the DER is found by certId, so any other id never matches.
struct CertsWithDer
{
    std::vector<std::uint8_t> derA{0x30, 0x03, 0x02, 0x01, 0x0A};
    std::vector<std::uint8_t> derB{0x30, 0x03, 0x02, 0x01, 0x0B};
    std::string idA = LibreSCRS::Agent::sha256Hex(derA);
    std::string idB = LibreSCRS::Agent::sha256Hex(derB);

    [[nodiscard]] std::vector<CertSnapshot> certs() const
    {
        auto a = makeCerts(idA);
        auto b = makeCerts(idB);
        a.push_back(std::move(b.front()));
        return a;
    }
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> ders() const
    {
        return {derA, derB};
    }
};

} // namespace

TEST(CardReadCache, GetReturnsNulloptWhenAbsent)
{
    CardReadCache cache(30s);
    EXPECT_FALSE(cache.get("missing").has_value());
}

TEST(CardReadCache, PutThenGetWithinTtlReturnsSnapshot)
{
    CardReadCache cache(30s);
    cache.put("card-A", makeSnap("rs-eid"));
    auto fetched = cache.get("card-A");
    ASSERT_TRUE(fetched.has_value());
    EXPECT_EQ(fetched->cardType, "rs-eid");
}

TEST(CardReadCache, GetAfterTtlReturnsNullopt)
{
    CardReadCache cache(10ms); // intentionally short for the test
    cache.put("card-A", makeSnap("rs-eid"));
    std::this_thread::sleep_for(50ms);
    EXPECT_FALSE(cache.get("card-A").has_value()) << "entry past TTL must not be returned";
}

TEST(CardReadCache, InvalidateDropsEntry)
{
    CardReadCache cache(30s);
    cache.put("card-A", makeSnap("rs-eid"));
    cache.invalidate("card-A");
    EXPECT_FALSE(cache.get("card-A").has_value());
}

TEST(CardReadCache, MultiCardIsolation)
{
    CardReadCache cache(30s);
    cache.put("card-A", makeSnap("rs-eid"));
    cache.put("card-B", makeSnap("nam"));
    cache.invalidate("card-A");
    EXPECT_FALSE(cache.get("card-A").has_value());
    auto b = cache.get("card-B");
    ASSERT_TRUE(b.has_value());
    EXPECT_EQ(b->cardType, "nam");
}

TEST(CardReadCache, PutReplacesExistingEntry)
{
    CardReadCache cache(30s);
    cache.put("card-A", makeSnap("rs-eid"));
    cache.put("card-A", makeSnap("nam"));
    auto a = cache.get("card-A");
    ASSERT_TRUE(a.has_value());
    EXPECT_EQ(a->cardType, "nam") << "put must replace, not merge";
}

// --- sliding idle window + erase-on-expiry (injected clock) --------

TEST(CardReadCache, SlidingWindowRefreshesOnEachGet)
{
    auto now = std::make_shared<std::chrono::steady_clock::time_point>();
    CardReadCache cache(100ms, [now] { return *now; });
    cache.put("card-A", makeSnap("rs-eid"));

    *now += 80ms; // within the window: get() returns AND refreshes the timer
    ASSERT_TRUE(cache.get("card-A").has_value());

    *now += 70ms; // 150 ms since put, but only 70 ms since the last get -> warm
    EXPECT_TRUE(cache.get("card-A").has_value()) << "sliding window: active use keeps the entry warm";
}

TEST(CardReadCache, IdleBeyondWindowExpiresAndErasesEntry)
{
    auto now = std::make_shared<std::chrono::steady_clock::time_point>();
    CardReadCache cache(100ms, [now] { return *now; });
    cache.put("card-A", makeSnap("rs-eid"));

    *now += 200ms; // idle past the window
    EXPECT_FALSE(cache.get("card-A").has_value());

    // Rewinding the clock must NOT resurrect it: an expired entry is ERASED
    // (and zeroized), not merely hidden behind a timestamp check.
    *now -= 200ms;
    EXPECT_FALSE(cache.get("card-A").has_value()) << "expired entry is erased, not merely hidden";
}

// --- certificate caching (shares the per-card entry with identity) ---

TEST(CardReadCache, GetCertificatesReturnsNulloptWhenAbsent)
{
    CardReadCache cache(30s);
    EXPECT_FALSE(cache.getCertificates("missing").has_value());
}

TEST(CardReadCache, PutThenGetCertificatesWithinWindowReturnsCerts)
{
    CardReadCache cache(30s);
    cache.putCertificates("card-A", makeCerts("abc123"), {});
    auto fetched = cache.getCertificates("card-A");
    ASSERT_TRUE(fetched.has_value());
    ASSERT_EQ(fetched->size(), 1u);
    EXPECT_EQ(fetched->front().certId, "abc123");
}

TEST(CardReadCache, GetCertificatesAfterTtlReturnsNullopt)
{
    CardReadCache cache(10ms);
    cache.putCertificates("card-A", makeCerts("abc123"), {});
    std::this_thread::sleep_for(50ms);
    EXPECT_FALSE(cache.getCertificates("card-A").has_value()) << "certs past TTL must not be returned";
}

TEST(CardReadCache, InvalidateDropsCertificates)
{
    CardReadCache cache(30s);
    cache.putCertificates("card-A", makeCerts("abc123"), {});
    cache.invalidate("card-A");
    EXPECT_FALSE(cache.getCertificates("card-A").has_value());
}

TEST(CardReadCache, PutCertificatesReplacesExistingCerts)
{
    CardReadCache cache(30s);
    cache.putCertificates("card-A", makeCerts("first"), {});
    cache.putCertificates("card-A", makeCerts("second"), {});
    auto a = cache.getCertificates("card-A");
    ASSERT_TRUE(a.has_value());
    ASSERT_EQ(a->size(), 1u);
    EXPECT_EQ(a->front().certId, "second") << "putCertificates must replace, not append";
}

// Identity and certificates share ONE per-card entry: removal/invalidate drops
// both, and either read keeps the whole entry warm (same insertion, same card).
TEST(CardReadCache, IdentityAndCertificatesCoexistUnderOneKey)
{
    CardReadCache cache(30s);
    cache.put("card-A", makeSnap("rs-eid"));
    cache.putCertificates("card-A", makeCerts("abc123"), {});

    auto id = cache.get("card-A");
    auto certs = cache.getCertificates("card-A");
    ASSERT_TRUE(id.has_value());
    ASSERT_TRUE(certs.has_value());
    EXPECT_EQ(id->cardType, "rs-eid");
    ASSERT_EQ(certs->size(), 1u);
    EXPECT_EQ(certs->front().certId, "abc123");

    cache.invalidate("card-A");
    EXPECT_FALSE(cache.get("card-A").has_value()) << "invalidate drops the identity half too";
    EXPECT_FALSE(cache.getCertificates("card-A").has_value()) << "invalidate drops the cert half too";
}

TEST(CardReadCache, GettingCertificatesRefreshesTheSharedIdleWindow)
{
    auto now = std::make_shared<std::chrono::steady_clock::time_point>();
    CardReadCache cache(100ms, [now] { return *now; });
    cache.put("card-A", makeSnap("rs-eid"));
    cache.putCertificates("card-A", makeCerts("abc123"), {});

    *now += 80ms; // within window: a cert get returns AND slides the shared timer
    ASSERT_TRUE(cache.getCertificates("card-A").has_value());

    // 150 ms since put, but only 70 ms since the cert get -> identity is STILL warm
    // because the two halves share one sliding window (same insertion).
    *now += 70ms;
    EXPECT_TRUE(cache.get("card-A").has_value()) << "a cert get keeps the identity half warm (shared window)";
}

// A partial entry (certs only, no identity yet) must not be destroyed by an
// identity miss: get() returns nullopt for the absent half without erasing the
// cached certs.
TEST(CardReadCache, IdentityMissKeepsTheCertificatesInTheEntry)
{
    CardReadCache cache(30s);
    cache.putCertificates("card-A", makeCerts("abc123"), {});

    EXPECT_FALSE(cache.get("card-A").has_value()) << "identity was never cached for this card";
    auto certs = cache.getCertificates("card-A");
    ASSERT_TRUE(certs.has_value()) << "the identity miss must not evict the cached certs";
    EXPECT_EQ(certs->front().certId, "abc123");
}

// The mirror of the certs-preservation coexist test: writing the IDENTITY half
// onto an entry that already holds certs must scrub+replace only identity and
// keep the cert half (an order-dependent contract the coexist test can't cover,
// since it puts identity first when no certs exist yet).
TEST(CardReadCache, PutIdentityKeepsTheCertificatesInTheEntry)
{
    CardReadCache cache(30s);
    cache.putCertificates("card-A", makeCerts("abc123"), {});
    cache.put("card-A", makeSnap("rs-eid")); // identity write AFTER certs
    auto certs = cache.getCertificates("card-A");
    ASSERT_TRUE(certs.has_value()) << "put(identity) must not clobber the cert half";
    EXPECT_EQ(certs->front().certId, "abc123");
    EXPECT_TRUE(cache.get("card-A").has_value()) << "the identity it just wrote is present";
}

TEST(CardReadCache, CertificatesIdleBeyondWindowExpiresAndErasesEntry)
{
    auto now = std::make_shared<std::chrono::steady_clock::time_point>();
    CardReadCache cache(100ms, [now] { return *now; });
    cache.putCertificates("card-A", makeCerts("abc123"), {});

    *now += 200ms; // idle past the window
    EXPECT_FALSE(cache.getCertificates("card-A").has_value());

    // Rewinding the clock must NOT resurrect it: an expired entry is ERASED (and
    // zeroized), not merely hidden behind a timestamp check.
    *now -= 200ms;
    EXPECT_FALSE(cache.getCertificates("card-A").has_value()) << "expired cert entry is erased, not merely hidden";
}

// kNoIdleExpiry gives an entry card-lifetime residency: it never idle-expires no
// matter how long the clock advances (the immutable eID identity + cert data
// cannot go stale while the card is seated — a change requires a physical
// re-issue = card removal, which invalidates the cache). Explicit invalidation
// still drops it.
TEST(CardReadCache, NoIdleExpiryKeepsEntryForTheCardLifetime)
{
    auto now = std::make_shared<std::chrono::steady_clock::time_point>();
    CardReadCache cache(CardReadCache::kNoIdleExpiry, [now] { return *now; });
    cache.put("card-A", makeSnap("rs-eid"));
    cache.putCertificates("card-A", makeCerts("abc123"), {});

    // A card seated all day, never browsed: far past any ordinary idle window.
    *now += 24h;
    EXPECT_TRUE(cache.get("card-A").has_value())
        << "no-idle-expiry: immutable identity is kept for the card's whole lifetime";
    EXPECT_TRUE(cache.getCertificates("card-A").has_value()) << "the cert half is kept too";

    // Explicit invalidation (card removal / auth failure) still drops it.
    cache.invalidate("card-A");
    EXPECT_FALSE(cache.get("card-A").has_value()) << "invalidate still drops a no-expiry entry";
    EXPECT_FALSE(cache.getCertificates("card-A").has_value());
}

// A read that finishes after the card was pulled must not repopulate the cache
// under the dead key: keys are minted per insertion and never reused.
TEST(CardReadCache, RetireDropsTheEntry)
{
    CardReadCache cache;
    cache.put("card-A", makeSnap("rs-eid"));
    cache.putCertificates("card-A", makeCerts("abc123"), {});

    cache.retire("card-A");

    EXPECT_FALSE(cache.get("card-A").has_value());
    EXPECT_FALSE(cache.getCertificates("card-A").has_value());
}

TEST(CardReadCache, PutAfterRetireIsDropped)
{
    CardReadCache cache;
    cache.retire("card-A");

    cache.put("card-A", makeSnap("rs-eid"));

    EXPECT_FALSE(cache.get("card-A").has_value());
    cache.put("card-B", makeSnap("rs-eid"));
    EXPECT_TRUE(cache.get("card-B").has_value()) << "other keys are unaffected";
}

TEST(CardReadCache, PutCertificatesAfterRetireIsDropped)
{
    CardReadCache cache;
    cache.retire("card-A");

    cache.putCertificates("card-A", makeCerts("abc123"), {});

    EXPECT_FALSE(cache.getCertificates("card-A").has_value());
}

TEST(CardReadCache, InvalidateDoesNotRetire)
{
    CardReadCache cache;
    cache.put("card-A", makeSnap("rs-eid"));
    cache.invalidate("card-A");

    cache.put("card-A", makeSnap("rs-eid"));

    EXPECT_TRUE(cache.get("card-A").has_value()) << "the card is still seated after invalidate; the cache refills";
}

TEST(CardReadCache, RetiredSetIsBoundedOldestFirst)
{
    CardReadCache cache;
    const auto key = [](int i) { return "card-" + std::to_string(i); };
    constexpr int capacity = static_cast<int>(RetiredKeys::kCapacity);
    for (int i = 0; i <= capacity; ++i) {
        cache.retire(key(i));
    }

    cache.put(key(0), makeSnap("rs-eid"));
    cache.put(key(capacity), makeSnap("rs-eid"));

    EXPECT_TRUE(cache.get(key(0)).has_value()) << "the oldest retired key fell off the bounded set";
    EXPECT_FALSE(cache.get(key(capacity)).has_value()) << "the newest retired key is still refused";
}

TEST(CardReadCache, ClearForgetsRetiredKeys)
{
    CardReadCache cache;
    cache.retire("card-A");

    cache.clear();
    cache.put("card-A", makeSnap("rs-eid"));

    EXPECT_TRUE(cache.get("card-A").has_value());
}

// --- the DER of each certificate, kept from the read that fetched it ---------

TEST(CardReadCache, CertificateDerWrittenWithTheCertificatesIsServedByCertId)
{
    CardReadCache cache(30s);
    const CertsWithDer f;
    cache.putCertificates("card-A", f.certs(), f.ders());

    const auto b = cache.certificateDer("card-A", f.idB);
    ASSERT_TRUE(b.has_value());
    EXPECT_EQ(*b, f.derB);
    const auto a = cache.certificateDer("card-A", f.idA);
    ASSERT_TRUE(a.has_value());
    EXPECT_EQ(*a, f.derA);
}

TEST(CardReadCache, CertificateDerOfAnUnknownCertOrCardIsNullopt)
{
    CardReadCache cache(30s);
    const CertsWithDer f;
    cache.putCertificates("card-A", f.certs(), f.ders());

    EXPECT_FALSE(cache.certificateDer("card-A", "0000").has_value()) << "an id no DER hashes to";
    EXPECT_FALSE(cache.certificateDer("card-B", f.idA).has_value()) << "another card's entry is not this one";
}

TEST(CardReadCache, PutCertificatesReplacesTheDersToo)
{
    CardReadCache cache(30s);
    const CertsWithDer f;
    cache.putCertificates("card-A", f.certs(), f.ders());
    cache.putCertificates("card-A", makeCerts(f.idB), {f.derB});

    EXPECT_FALSE(cache.certificateDer("card-A", f.idA).has_value()) << "the replaced read's DER is gone";
    EXPECT_TRUE(cache.certificateDer("card-A", f.idB).has_value());
}

TEST(CardReadCache, InvalidateDropsTheCertificateDer)
{
    CardReadCache cache(30s);
    const CertsWithDer f;
    cache.putCertificates("card-A", f.certs(), f.ders());
    cache.invalidate("card-A");
    EXPECT_FALSE(cache.certificateDer("card-A", f.idA).has_value());
}

TEST(CardReadCache, RetireDropsTheCertificateDer)
{
    CardReadCache cache(30s);
    const CertsWithDer f;
    cache.putCertificates("card-A", f.certs(), f.ders());
    cache.retire("card-A");
    EXPECT_FALSE(cache.certificateDer("card-A", f.idA).has_value());
}

TEST(CardReadCache, CertificateDerWrittenAfterRetireIsDropped)
{
    CardReadCache cache(30s);
    const CertsWithDer f;
    cache.retire("card-A");
    cache.putCertificates("card-A", f.certs(), f.ders());
    EXPECT_FALSE(cache.certificateDer("card-A", f.idA).has_value());
}

TEST(CardReadCache, CertificateDerRefreshesTheSharedIdleWindow)
{
    auto now = std::make_shared<std::chrono::steady_clock::time_point>();
    CardReadCache cache(100ms, [now] { return *now; });
    const CertsWithDer f;
    cache.putCertificates("card-A", f.certs(), f.ders());

    *now += 80ms;
    ASSERT_TRUE(cache.certificateDer("card-A", f.idA).has_value());
    *now += 70ms; // 150 ms since the write, 70 ms since the DER was served
    EXPECT_TRUE(cache.getCertificates("card-A").has_value()) << "serving a DER keeps the entry warm";
    *now += 200ms;
    EXPECT_FALSE(cache.certificateDer("card-A", f.idA).has_value()) << "an idle entry expires with its DER";
}
