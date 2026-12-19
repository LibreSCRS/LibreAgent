// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include <LibreSCRS/Agent/cache/CardReadCache.h>

#include <LibreSCRS/Agent/SecureZero.h>
#include "operations/CertDerExport.h"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace LibreSCRS::Agent {

namespace {

void cleanse(std::string& s) noexcept
{
    secureZero(s);
    s.clear();
}

} // namespace

CardReadCache::CardReadCache(std::chrono::steady_clock::duration idleWindow, Clock clock)
    : m_idleWindow(idleWindow),
      m_clock(clock ? std::move(clock) : Clock{[] { return std::chrono::steady_clock::now(); }})
{}

CardReadCache::~CardReadCache()
{
    clear();
}

void CardReadCache::cleanseIdentity(Entry& entry) noexcept
{
    if (!entry.identity) {
        return;
    }
    cleanseGroups(entry.identity->groups);
    entry.identity.reset();
}

void CardReadCache::cleanseCerts(Entry& entry) noexcept
{
    for (auto& der : entry.certDers) {
        secureZero(der);
    }
    entry.certDers.clear();
    for (auto& key : entry.keys) {
        secureZero(key.keyIdentity);
        cleanse(key.label);
        secureZero(key.cardId);
    }
    entry.keys.clear();
    if (!entry.certs) {
        return;
    }
    for (auto& cert : *entry.certs) {
        // Public identifiers, but zeroized for uniformity so no card bytes linger.
        cleanse(cert.certId);
        for (auto& oid : cert.ekuOids) {
            cleanse(oid);
        }
        for (auto& cn : cert.chainSubjectCns) {
            cleanse(cn);
        }
        cleanseGroups(cert.fields);
    }
    entry.certs.reset();
}

void CardReadCache::scrub(Entry& entry) noexcept
{
    cleanseIdentity(entry);
    cleanseCerts(entry);
}

CardReadCache::Entry* CardReadCache::liveEntry(const std::string& cardKey) const
{
    auto it = m_entries.find(cardKey);
    if (it == m_entries.end()) {
        return nullptr;
    }
    // kNoIdleExpiry disables idle expiry entirely (card-lifetime residency): the
    // entry lives until invalidate()/clear()/card removal. Otherwise the sliding
    // idle window governs residency as usual.
    if (m_idleWindow != kNoIdleExpiry && (m_clock() - it->second.touchedAt) > m_idleWindow) {
        scrub(it->second); // expired: erase AND zeroize the PII, never return it
        m_entries.erase(it);
        return nullptr;
    }
    return &it->second;
}

void CardReadCache::put(const std::string& cardKey, CardReadSnapshot snapshot)
{
    std::lock_guard lock(m_mutex);
    if (m_retired.contains(cardKey)) {
        Entry dropped;
        dropped.identity = std::move(snapshot);
        cleanseIdentity(dropped); // the card is gone: zero what the late read produced
        return;
    }
    Entry& entry = m_entries[cardKey]; // default-constructs an empty entry if absent
    cleanseIdentity(entry);            // zeroize the identity half we are overwriting; certs survive
    entry.identity = std::move(snapshot);
    entry.touchedAt = m_clock();
}

std::optional<CardReadSnapshot> CardReadCache::get(const std::string& cardKey) const
{
    std::lock_guard lock(m_mutex);
    Entry* entry = liveEntry(cardKey);
    if (entry == nullptr || !entry->identity) {
        return std::nullopt;
    }
    entry->touchedAt = m_clock(); // sliding window: active use keeps the whole entry warm
    return entry->identity;
}

void CardReadCache::putCertificates(const std::string& cardKey, std::vector<CertSnapshot> certs,
                                    std::vector<std::vector<std::uint8_t>> ders, std::vector<KeyRecord> keys)
{
    std::lock_guard lock(m_mutex);
    if (m_retired.contains(cardKey)) {
        Entry dropped;
        dropped.certs = std::move(certs);
        dropped.certDers = std::move(ders);
        dropped.keys = std::move(keys);
        cleanseCerts(dropped);
        return;
    }
    Entry& entry = m_entries[cardKey];
    cleanseCerts(entry); // zeroize the cert half we are overwriting; identity survives
    entry.certs = std::move(certs);
    entry.certDers = std::move(ders);
    entry.keys = std::move(keys);
    entry.touchedAt = m_clock();
}

std::optional<CertificateListing> CardReadCache::getCertificateListing(const std::string& cardKey) const
{
    std::lock_guard lock(m_mutex);
    Entry* entry = liveEntry(cardKey);
    if (entry == nullptr || !entry->certs) {
        return std::nullopt;
    }
    entry->touchedAt = m_clock(); // sliding window: shared with the identity half
    return CertificateListing{.certs = *entry->certs, .keys = entry->keys};
}

std::optional<std::vector<CertSnapshot>> CardReadCache::getCertificates(const std::string& cardKey) const
{
    std::lock_guard lock(m_mutex);
    Entry* entry = liveEntry(cardKey);
    if (entry == nullptr || !entry->certs) {
        return std::nullopt;
    }
    entry->touchedAt = m_clock(); // sliding window: shared with the identity half
    return entry->certs;
}

std::optional<std::vector<std::uint8_t>> CardReadCache::certificateDer(const std::string& cardKey,
                                                                       const std::string& certId) const
{
    std::lock_guard lock(m_mutex);
    Entry* entry = liveEntry(cardKey);
    if (entry == nullptr) {
        return std::nullopt;
    }
    auto der = Operations::matchCertDer(entry->certDers, certId);
    if (der) {
        entry->touchedAt = m_clock(); // sliding window: shared with both halves
    }
    return der;
}

void CardReadCache::invalidate(const std::string& cardKey)
{
    std::lock_guard lock(m_mutex);
    auto it = m_entries.find(cardKey);
    if (it == m_entries.end()) {
        return;
    }
    scrub(it->second);
    m_entries.erase(it);
}

void CardReadCache::retire(const std::string& cardKey)
{
    std::lock_guard lock(m_mutex);
    auto it = m_entries.find(cardKey);
    if (it != m_entries.end()) {
        scrub(it->second);
        m_entries.erase(it);
    }
    m_retired.add(cardKey);
}

void CardReadCache::clear()
{
    std::lock_guard lock(m_mutex);
    for (auto& [key, entry] : m_entries) {
        scrub(entry);
    }
    m_entries.clear();
    m_retired.clear();
}

} // namespace LibreSCRS::Agent
