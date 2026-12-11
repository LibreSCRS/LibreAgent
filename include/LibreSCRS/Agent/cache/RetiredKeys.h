// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once

#include <cstddef>
#include <deque>
#include <string>
#include <unordered_set>

namespace LibreSCRS::Agent {

// The keys of removed cards whose late writes a per-card cache must drop. Keys
// are minted per insertion and never reused, so an operation that finishes after
// the card was pulled would otherwise leave data under a key nobody reads again.
// Only the newest kCapacity keys are remembered, oldest forgotten first.
//
// Not synchronised: each cache keeps one under its own mutex.
class RetiredKeys
{
public:
    static constexpr std::size_t kCapacity = 256;

    void add(const std::string& key)
    {
        if (!m_keys.insert(key).second) {
            return; // already remembered; keep its original place in the order
        }
        m_order.push_back(key);
        if (m_order.size() > kCapacity) {
            m_keys.erase(m_order.front());
            m_order.pop_front();
        }
    }

    [[nodiscard]] bool contains(const std::string& key) const
    {
        return m_keys.contains(key);
    }

    void clear() noexcept
    {
        m_keys.clear();
        m_order.clear();
    }

private:
    // The set answers membership, the deque keeps insertion order for the bound.
    std::deque<std::string> m_order;
    std::unordered_set<std::string> m_keys;
};

} // namespace LibreSCRS::Agent
