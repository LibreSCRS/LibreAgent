// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once

/// @file
/// @brief How often the read a live proxy makes after its first prime is
///        repeated when it fails. AgentReader and AgentCard share the rule.

namespace LibreSCRS::AgentClient::detail {

/// A failed read is asked again this many times at most, after a wait that
/// starts at kRereadFirstWaitMs and doubles.
inline constexpr int kRereads = 3;
inline constexpr int kRereadFirstWaitMs = 250;

/// The wait before the next read, with @p left of them still allowed.
[[nodiscard]] constexpr int rereadWaitMs(int left) noexcept
{
    return kRereadFirstWaitMs << (kRereads - left);
}

} // namespace LibreSCRS::AgentClient::detail
