// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/util/HexEncode.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace LibreSCRS::Agent {

// The start of a key identity -- its first four bytes in lower-case hex --
// for a log line, and for a dialog that names a key the card gives no label.
// Enough to tell the keys of one card apart; the whole identity would link a
// log to one key across lines.
[[nodiscard]] inline std::string keyIdentityPrefix(std::span<const std::uint8_t> identity)
{
    return toHex(identity.first(std::min<std::size_t>(identity.size(), 4)), '\0', /*upper=*/false);
}

} // namespace LibreSCRS::Agent
