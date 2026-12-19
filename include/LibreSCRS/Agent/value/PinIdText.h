// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/util/HexEncode.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace LibreSCRS::Agent {

// The text a PIN goes by on the wire (`pinId`), from the PinId the card plugin
// published and from nothing else:
//
//   Global       "0x<ref>"            e.g. "0x92"
//   Application  "0x<ref>@app"        e.g. "0x92@app"
//   Df           "0x<ref>@<dfPath>"   e.g. "0x92@0df5"
//
// <ref> is two lower-case hex digits; <dfPath> is the path as the plugin gives
// it, lower-case hex, no separator. The PIN's kind is not part of the text:
// two plugins may classify one PIN differently, and its name must not change
// with the plugin that lists it.
//
// Different PinIds give different texts ('p' is no hex digit, so "@app" is no
// path), equal PinIds the same one. std::nullopt for a PinId that names
// nothing a plugin publishes: a Df scope without a path, a path under another
// scope, a scope this coder does not know. Such a PIN is not listed.
//
// There is a coder and no parser: a request finds its record by comparing the
// text and takes the PinId from the record, so clients treat it as opaque.
[[nodiscard]] inline std::optional<std::string> pinIdText(const LibreSCRS::Plugin::PinId& pin)
{
    using LibreSCRS::Plugin::PinScope;
    std::string text = "0x" + toHex(std::span<const std::uint8_t>{&pin.reference, 1}, '\0', /*upper=*/false);
    switch (pin.scope) {
    case PinScope::Global:
        if (!pin.dfPath.empty()) {
            return std::nullopt;
        }
        return text;
    case PinScope::Application:
        if (!pin.dfPath.empty()) {
            return std::nullopt;
        }
        return text + "@app";
    case PinScope::Df:
        if (pin.dfPath.empty()) {
            return std::nullopt;
        }
        return text + "@" + toHex(pin.dfPath, '\0', /*upper=*/false);
    }
    return std::nullopt;
}

} // namespace LibreSCRS::Agent
