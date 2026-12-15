// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// The one rule of an object search. An object matches a template when every
// attribute in it reads back -- through the function C_GetAttributeValue serves
// that object with -- as exactly the template's bytes (PKCS#11 C_FindObjectsInit:
// "an exact byte-for-byte match with all attributes in the template"). What can
// be searched by is therefore what can be read, and nothing else: an attribute
// the object does not have, will not reveal, or fails to serve for a reason of
// its own is no match. A read that failed because of the state of the device or
// the token is neither a match nor a difference: the search fails with that
// error, so a card or an agent that is away for a moment is not taken for an
// object that is not there.

#pragma once

#include <LibreSCRS/Agent/SecureZero.h>
#include <LibreSCRS/Agent/pkcs11/pkcs11.h>

#include <cstdint>
#include <cstring>
#include <vector>

namespace LibreSCRS::Pkcs11Agent {

/// @brief Whether @p tmpl is a template a search can be started with.
/// @return CKR_OK; CKR_ARGUMENTS_BAD for a count with no template;
///         CKR_ATTRIBUTE_VALUE_INVALID for an attribute with a length and no value.
///         An attribute type no object has is not an error: it matches nothing.
[[nodiscard]] inline CK_RV checkSearchTemplate(const CK_ATTRIBUTE* tmpl, CK_ULONG count) noexcept
{
    if (count > 0 && tmpl == nullptr)
        return CKR_ARGUMENTS_BAD;
    for (CK_ULONG i = 0; i < count; ++i)
        if (tmpl[i].pValue == nullptr && tmpl[i].ulValueLen != 0)
            return CKR_ATTRIBUTE_VALUE_INVALID;
    return CKR_OK;
}

/// @brief Whether a failed read is the device's or the token's state (it may
///        succeed when asked again) rather than an answer about the object.
///        Everything else, whatever the code, is the object's own and lasting:
///        one object that never reads must not stop every search on its token.
[[nodiscard]] constexpr bool stopsSearch(CK_RV rv) noexcept
{
    return rv == CKR_DEVICE_ERROR || rv == CKR_DEVICE_REMOVED || rv == CKR_DEVICE_MEMORY ||
           rv == CKR_TOKEN_NOT_PRESENT || rv == CKR_HOST_MEMORY;
}

/// @brief Sets @p matched when every attribute of @p tmpl is served with exactly its bytes.
/// @param serve CK_RV(CK_ATTRIBUTE&): the object's attribute server, by the
///        module's buffer protocol (a null pValue asks for the length).
/// @return CKR_OK with the verdict in @p matched; any other value is the error
///         @p serve failed with that stopsSearch() names, and then there is no verdict.
template <typename Serve>
[[nodiscard]] CK_RV matchTemplate(const CK_ATTRIBUTE* tmpl, CK_ULONG count, Serve&& serve, bool& matched)
{
    matched = false;
    if (count > 0 && tmpl == nullptr)
        return CKR_OK;
    for (CK_ULONG i = 0; i < count; ++i) {
        const CK_ATTRIBUTE& want = tmpl[i];
        if (want.pValue == nullptr && want.ulValueLen != 0)
            return CKR_OK;
        // Length first: the template's length is the caller's word and never
        // sizes an allocation; the attribute's own does.
        CK_ATTRIBUTE have{want.type, nullptr, 0};
        if (const CK_RV rv = serve(have); rv != CKR_OK)
            return stopsSearch(rv) ? rv : CKR_OK;
        if (have.ulValueLen != want.ulValueLen)
            return CKR_OK;
        if (have.ulValueLen == 0)
            continue;
        std::vector<std::uint8_t> bytes(have.ulValueLen);
        // A derived key's value passes through here: wiped on every way out.
        const LibreSCRS::Agent::SecureZeroOnExit wipe(bytes);
        have.pValue = bytes.data();
        if (const CK_RV rv = serve(have); rv != CKR_OK)
            return stopsSearch(rv) ? rv : CKR_OK;
        if (have.ulValueLen != want.ulValueLen || std::memcmp(bytes.data(), want.pValue, bytes.size()) != 0)
            return CKR_OK;
    }
    matched = true;
    return CKR_OK;
}

} // namespace LibreSCRS::Pkcs11Agent
