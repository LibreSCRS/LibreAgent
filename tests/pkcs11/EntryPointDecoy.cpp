// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// A library that exports the PKCS#11 entry point and is nothing else: loaded
// into the global scope ahead of a module, it is what libp11-kit is to every
// module in a process that links it. The module must not mistake it for itself.
extern "C" __attribute__((visibility("default"))) unsigned long C_GetFunctionList(void**)
{
    return 5UL; // CKR_GENERAL_ERROR: nobody may end up calling this one
}
