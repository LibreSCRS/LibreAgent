// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Compile-time proof, built with every build: the public LmSeams.h does not
// pull in the middleware's signing and trust definitions, which the core links
// privately. A host including it must not inherit those dependencies.
//
// The certificate definitions are not part of this proof: the middleware's own
// card-plugin interface describes a key with them, so every host of that
// interface has them already, through the middleware and not through this
// header.

#include <LibreSCRS/Agent/operations/LmSeams.h>

// Declared here so the types can be named; a definition the header pulled in
// would make them complete.
namespace LibreSCRS::Signing {
class SigningRequest;
class SigningService;
} // namespace LibreSCRS::Signing
namespace LibreSCRS::Trust {
class TrustStore;
class TrustStoreService;
} // namespace LibreSCRS::Trust

namespace {
template <typename T>
concept Complete = requires { sizeof(T); };
} // namespace

static_assert(!Complete<LibreSCRS::Signing::SigningRequest>,
              "LmSeams.h must not include the definition of SigningRequest");
static_assert(!Complete<LibreSCRS::Signing::SigningService>,
              "LmSeams.h must not include the definition of SigningService");
static_assert(!Complete<LibreSCRS::Trust::TrustStore>, "LmSeams.h must not include the definition of TrustStore");
static_assert(!Complete<LibreSCRS::Trust::TrustStoreService>,
              "LmSeams.h must not include the definition of TrustStoreService");
