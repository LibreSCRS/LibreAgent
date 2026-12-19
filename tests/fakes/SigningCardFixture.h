// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
//
// The card in the reader for the suites that fake the signer: one key under an
// operational PIN on a scripted card. A flow reads the card and resolves the
// key before it asks the signer, so even a faked signature needs a card that
// offers the key the request names.
#include "fakes/CardScenarios.h"
#include "util/Sha256Hex.h"

#include <LibreSCRS/Agent/operations/CardPluginRouting.h>

#include <string>

namespace LibreSCRS::Agent::Operations::SigningCard {

// Shared and only read: what the suites do with it reads the card's lists.
[[nodiscard]] inline const CardScenarios::CardScenario& card()
{
    static const CardScenarios::CardScenario scenario = CardScenarios::operationalPinActiveKey();
    return scenario;
}

[[nodiscard]] inline CandidateList candidates()
{
    return card().candidates();
}

// The certId of the key's certificate.
[[nodiscard]] inline std::string certId()
{
    return sha256Hex(card().certificate);
}

} // namespace LibreSCRS::Agent::Operations::SigningCard
