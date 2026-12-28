// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
//
// The test double of the card-view seam. It resolves with the production
// function over whatever plugins the flow hands it -- scripted ones in a flow
// test -- so a flow test and a resolution test judge the same code. What it
// adds is a record of every read: which kind, and in which order.
#include "operations/CardView.h"

#include <LibreSCRS/Agent/operations/Seams.h>

#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace LibreSCRS::Agent::Operations {

class FakeCardViewSource final : public CardViewSource
{
public:
    // One entry per read, in the order the flow asked for them.
    std::vector<CardViewPurpose> reads;
    // A key named for its use is not taken up: every read lists the whole card.
    bool alwaysListsEverything = false;
    // Called after each read with the view it gave.
    std::function<void(const CardView&)> onRead;

    std::shared_ptr<const CardView> read(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                                         const CandidateList& candidates,
                                         LibreSCRS::Auth::CredentialProvider /*credentials*/,
                                         LibreSCRS::CancelToken token) override
    {
        return resolve(session, candidates, CardViewPurpose::KeyUse, token);
    }

    std::shared_ptr<const CardView> readForKeyUse(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                                                  const CandidateList& candidates,
                                                  LibreSCRS::Auth::CredentialProvider /*credentials*/,
                                                  LibreSCRS::CancelToken token, const KeySelector& key) override
    {
        return resolve(session, candidates, CardViewPurpose::KeyUse, token,
                       alwaysListsEverything ? std::nullopt : std::optional{key});
    }

    std::shared_ptr<const CardView>
    readForCertificateListing(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                              const CandidateList& candidates, LibreSCRS::Auth::CredentialProvider /*credentials*/,
                              LibreSCRS::CancelToken token) override
    {
        return resolve(session, candidates, CardViewPurpose::CertificateListing, token);
    }

    std::shared_ptr<const CardView>
    readForPinManagement(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                         const CandidateList& candidates, LibreSCRS::Auth::CredentialProvider /*credentials*/,
                         LibreSCRS::CancelToken token) override
    {
        return resolve(session, candidates, CardViewPurpose::PinManagement, token);
    }

    [[nodiscard]] std::size_t count(CardViewPurpose purpose) const
    {
        std::size_t n = 0;
        for (const auto p : reads) {
            n += p == purpose ? 1U : 0U;
        }
        return n;
    }

private:
    std::shared_ptr<const CardView> resolve(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                                            const CandidateList& candidates, CardViewPurpose purpose,
                                            const LibreSCRS::CancelToken& token,
                                            const std::optional<KeySelector>& onlyKey = {})
    {
        reads.push_back(purpose);
        auto view = session
                        ? resolveCardView(*session, candidates, purpose, token, onlyKey)
                        : std::make_shared<const CardView>(std::vector<CardView::PluginView>{}, CardView::ReadFacts{});
        if (onRead) {
            onRead(*view);
        }
        return view;
    }
};

} // namespace LibreSCRS::Agent::Operations
