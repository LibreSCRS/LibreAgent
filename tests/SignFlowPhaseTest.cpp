// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Hermetic exercise of SignFlow's phase sequencing. The sign operation's
// pre-consent stretch does real on-card work (the anti-TOCTOU re-read, PACE
// establishment) inside the signer seam, and a client's pre-PIN window can
// name that work only if the flow sets Reading BEFORE the seam runs — a phase
// first set after the prompt leaves the window on its generic busy text. So
// the signer fake snapshots the recorded phases at its OWN entry: the claim
// is ordering against the seam, not membership in the final sequence.
//
// The harness deliberately mirrors BatchSignFlowTest's: every seam is a Fake,
// the flow runs synchronously on the test thread, and the fake signer drives
// the flow's installed provider on the real path.
#include <LibreSCRS/Agent/backend/PrompterWire.h>
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include <LibreSCRS/Agent/operations/OperationBase.h> // Phase enum, OperationPhaseSink
#include <LibreSCRS/Agent/operations/PromptSerializer.h>
#include <LibreSCRS/Agent/operations/SignFlow.h>

#include "fakes/FakeCardViewSource.h"
#include "fakes/SigningCardFixture.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/Agent/operations/LmSeams.h>
#include <gtest/gtest.h>
#include <algorithm>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;

namespace {

// The steps before the PIN go through the production seam, as the agent
// takes them; on the cards here the state calls for none.
CredentialManager& stepSeam()
{
    static LmCredentialManager seam;
    return seam;
}

std::unique_ptr<CardSessionHolder> makeHolder(CandidateList candidates)
{
    auto factory = [](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [candidates = std::move(candidates)](std::span<const std::uint8_t>,
                                                         LibreSCRS::SmartCard::CardSession&) { return candidates; };
    return std::make_unique<CardSessionHolder>("FakeReader", std::move(factory), std::move(resolver));
}

class FakePrompter final : public PrompterClientBase
{
public:
    PromptResult pinResult{PromptStatus::Ok, LibreSCRS::Secure::String{"1234"}, ""};

    PromptResult requestPin(const PromptOptions&) override
    {
        return pinResult;
    }
    PromptResult requestCan(const PromptOptions&) override
    {
        return {PromptStatus::Ok, LibreSCRS::Secure::String{"123456"}, ""};
    }
    PromptResult requestMrz(const PromptOptions&) override
    {
        return {};
    }
};

class RecordingPhaseSink final : public OperationPhaseSink
{
public:
    void setPhase(std::uint32_t phase) noexcept override
    {
        phases.push_back(phase);
    }
    std::vector<std::uint32_t> phases;
};

// Models the terminal signing op: one uncached PIN request, then success. At
// ENTRY it snapshots what the flow has emitted so far — the on-card work this
// seam models starts here, so whatever phase should cover that work must
// already be in the snapshot.
class FakeSigner final : public Signer
{
public:
    const RecordingPhaseSink* sink = nullptr;
    std::string cardPin = "1234";
    std::vector<std::uint32_t> phasesAtEntry;
    // The card asks for the CAN before the PIN; what the phase was once it had it.
    bool asksForCan = false;
    std::uint32_t phaseAfterCan = 0;

    SignOutcome sign(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>&, const SignParams& params,
                     const ResolvedKey&, LibreSCRS::Auth::CredentialProvider credentials,
                     LibreSCRS::CancelToken) override
    {
        if (sink != nullptr) {
            phasesAtEntry = sink->phases;
        }
        if (asksForCan) {
            (void)credentials(LibreSCRS::Auth::AuthRequirement::forPaceSecret(LibreSCRS::Auth::PaceSecretKind::Can,
                                                                              LibreSCRS::LocalizedText{}));
            phaseAfterCan = sink->phases.back();
        }
        const auto req = LibreSCRS::Auth::AuthRequirement::forSigning();
        const auto result = credentials(req);
        SignOutcome out;
        if (result.status != LibreSCRS::Auth::CredentialResult::Status::Ok) {
            out.status = SignOutcome::Status::CommunicationError;
            return out;
        }
        const auto* pin = result.find(LibreSCRS::PrompterWire::kKindPin);
        if (pin == nullptr || std::string{pin->view()} != cardPin) {
            out.status = SignOutcome::Status::AuthFailed;
            return out;
        }
        out.status = SignOutcome::Status::Ok;
        out.signedDocumentBytes = params.inputDocument;
        out.signedDocumentBytes.push_back(0xAA); // trivial "signature" marker
        out.resolvedFormat = params.format;
        out.resolvedLevel = params.level;
        out.chainComplete = true;
        return out;
    }
};

struct Harness
{
    FakeCardViewSource cardViews;
    std::unique_ptr<CardSessionHolder> holder;
    FakePrompter prompter;
    PromptSerializer serializer;
    CredentialCache cache;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;
    FakeSigner signer;

    static SignParams baseParams()
    {
        SignParams p;
        p.certId = SigningCard::certId();
        p.inputDocument = {0x01};
        p.format = "pades";
        p.level = "b-b";
        p.packaging = "enveloped";
        return p;
    }

    SignFlow make()
    {
        signer.sink = &phaseSink;
        holder = makeHolder(SigningCard::candidates());
        return SignFlow{SignFlowDeps{
            .holder = *holder,
            .cardViews = cardViews,
            .signer = signer,
            .credentialManager = stepSeam(),
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .phaseSink = phaseSink,
            .cardKey = "card-A",
            .requester = "test-client",
            .params = baseParams(),
            .token = source.token(),
            .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
        }};
    }
};

} // namespace

// --- the pre-PIN window's phase ----------------------------------------------

TEST(SignFlow, ReadingCoversThePreConsentWork)
{
    Harness h;
    const auto r = h.make().run();
    EXPECT_EQ(r.outcome, SignFlow::Outcome::Ok);

    const auto kReading = static_cast<std::uint32_t>(OperationPhase::Reading);

    // The seam entered with Reading already the operation's current phase — the
    // emit precedes the on-card work, which is the entire point.
    ASSERT_FALSE(h.signer.phasesAtEntry.empty()) << "the signer ran before any phase was set";
    EXPECT_EQ(h.signer.phasesAtEntry.back(), kReading);

    // The complete machine sequence for the no-CAN, b-b path, pinned in order:
    // pre-consent Reading, the consent window, then the post-consent pair. One
    // Reading total — nothing later re-enters it.
    const std::vector<std::uint32_t> expected{
        kReading,
        static_cast<std::uint32_t>(OperationPhase::AwaitingConsent),
        static_cast<std::uint32_t>(OperationPhase::Authenticating),
        static_cast<std::uint32_t>(OperationPhase::Signing),
    };
    EXPECT_EQ(h.phaseSink.phases, expected);
}

// Opening the channel with the CAN is card work: it must not run in the phase
// that belongs to the holder, where no deadline runs.
TEST(SignFlow, TheCardWorkAfterTheCanIsTimed)
{
    Harness h;
    h.signer.asksForCan = true;
    const auto r = h.make().run();
    EXPECT_EQ(r.outcome, SignFlow::Outcome::Ok);
    EXPECT_EQ(h.signer.phaseAfterCan, static_cast<std::uint32_t>(OperationPhase::Authenticating));
}
