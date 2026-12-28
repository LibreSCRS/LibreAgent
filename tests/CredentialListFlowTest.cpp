// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Hermetic exercise of CredentialListFlow. Every seam is a Fake; the flow runs
// synchronously on the test thread. The FakeCredentialManager returns canned
// PinStatusEntry fixtures so the open/install-provider prelude + the
// map/disambiguate/snapshot tail are exercised without a real card. The
// agent-side mapping table (toCredentialRecord) is unit-tested separately in
// CredentialRecordTest; here we assert the flow assembles a CredentialSnapshot
// out of it, applies id disambiguation, and classifies the empty-result cases.
#include "fakes/FakeCredentialManager.h"
#include "fakes/FakePrompter.h"
#include <LibreSCRS/Agent/cache/CredentialCache.h>
#include <LibreSCRS/Agent/cache/CredentialSnapshotCache.h>
#include <LibreSCRS/Agent/operations/CardSessionHolder.h>
#include "operations/CredentialListFlow.h"

#include "fakes/FakeCardViewSource.h"
#include <LibreSCRS/Agent/operations/OperationBase.h> // OperationPhaseSink
#include <LibreSCRS/Agent/operations/PromptSerializer.h>

#include <LibreSCRS/Auth/PaceSecretKind.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/SmartCard/AppletAid.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/SmartCard/SmProtocolRequest.h>
#include <gtest/gtest.h>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

using namespace LibreSCRS::Agent;
using namespace LibreSCRS::Agent::Operations;

namespace {

inline std::unique_ptr<CardSessionHolder> makeHolder(std::optional<LibreSCRS::SmartCard::OpenError> failWith)
{
    auto factory = [failWith = std::move(failWith)](const std::string& r)
        -> std::expected<std::shared_ptr<LibreSCRS::SmartCard::CardSession>, LibreSCRS::SmartCard::OpenError> {
        if (failWith) {
            return std::unexpected{*failWith};
        }
        return LibreSCRS::SmartCard::Testing::makeDetachedCardSession(r);
    };
    auto resolver = [](std::span<const std::uint8_t>, LibreSCRS::SmartCard::CardSession&) { return CandidateList{}; };
    return std::make_unique<CardSessionHolder>("FakeReader", std::move(factory), std::move(resolver));
}

// Card-view double that mimics a PACE plugin's getPINList: the read
// self-activates the secure channel on the SAME held session, which invokes
// the flow-installed credential provider on a secret-cache miss (a detached
// session resolves the secret BEFORE any card I/O reaches the wire). An
// activation failure reads nothing -- exactly the production plugin behaviour
// the empty-result classification in the flow has to disambiguate.
class ChannelActivatingCardViewSource final : public CardViewSource
{
public:
    bool activated = false;

    std::shared_ptr<const CardView> read(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                                         const CandidateList& candidates,
                                         LibreSCRS::Auth::CredentialProvider credentials,
                                         LibreSCRS::CancelToken token) override
    {
        return readForPinManagement(session, candidates, std::move(credentials), std::move(token));
    }
    std::shared_ptr<const CardView> readForKeyUse(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                                                  const CandidateList& candidates,
                                                  LibreSCRS::Auth::CredentialProvider credentials,
                                                  LibreSCRS::CancelToken token, const KeySelector&) override
    {
        return readForPinManagement(session, candidates, std::move(credentials), std::move(token));
    }
    std::shared_ptr<const CardView>
    readForCertificateListing(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                              const CandidateList& candidates, LibreSCRS::Auth::CredentialProvider credentials,
                              LibreSCRS::CancelToken token) override
    {
        return readForPinManagement(session, candidates, std::move(credentials), std::move(token));
    }
    std::shared_ptr<const CardView>
    readForPinManagement(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session, const CandidateList&,
                         LibreSCRS::Auth::CredentialProvider, LibreSCRS::CancelToken) override
    {
        // BAC, not PACE: the session asks for the BAC secret before any card
        // I/O, while a PACE activation reads EF.CardAccess first and stops on
        // this detached session's reader error without ever prompting.
        const LibreSCRS::SmartCard::SmProtocolRequest req = LibreSCRS::SmartCard::BacRequest{};
        activated = static_cast<bool>(session->activateChannelWithSm(
            LibreSCRS::SmartCard::AppletAid{0xA0, 0x00, 0x00, 0x02, 0x47}, req, LibreSCRS::CancelToken{}));
        return std::make_shared<const CardView>(std::vector<CardView::PluginView>{}, CardView::ReadFacts{});
    }
};

// Lists what the PACE plugin above lists: its entries when the channel came
// up, nothing when it did not.
class ChannelActivatingCredentialManager final : public CredentialManager
{
public:
    explicit ChannelActivatingCredentialManager(const ChannelActivatingCardViewSource& source) : m_source(source) {}
    std::vector<LibreSCRS::Plugin::PinStatusEntry> entries;

    [[nodiscard]] CredentialListing list(const CardView&) override
    {
        if (!m_source.activated) {
            return {};
        }
        return {entries, {}};
    }
    [[nodiscard]] LibreSCRS::Plugin::PINResult
    changePIN(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::CardPlugin&, const LibreSCRS::Plugin::PinId&,
              const LibreSCRS::Secure::String&, const LibreSCRS::Secure::String&) override
    {
        return {.outcome = LibreSCRS::Plugin::PINResultOutcome::Unsupported};
    }
    LibreSCRS::Plugin::PINResult unblockPIN(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::CardPlugin&,
                                            const LibreSCRS::Plugin::PinId&, const LibreSCRS::Plugin::PinId&,
                                            const LibreSCRS::Secure::String&, const LibreSCRS::Secure::String&) override
    {
        return {.outcome = LibreSCRS::Plugin::PINResultOutcome::Unsupported};
    }
    [[nodiscard]] LibreSCRS::Plugin::PINResult activateTransportPin(LibreSCRS::SmartCard::CardSession&,
                                                                    const LibreSCRS::Plugin::CardPlugin&,
                                                                    const LibreSCRS::Plugin::PinId&,
                                                                    const LibreSCRS::Secure::String&,
                                                                    const LibreSCRS::Secure::String&) override
    {
        return {.outcome = LibreSCRS::Plugin::PINResultOutcome::Unsupported};
    }
    [[nodiscard]] LibreSCRS::Plugin::PINResult activateSigningKey(LibreSCRS::SmartCard::CardSession&,
                                                                  const LibreSCRS::Plugin::CardPlugin&,
                                                                  const LibreSCRS::Plugin::KeyId&,
                                                                  const LibreSCRS::Secure::String&) override
    {
        return {.outcome = LibreSCRS::Plugin::PINResultOutcome::Unsupported};
    }

private:
    const ChannelActivatingCardViewSource& m_source;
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

LibreSCRS::Plugin::PinStatusEntry makeEntry(std::string label, LibreSCRS::Plugin::PinKind kind,
                                            LibreSCRS::Plugin::PinId id, std::optional<int> retries)
{
    LibreSCRS::Plugin::PinStatusEntry e;
    e.label = std::move(label);
    e.kind = kind;
    e.id = std::move(id);
    e.retriesLeft = retries;
    e.retriesMax = retries;
    e.canChange = true;
    e.state = LibreSCRS::Plugin::PinState::Operational;
    return e;
}

// A dual-applet eID-shaped fixture: a user PIN, a signature PIN, a PUK, and a
// second user PIN under the user PIN's reference byte in another directory (a
// second applet using the same reference). The scope sets the two apart.
std::vector<LibreSCRS::Plugin::PinStatusEntry> makeDualAppletEntries()
{
    using LibreSCRS::Plugin::PinKind;
    using LibreSCRS::Plugin::PinScope;
    return {
        makeEntry("User PIN", PinKind::UserPin, {0x01, PinScope::Global, {}}, 3),
        makeEntry("Signature PIN", PinKind::SignPin, {0x92, PinScope::Application, {}}, 3),
        makeEntry("PUK", PinKind::Puk, {0x04, PinScope::Global, {}}, std::nullopt),
        makeEntry("User PIN (alt applet)", PinKind::UserPin, {0x01, PinScope::Df, {0x0D, 0xF5}}, 2),
    };
}

struct Harness
{
    // Set BEFORE make() to drive an acquire failure (mirrors CertReadFlowTest);
    // the holder is built lazily in make().
    std::optional<LibreSCRS::SmartCard::OpenError> failWith;
    std::unique_ptr<CardSessionHolder> holder;
    FakeCardViewSource cardViews;
    FakeCredentialManager credentials;
    // When set, make() binds THESE seams instead of `cardViews` and
    // `credentials` (the channel-activating doubles for the provider-path
    // cases).
    CardViewSource* cardViewsOverride = nullptr;
    CredentialManager* seamOverride = nullptr;
    FakePrompter prompter;
    PromptSerializer serializer;
    CredentialCache cache;
    LibreSCRS::Agent::CredentialSnapshotCache snapshotCache;
    RecordingPhaseSink phaseSink;
    LibreSCRS::CancelSource source;
    std::string requester = "test-client";

    Harness()
    {
        credentials.listResult = makeDualAppletEntries();
    }

    CredentialListFlow make()
    {
        holder = makeHolder(failWith);
        return CredentialListFlow{CredentialListFlowDeps{
            .holder = *holder,
            .cardViews = cardViewsOverride != nullptr ? *cardViewsOverride : cardViews,
            .credentials = seamOverride != nullptr ? *seamOverride : credentials,
            .prompter = prompter,
            .serializer = serializer,
            .cache = cache,
            .snapshotCache = snapshotCache,
            .phaseSink = phaseSink,
            .cardKey = "card-A",
            .requester = requester,
            .artifact = "credentials",
            .token = source.token(),
            .refusalGenerationAtPublish = LibreSCRS::Agent::PublishedRefusalGeneration{0},
        }};
    }
};

} // namespace

TEST(CredentialListFlow, HappyPathNamesEachRecordByItsPinId)
{
    Harness h;
    auto result = h.make().run();
    EXPECT_EQ(result.outcome, CredentialListFlow::Outcome::Ok);
    EXPECT_EQ(result.code, ErrorCode::None);
    ASSERT_EQ(result.snapshot.records.size(), 4u);

    // Each record goes by its PinId alone: the reference, and the scope where
    // the PIN is not global. The two user PINs share a reference byte and a
    // kind, and are two names.
    EXPECT_EQ(result.snapshot.records[0].id, "0x01");
    EXPECT_EQ(result.snapshot.records[1].id, "0x92@app");
    EXPECT_EQ(result.snapshot.records[2].id, "0x04");
    EXPECT_EQ(result.snapshot.records[3].id, "0x01@0df5");
    EXPECT_TRUE(result.snapshot.records[3].canChange) << "a PIN in another directory is a PIN of its own";

    // Field carry-over from the mapper.
    EXPECT_EQ(result.snapshot.records[0].label, "User PIN");
    EXPECT_EQ(result.snapshot.records[0].kind, "user");
    EXPECT_EQ(result.snapshot.records[0].retriesLeft, std::optional<int>{3});
    EXPECT_TRUE(result.snapshot.records[0].canChange);
    EXPECT_EQ(result.snapshot.records[1].kind, "sign");
    EXPECT_EQ(result.snapshot.records[2].kind, "puk");

    // Cache handoff: a successful list hands the snapshot to the per-card cache, which
    // stamps it with the next monotonic version (1 for this fixture's first put).
    // The returned snapshot carries that stamp, and the cache holds the same
    // snapshot under the card key at the same version.
    EXPECT_EQ(result.snapshot.version, 1u);
    auto cached = h.snapshotCache.get("card-A");
    ASSERT_TRUE(cached.has_value());
    EXPECT_EQ(cached->version, result.snapshot.version);
    EXPECT_EQ(cached->records.size(), result.snapshot.records.size());
}

// Two entries the plugin lists under ONE PinId: a mutation addressed to that
// id could not say which it means. Both are listed, under the id they share,
// and neither is offered for a mutation; the rest of the listing is untouched.
TEST(CredentialListFlow, TwoEntriesUnderOnePinIdAreListedAndOfferedForNoMutation)
{
    using LibreSCRS::Plugin::PinKind;
    using LibreSCRS::Plugin::PinScope;
    Harness h;
    auto first = makeEntry("User PIN", PinKind::UserPin, {0x01, PinScope::Global, {}}, 3);
    first.unblockable = true;
    first.activatable = true;
    auto second = makeEntry("User PIN (again)", PinKind::Unknown, {0x01, PinScope::Global, {}}, 2);
    second.unblockable = true;
    second.activatable = true;
    h.credentials.listResult = {first, makeEntry("Signature PIN", PinKind::SignPin, {0x92, PinScope::Global, {}}, 3),
                                second};

    auto result = h.make().run();
    ASSERT_EQ(result.outcome, CredentialListFlow::Outcome::Ok);
    ASSERT_EQ(result.snapshot.records.size(), 3u);
    for (const std::size_t i : {std::size_t{0}, std::size_t{2}}) {
        const auto& record = result.snapshot.records[i];
        EXPECT_EQ(record.id, "0x01") << "index " << i << ": no suffix sets the two apart";
        EXPECT_FALSE(record.canChange) << "index " << i;
        EXPECT_FALSE(record.unblockable) << "index " << i;
        EXPECT_FALSE(record.activatable) << "index " << i;
    }
    EXPECT_EQ(result.snapshot.records[1].id, "0x92");
    EXPECT_TRUE(result.snapshot.records[1].canChange);
}

// A PIN whose PinId names nothing (a directory scope without a path) is not
// listed; the PINs beside it are.
TEST(CredentialListFlow, PinWithoutANameIsLeftOutOfTheSnapshot)
{
    using LibreSCRS::Plugin::PinKind;
    using LibreSCRS::Plugin::PinScope;
    Harness h;
    h.credentials.listResult = {
        makeEntry("User PIN", PinKind::UserPin, {0x01, PinScope::Global, {}}, 3),
        makeEntry("Nameless PIN", PinKind::SignPin, {0x92, PinScope::Df, {}}, 3),
        makeEntry("PUK", PinKind::Puk, {0x04, PinScope::Global, {}}, std::nullopt),
    };

    auto result = h.make().run();
    ASSERT_EQ(result.outcome, CredentialListFlow::Outcome::Ok);
    ASSERT_EQ(result.snapshot.records.size(), 2u);
    EXPECT_EQ(result.snapshot.records[0].id, "0x01");
    EXPECT_EQ(result.snapshot.records[1].id, "0x04");
    auto cached = h.snapshotCache.get("card-A");
    ASSERT_TRUE(cached.has_value());
    EXPECT_EQ(cached->records.size(), 2u) << "the cached snapshot leaves it out too";
}

// The keys a PIN protects come from the keys the listing plugin describes:
// the record names them by identity, and whether each can be activated
// reaches the snapshot with the key it belongs to.
TEST(CredentialListFlow, KeyActivationOfTheProtectedKeyReachesTheSnapshot)
{
    using LibreSCRS::Plugin::PinKind;
    using LibreSCRS::Plugin::PinScope;
    Harness h;
    const LibreSCRS::Plugin::PinId signPin{0x92, PinScope::Application, {}};
    LibreSCRS::Plugin::KeyData key;
    key.id.bytes.fill(0x5A);
    key.protection = LibreSCRS::Plugin::KeyProtection::Pin;
    key.pin = signPin;
    key.activationPending = true;
    key.activatable = true;
    auto entry = makeEntry("Signature PIN", PinKind::SignPin, signPin, 3);
    entry.protects = {key.id};
    h.credentials.listResult = {makeEntry("User PIN", PinKind::UserPin, {0x01, PinScope::Global, {}}, 3), entry};
    h.credentials.listKeys = {key};

    auto result = h.make().run();
    ASSERT_EQ(result.outcome, CredentialListFlow::Outcome::Ok);
    ASSERT_EQ(result.snapshot.records.size(), 2u);
    EXPECT_TRUE(result.snapshot.records[0].protects.empty()) << "the user PIN protects no key";
    ASSERT_EQ(result.snapshot.records[1].protects.size(), 1u);
    EXPECT_EQ(result.snapshot.records[1].protects.front(), key.id.bytes);
    ASSERT_EQ(result.snapshot.keys.size(), 1u);
    EXPECT_EQ(result.snapshot.keys.front().id, key.id);
    EXPECT_TRUE(result.snapshot.keys.front().activatable);
}

TEST(CredentialListFlow, PreAuthPathInstallsCredentialProvider)
{
    // A pre-auth (PACE) card activates its secure channel inside getPINList and
    // invokes the installed read credential provider on a cache miss (CAN-once
    // semantics ride the shared session held by the CardSessionHolder). The flow
    // installs that provider on the held session exactly like the cert read.
    Harness h;
    auto result = h.make().run();
    EXPECT_EQ(result.outcome, CredentialListFlow::Outcome::Ok);
    auto acq = h.holder->acquire();
    ASSERT_TRUE(acq.has_value());
    EXPECT_TRUE(acq->session->hasCredentialProvider())
        << "the flow installs a credential provider on the held session (reset to a stateless no-op on exit)";
}

TEST(CredentialListFlow, EmptyListYieldsEmptyValidSnapshot)
{
    Harness h;
    h.credentials.listResult = {}; // a live card advertising no PIN credentials
    auto result = h.make().run();
    EXPECT_EQ(result.outcome, CredentialListFlow::Outcome::Ok) << "an empty list is a valid snapshot, not an error";
    EXPECT_EQ(result.code, ErrorCode::None);
    EXPECT_TRUE(result.snapshot.records.empty());
}

TEST(CredentialListFlow, OpenFailureMapsToErrorLikeCertFlow)
{
    Harness h;
    h.failWith = LibreSCRS::SmartCard::OpenError{LibreSCRS::SmartCard::OpenError::Kind::ReaderUnavailable,
                                                 LibreSCRS::LocalizedText{}, std::nullopt};
    auto result = h.make().run();
    EXPECT_EQ(result.outcome, CredentialListFlow::Outcome::Error);
    EXPECT_EQ(result.code, ErrorCode::CommunicationError);
}

// A user-cancelled channel prompt inside getPINList: the plugin's channel
// activation aborts, the seam hands back an empty list, and the ONLY signal is
// the cancel flag the flow-installed provider raised. The flow must finish
// Cancelled — never Ok-with-empty-snapshot — and must not cache the snapshot.
// This drives the REAL provider the flow installed (the seam double activates
// the channel on the held session, which resolves the secret via the provider
// before any card I/O).
TEST(CredentialListFlow, ChannelPromptCancelDuringListFinishesCancelledAndCachesNothing)
{
    Harness h;
    ChannelActivatingCardViewSource views;
    ChannelActivatingCredentialManager seam{views};
    seam.entries = makeDualAppletEntries();
    h.cardViewsOverride = &views;
    h.seamOverride = &seam;
    h.prompter.mrzResult = PromptResult{PromptStatus::Cancelled, std::nullopt, ""};

    auto result = h.make().run();
    EXPECT_EQ(result.outcome, CredentialListFlow::Outcome::Cancelled)
        << "a user-dismissed channel prompt is a cancellation, not a valid empty listing";
    EXPECT_EQ(result.code, ErrorCode::None);
    EXPECT_TRUE(result.snapshot.records.empty());
    EXPECT_FALSE(h.snapshotCache.get("card-A").has_value()) << "a cancelled list must never be cached";
}

// Control for the same rig: a BROKEN prompter (Error, not cancel) during the
// in-list channel activation keeps mapping to PrompterError — proving the two
// provider signals stay distinct end-to-end.
TEST(CredentialListFlow, ChannelPromptFailureDuringListMapsToPrompterError)
{
    Harness h;
    ChannelActivatingCardViewSource views;
    ChannelActivatingCredentialManager seam{views};
    seam.entries = makeDualAppletEntries();
    h.cardViewsOverride = &views;
    h.seamOverride = &seam;
    h.prompter.mrzResult = PromptResult{PromptStatus::Error, std::nullopt, "prompter gone"};

    auto result = h.make().run();
    EXPECT_EQ(result.outcome, CredentialListFlow::Outcome::Error);
    EXPECT_EQ(result.code, ErrorCode::PrompterError);
    EXPECT_FALSE(h.snapshotCache.get("card-A").has_value());
}

TEST(CredentialListFlow, CancelTokenPreEmpts)
{
    Harness h;
    h.source.requestCancel();
    auto result = h.make().run();
    EXPECT_EQ(result.outcome, CredentialListFlow::Outcome::Cancelled);
    EXPECT_EQ(result.code, ErrorCode::None);
}

// A field the wire record cannot represent (an out-of-range length bound) makes
// toCredentialRecord throw the runtime-exception family. The flow must CATCH it
// and finish Error — not let the throw escape the operation.
TEST(CredentialListFlow, OversizedLengthFieldFinishesErrorNotEscape)
{
    Harness h;
    auto bad =
        makeEntry("User PIN", LibreSCRS::Plugin::PinKind::UserPin, {0x01, LibreSCRS::Plugin::PinScope::Global, {}}, 3);
    bad.maxLength = std::numeric_limits<std::size_t>::max(); // beyond the wire's int range
    h.credentials.listResult = {bad};

    CredentialListFlow::Result result;
    ASSERT_NO_THROW(result = h.make().run()) << "the mapper throw must be caught inside the flow, not escape the op";
    EXPECT_EQ(result.outcome, CredentialListFlow::Outcome::Error);
    EXPECT_EQ(result.code, ErrorCode::ParseError);
    EXPECT_TRUE(result.snapshot.records.empty());
}

// The PINs are read through the one resolution of the card, for the
// management of PINs: once, and the listing is handed that view.
TEST(CredentialListFlow, ReadsTheCardOnceThroughTheCardViewForPinManagement)
{
    Harness h;
    const auto result = h.make().run();

    ASSERT_EQ(result.outcome, CredentialListFlow::Outcome::Ok);
    EXPECT_EQ(h.cardViews.reads, std::vector{CardViewPurpose::PinManagement});
    EXPECT_EQ(h.credentials.calls, std::vector{FakeCredentialManager::Call::List});
}
