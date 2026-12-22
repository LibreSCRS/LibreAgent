// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/KeyType.h>
#include <LibreSCRS/Agent/operations/Seams.h>
#include <LibreSCRS/Agent/value/CredentialRecord.h> // ListingKey
#include <LibreSCRS/Agent/value/KeyRecord.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace LibreSCRS::Plugin {
class CardPluginService;
}

namespace LibreSCRS::Certificate {
class ParsedCertificate;
} // namespace LibreSCRS::Certificate

namespace LibreSCRS::Agent::Operations {

// Stateless identity router: holds no plugin. read() iterates the passed
// candidates (already identity-filtered by the flow) and returns the first that
// reports Ok — the active applet — else the last failure.
class LmCardReader final : public CardReader
{
public:
    ReadOutcome read(LibreSCRS::SmartCard::CardSession& session, const CandidateList& candidates,
                     LibreSCRS::CancelToken token, GroupReadCallback onGroup = {}) override;
    GroupSnapshot readTokenInfo(LibreSCRS::SmartCard::CardSession& session, const CandidateList& candidates,
                                LibreSCRS::CancelToken token) override;
};

// Production CardViewSource: reads the plugins of the card on the live session
// and resolves what they say. Stateless.
class LmCardViewSource final : public CardViewSource
{
public:
    std::shared_ptr<const CardView> read(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                                         const CandidateList& candidates,
                                         LibreSCRS::Auth::CredentialProvider credentials,
                                         LibreSCRS::CancelToken token) override;
    std::shared_ptr<const CardView>
    readForCertificateListing(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                              const CandidateList& candidates, LibreSCRS::Auth::CredentialProvider credentials,
                              LibreSCRS::CancelToken token) override;
    std::shared_ptr<const CardView>
    readForPinManagement(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session,
                         const CandidateList& candidates, LibreSCRS::Auth::CredentialProvider credentials,
                         LibreSCRS::CancelToken token) override;
};

// Parses the certificates a card view lists. Stateless; reads no card.
class LmCertificateReader final : public CertificateReader
{
public:
    CertReadOutcome read(const CardView& view) override;
};

// Stateless: holds no plugin. list() gives the PINs and keys of a card view.
// Each mutating entry point asks the ONE plugin it is handed -- the plugin the
// flow's card view names for that PIN or key -- on the SAME passed session,
// never a new one. Whatever that plugin answers is the answer: its Unsupported
// (the LM base default -- the plugin did not implement the flow, so no card
// interaction happened) is an outcome, and a throw, which CardPlugin reports
// as PluginError, leaves the card in a state nobody knows. No candidates
// answers Unsupported.
class LmCredentialManager final : public CredentialManager
{
public:
    CredentialListing list(const CardView& view) override;
    LibreSCRS::Plugin::PINResult changePIN(LibreSCRS::SmartCard::CardSession& session,
                                           const LibreSCRS::Plugin::CardPlugin& plugin,
                                           const LibreSCRS::Plugin::PinId& pin, const LibreSCRS::Secure::String& oldPin,
                                           const LibreSCRS::Secure::String& newPin) override;
    LibreSCRS::Plugin::PINResult unblockPIN(LibreSCRS::SmartCard::CardSession& session,
                                            const LibreSCRS::Plugin::CardPlugin& plugin,
                                            const LibreSCRS::Plugin::PinId& pin, const LibreSCRS::Plugin::PinId& puk,
                                            const LibreSCRS::Secure::String& pukValue,
                                            const LibreSCRS::Secure::String& newPin) override;
    LibreSCRS::Plugin::PINResult activateTransportPin(LibreSCRS::SmartCard::CardSession& session,
                                                      const LibreSCRS::Plugin::CardPlugin& plugin,
                                                      const LibreSCRS::Plugin::PinId& pin,
                                                      const LibreSCRS::Secure::String& transportValue,
                                                      const LibreSCRS::Secure::String& newPin) override;
    LibreSCRS::Plugin::PINResult activateSigningKey(LibreSCRS::SmartCard::CardSession& session,
                                                    const LibreSCRS::Plugin::CardPlugin& plugin,
                                                    const LibreSCRS::Plugin::KeyId& key,
                                                    const LibreSCRS::Secure::String& signPin) override;
};

// Resolve the MUTABLE plugin handles a deposit needs for @p candidates, matched
// by pluginId against the registry's PURE, no-card-I/O snapshot. Exposed for
// unit testing; also the compile-level restriction that keeps the deposit path
// honest — this function takes NO CardSession, so the registry's OTHER,
// session-taking candidate lookup is simply unreachable from it.
//
// Why that matters (the rule this seam exists to obey): inside an OPEN flow the
// session-taking lookup AID-probes every non-ATR-matching plugin. On a travel
// document that probe wipes the plugin's per-session credential store —
// destroying the very deposit being made — and emits plain APDUs that desync an
// established secure-messaging tunnel. The read path's candidate list carries
// const handles by discipline; the mutable ones come from the registry, so no
// const_cast is involved anywhere.
[[nodiscard]] std::vector<std::shared_ptr<LibreSCRS::Plugin::CardPlugin>>
resolveDepositTargets(LibreSCRS::Plugin::CardPluginService& service, const CandidateList& candidates);

// Production CredentialDepositor: holds the SAME plugin registry the production
// candidate resolver wraps, and deposits the chosen MRZ trio into every
// candidate that can consume it (through the plugin's own session-credential
// keys, keyed per session by the plugin itself). Stateless beyond the registry
// reference; a candidate that throws is skipped, exactly like the other routers.
class LmCredentialDepositor final : public CredentialDepositor
{
public:
    explicit LmCredentialDepositor(LibreSCRS::Plugin::CardPluginService& service) : m_service(service) {}
    bool depositMrz(LibreSCRS::SmartCard::CardSession& session, const CandidateList& candidates,
                    const MrzParts& parts) override;

private:
    LibreSCRS::Plugin::CardPluginService& m_service;
};

class SigningEngineProvider;

// Production TrustVerifier: wraps LM's Trust::TrustStore, configured from
// ConfigStore's TslSources/TslCacheDir. Reuses the SigningEngineProvider's
// already-built TrustStoreService (SigningEngineProvider::trustSnapshot())
// rather than constructing a second trust store -- see that method's comment.
// No TSL source configured, or the trust store unavailable, answers
// TrustVerdict{OfflineUnverified, {"offline-unverified"}}; otherwise walks
// issuers up from the leaf via TrustStore::findIssuerOf (the card supplies
// only the leaf DER; LM's validateChain does not walk issuers itself --
// mirrors LibreCelik's own certificate-hierarchy chain walk) and validates the
// assembled chain, mapping LM's Trust::TrustStore::ChainStatus onto
// CertTrustStatus by an explicit switch (pinned ordinal alignment via
// static_assert in the .cpp).
class LmTrustVerifier final : public TrustVerifier
{
public:
    explicit LmTrustVerifier(SigningEngineProvider& engine) : m_engine(engine) {}
    TrustVerdict verify(std::span<const std::uint8_t> leafDer,
                        std::span<const std::vector<std::uint8_t>> chainDer) override;

private:
    SigningEngineProvider& m_engine;
};

// Production Signer: enforces the per-level expired-cert gate, then drives the
// in-process buffer-based SigningService::sign via the SigningEngineProvider
// snapshot, with the key the flow resolved and through the plugin that key
// names. This is the ONLY agent TU that consumes the LM Signing surface; all
// LM Signing types stay inside LmSeams.cpp so the seam boundary holds.
// Stateless: holds no plugin, only the engine provider. It chooses no key and
// reads no list of the card: the signing service is handed the certificate,
// its key and the certificates read with it.
class LmSigner final : public Signer
{
public:
    explicit LmSigner(SigningEngineProvider& engine) : m_engine(engine) {}
    SignOutcome sign(const std::shared_ptr<LibreSCRS::SmartCard::CardSession>& session, const SignParams& params,
                     const ResolvedKey& key, LibreSCRS::Auth::CredentialProvider credentials,
                     LibreSCRS::CancelToken token) override;

private:
    SigningEngineProvider& m_engine;
};

// Agent-side certificate parser, exposed for unit testing (a DER + card pairing
// -> CertSnapshot KAT). The production read path is LmCertificateReader::read;
// this is the same pure mapping it uses internally. @p keys are the keys the
// certificate may be offered with: the facts of the certificate's key — the
// card's own iD, always-authenticate, key agreement, RSA-PSS — come from the
// record @p cd names there, and are absent when it names none. The reader
// hands in the one key the card view offers the certificate with, or none.
// @p repeatedCardIds are the card's own iDs that two keys of the card carry:
// a key whose iD is among them gets the iD computed from its public key, so
// no two keys of a listing share a keyId.
[[nodiscard]] CertSnapshot certSnapshotFromDer(const LibreSCRS::Plugin::CertificateData& cd,
                                               std::span<const LibreSCRS::Plugin::KeyData> keys,
                                               const std::vector<std::vector<std::uint8_t>>& repeatedCardIds = {});

// The key family and size the agent reports for a certificate, from its
// SubjectPublicKeyInfo: RSA only for rsaEncryption (an RSASSA-PSS key cannot do
// PKCS#1 v1.5), EC only on P-256/P-384/P-521, Other for everything else.
// Shared by the certificate snapshot and the raw-crypto preflight, so the two
// can never disagree about what a key is.
struct CertKeyClass
{
    KeyType type{KeyType::Other};
    std::uint32_t bits{0};
};
[[nodiscard]] CertKeyClass classifyCertKey(const LibreSCRS::Certificate::ParsedCertificate& cert);
// The same rule over a public key on its own (a key record's KeyData::keyInfo).
[[nodiscard]] CertKeyClass classifyPublicKey(const LibreSCRS::Certificate::PublicKeyInfo& key);

// The keys @p view lists for a listing of PINs, each with whether the listing
// offers it and the plugin that decides for it. Outside secure messaging a
// key is on offer when a certificate of the view offers it; under those rules
// a listing of PINs reads no certificate, and a key is on offer when a plugin
// of the card decides for it.
[[nodiscard]] std::vector<ListingKey> listingKeysOf(const CardView& view);

// The keys @p view lists for a listing of certificates: a key is on offer
// when a certificate of the same listing offers it, under the rules of
// secure messaging too.
[[nodiscard]] std::vector<ListingKey> certificateListingKeysOf(const CardView& view);

// The key records of a listing, in its order: what the wire's key-info
// carries. activatable follows activatableOnListing.
[[nodiscard]] std::vector<KeyRecord> keyRecordsOf(std::span<const ListingKey> keys);

// --- Card-independent visual-signature layout preview --------------------
//
// Manager1.LayoutVisualSignature / GetAppearanceFont are synchronous, pure-CPU
// calls with NO card and NO Operation object — the same request/reply round
// trip a client uses to render a PIXEL-PARITY preview of the visible-signature
// appearance a subsequent `Card1.Sign` would actually stamp. Both platform
// daemons (LibreLinux's D-Bus ManagerObject, LibreDarwin's SocketFrontend) call
// through these TWO free functions rather than each re-deriving the LM call
// itself, so the computation is defined exactly once (unlike the validation
// orchestration around `Sign`'s `visualSignature` option, which the two
// daemons still duplicate copy-paste style — a known, separately-tracked
// asymmetry this does not repeat).

// Mirrors LM's `Signing::Rect` field-for-field (PDF user units) without
// naming the LM type in this public header — the same seam-boundary
// invariant the file comment above states ("all LM Signing types stay inside
// LmSeams.cpp"). Caller validates via `SignatureParams::isValidLayoutRect`
// BEFORE calling `layoutVisualSignature` below; an invalid box is a
// method-entry rejection each daemon performs itself (mirrors `Sign`'s own
// `visualSignature` geometry gate), not something this function re-checks.
struct LayoutBox
{
    double x{0.0};
    double y{0.0};
    double width{0.0};
    double height{0.0};
};

// Mirrors LM's `Signing::VisualSignatureLayout` field-for-field (fontSize,
// lineHeight, lines, clipped) — see that header's own doc comment for the
// full word-wrap/clipping contract this pass-through inherits unchanged.
// `clipped == true` is pixel-parity load-bearing: it tells the caller to
// install the SAME clip path the PAdES emitter installs when it stamps the
// real signature, so a preview that omits it would silently diverge from the
// signed output.
struct VisualLayoutResult
{
    double fontSize{0.0};
    double lineHeight{0.0};
    std::vector<std::string> lines;
    bool clipped{false};
};

// The ONE production entry point every platform daemon calls through for
// `Manager1.LayoutVisualSignature`. Narrows @p box (already validated by the
// caller) to LM's integer `Rect` exactly like `buildSigningRequest` narrows
// `Sign`'s `visualSignature` option (`static_cast<int>(std::lround(...))`),
// then forwards @p textUtf8 verbatim to LM's own `layoutVisualSignature`.
[[nodiscard]] VisualLayoutResult layoutVisualSignature(std::string_view textUtf8, LayoutBox box);

// The embedded appearance font's raw bytes (Liberation Sans Regular TTF) —
// the ONE production entry point every platform daemon calls through for
// `Manager1.GetAppearanceFont`. Copies LM's `embeddedAppearanceFontData()`
// span into a caller-owned buffer (rather than returning the span itself) so
// this public header never names `std::span<const std::byte>` tied to an
// LM-owned static array across the seam boundary; each daemon seals/anonymises
// the returned bytes into its own reply fd (`SealedMemfd`/`anonFdFromBytes`).
// Non-empty, deterministic, and identical byte-for-byte on every call — LM's
// own contract for the underlying span.
[[nodiscard]] std::vector<std::uint8_t> appearanceFontBytes();

} // namespace LibreSCRS::Agent::Operations
