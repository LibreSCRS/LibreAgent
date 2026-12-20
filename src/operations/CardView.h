// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/operations/CardPluginRouting.h> // CandidateList
#include <LibreSCRS/Agent/operations/Seams.h>             // SignOutcome
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h> // CertificateData
#include <LibreSCRS/SmartCard/CardSession.h>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

// What the card's plugins say about its certificates, keys and PINs, read
// once and resolved in one place.
//
// A card may be served by several plugins. The first that reads keys or
// manages PINs and has data gives the card's view: its certificates, its keys,
// its PINs. A plugin after it is asked only for a step the card's view does
// not offer, and carries out that step alone (CardView::supplementFor). This
// file reads the views and answers, for a certificate, a key or a PIN, which
// plugin decides and with which record -- or that nothing can be said. Every
// list the agent publishes and every operation it runs with a key or a PIN
// starts from the answer given here, so a list and an operation cannot
// disagree about what the card offers, and a record and the action taken on it
// come from one plugin.
namespace LibreSCRS::Agent::Operations {

// What a card is read for: which list makes a plugin the card's view, and
// which lists of it are read (see resolveCardView).
enum class CardViewPurpose : std::uint8_t {
    // An operation with a key.
    KeyUse,
    // A listing of certificates. Read as for KeyUse, but no PIN is read.
    CertificateListing,
    // A listing of PINs, or -- outside secure messaging -- a change the holder
    // asked for by naming a PIN.
    PinManagement,
};

// Why a key was not resolved.
enum class KeyRefusal : std::uint8_t {
    // No such certificate or key is offered: it is not listed, the certificate
    // offers no key, the key is not described, its protection is unknown, or
    // no plugin that may run an operation describes it.
    NotFound,
    // The card's view lists the certificate under two keys, or describes two
    // keys under the identity. Nothing is chosen between two answers.
    Ambiguous,
};

// Why a PIN was not resolved.
enum class PinRefusal : std::uint8_t {
    NotFound,
    // The card's view lists two PINs under the identity.
    ListedTwice,
};

// A PIN, and the plugin every change of it goes through.
struct ResolvedPin
{
    // As the deciding plugin publishes it, with a step it does not offer
    // taken from the plugin after it, when that plugin offers the step: the
    // change, the unblock (its code, its way, and how the PIN is recovered)
    // or the activation.
    LibreSCRS::Plugin::PinStatusEntry record;
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin; // never null
    // The plugin that carries out each step `plugin` does not offer; null:
    // `plugin` does.
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> changeBy;
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> unblockBy;
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> activateBy;
};

// A key, and the plugin every operation with it goes through: the signature,
// the decryption, the activation and the deposit of its PIN.
struct ResolvedKey
{
    // As the card's view publishes it, with an activation it does not offer
    // taken from the plugin after it, when that plugin offers it.
    LibreSCRS::Plugin::KeyData record;
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin; // never null
    // The plugin that activates the key when `plugin` cannot; null: `plugin`.
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> activateBy;
    // The certificate the key is offered through.
    LibreSCRS::Plugin::CertificateData certificate;
    // The certificates read with it, for the chain of a signature.
    std::vector<LibreSCRS::Plugin::CertificateData> cardCertificates;
};

// One certificate of the list.
struct ListedCertificate
{
    // As the plugin the list comes from gives it, pairing included.
    LibreSCRS::Plugin::CertificateData certificate;
    // The record of its key. Engaged exactly when the card's view offers the
    // certificate with one key, described once, that an operation can run
    // with.
    std::optional<LibreSCRS::Plugin::KeyData> key;
};

// One key of the list. A key that is described and not offered is listed and
// never used.
struct ListedKey
{
    LibreSCRS::Plugin::KeyData record;
    bool offered = false;
    // The plugin that decides for the key: the one an operation with it goes
    // through. Null when no plugin of the card may run one.
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin;
    // The plugin that activates the key when `plugin` cannot; null: `plugin`.
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> activateBy;
};

// A plugin that was read, and how much it gave. No data of the card.
struct ReadView
{
    std::string pluginId;
    std::size_t certificates = 0;
    std::size_t keys = 0;
    std::size_t pins = 0;
    [[nodiscard]] bool operator==(const ReadView&) const = default;
};

class CardView
{
public:
    // The lists one plugin gave. Empty lists for what it was not asked.
    struct PluginView
    {
        std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin;
        std::vector<LibreSCRS::Plugin::CertificateData> certificates;
        std::vector<LibreSCRS::Plugin::KeyData> keys;
        std::vector<LibreSCRS::Plugin::PinStatusEntry> pins;
    };

    // What a read found out beside the lists.
    struct ReadFacts
    {
        // The decision the read made; kept, not derived from the lists.
        bool underSecureMessagingRules = false;
        // Whether any plugin of the card reads keys, and whether any manages
        // PINs -- whether or not it then listed anything.
        bool readsKeys = true;
        bool managesPins = true;
        // The plugin after the card's view that manages PINs: the one asked
        // for a step the view does not offer. None under the rules of secure
        // messaging.
        std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> supplementSource;
    };

    // Resolves what the card's view says: the first of @p views with data.
    // The others are kept only as what the read touched (readViews).
    CardView(std::vector<PluginView> views, ReadFacts facts);

    // Whether the card was read under the rules of secure messaging. A
    // decision of the read, not a property of the session: it holds for a card
    // that asks for a channel that never came up, and after a channel that
    // failed is gone. Whoever asks whether a step may be offered or a state
    // shown asks this.
    [[nodiscard]] bool underSecureMessagingRules() const noexcept
    {
        return m_facts.underSecureMessagingRules;
    }
    // Whether the card has a plugin that reads certificates and keys at all;
    // without one there is nothing to list, as opposed to an empty list.
    [[nodiscard]] bool readsKeys() const noexcept
    {
        return m_facts.readsKeys;
    }
    // Whether the card has a plugin that manages PINs at all.
    [[nodiscard]] bool managesPins() const noexcept
    {
        return m_facts.managesPins;
    }

    // The certificates of the first plugin that lists any, in its order.
    [[nodiscard]] const std::vector<ListedCertificate>& certificates() const noexcept
    {
        return m_certificates;
    }
    // The keys of that same plugin, each as the plugin that decides for it
    // describes it.
    [[nodiscard]] const std::vector<ListedKey>& keys() const noexcept
    {
        return m_keys;
    }
    // The PINs of the card's view, in its order, each with a step it does not
    // offer added from the plugin after it. A PIN the view lists twice is
    // listed with no step offered; a PIN without a name is left out.
    [[nodiscard]] const std::vector<LibreSCRS::Plugin::PinStatusEntry>& pins() const noexcept
    {
        return m_pins;
    }

    // The key of the listed certificate whose SHA-256, in lower-case hex, is
    // @p certId.
    [[nodiscard]] std::expected<ResolvedKey, KeyRefusal> resolveByCert(std::string_view certId) const;
    // The key @p key, when an offered certificate names it.
    [[nodiscard]] std::expected<ResolvedKey, KeyRefusal> resolveByKey(const LibreSCRS::Plugin::KeyId& key) const;
    // The PIN @p pin, as the card's view lists it.
    [[nodiscard]] std::expected<ResolvedPin, PinRefusal> pin(const LibreSCRS::Plugin::PinId& pin) const;
    // The record of @p key whether it is offered or not; none when the card's
    // view does not describe it.
    [[nodiscard]] std::optional<LibreSCRS::Plugin::KeyData> describedKey(const LibreSCRS::Plugin::KeyId& key) const;

    // The plugins that gave a view, in the order they were read.
    [[nodiscard]] const std::vector<ReadView>& readViews() const noexcept
    {
        return m_readViews;
    }

    // This view with what the supplement source offers for @p pin, when this
    // view offers a step for it short: no change (an unblocking code
    // included), no unblock of a blocked PIN or no known way to recover it
    // (a PIN that is not an unblocking code), or no activation of a transport
    // PIN. The source's PINs are read once, on @p session. When the source
    // lists @p pin once and agrees with this view on its state and recovery,
    // each step this view offers short and the source offers is taken from
    // it, and carried out by it; the record and every step this view offers
    // stay this view's. None when nothing is read: under the rules of secure
    // messaging, without a source, for a PIN this view does not resolve or
    // offers every step for, or one asked before. A read that raises a
    // channel gives this view under the rules of secure messaging and adds
    // nothing.
    [[nodiscard]] std::shared_ptr<const CardView> supplementFor(const LibreSCRS::Plugin::PinId& pin,
                                                                LibreSCRS::SmartCard::CardSession& session,
                                                                const LibreSCRS::CancelToken& token) const;
    // The same for @p key, when it waits for an activation this view does
    // not offer: the source's keys are read, when it reads keys, and the
    // activation is taken from it when it agrees on the key's protection.
    [[nodiscard]] std::shared_ptr<const CardView> supplementFor(const LibreSCRS::Plugin::KeyId& key,
                                                                LibreSCRS::SmartCard::CardSession& session,
                                                                const LibreSCRS::CancelToken& token) const;

private:
    // What the supplement source gave, and for which PINs and keys it counts.
    struct Supplement
    {
        std::optional<std::vector<LibreSCRS::Plugin::PinStatusEntry>> pins;
        std::optional<std::vector<LibreSCRS::Plugin::KeyData>> keys;
        std::set<LibreSCRS::Plugin::PinId> pinIds;
        std::set<LibreSCRS::Plugin::KeyId> keyIds;
    };
    CardView(std::vector<PluginView> views, ReadFacts facts, Supplement supplement);
    // This view with @p supplement, read on @p session.
    [[nodiscard]] std::shared_ptr<const CardView> supplemented(Supplement supplement,
                                                               LibreSCRS::SmartCard::CardSession& session) const;

    struct PinEntry
    {
        std::optional<ResolvedPin> resolved; // the deciding plugin's, also when refused
        std::optional<PinRefusal> refusal;
    };
    struct KeyEntry
    {
        LibreSCRS::Plugin::KeyData record;
        std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin;     // null: no plugin may run an operation
        std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> activateBy; // null: `plugin`
        bool agreed = true;
    };
    struct CertEntry
    {
        std::string certId;
        std::size_t listIndex = 0; // into m_certificates
        std::expected<LibreSCRS::Plugin::KeyId, KeyRefusal> key;
    };

    void resolvePins();
    void resolveKeys();
    // What the supplement adds to one PIN or key; see supplementFor.
    void supplementPin(PinEntry& entry) const;
    void supplementKey(KeyEntry& entry) const;
    void resolveCertificates();
    [[nodiscard]] std::expected<ResolvedKey, KeyRefusal> resolved(const CertEntry& entry) const;

    // The views as given: what a view with a supplement is made of again.
    std::vector<PluginView> m_given;
    Supplement m_supplement;
    std::vector<PluginView> m_views;
    ReadFacts m_facts;
    std::map<LibreSCRS::Plugin::PinId, PinEntry> m_pinTable;
    std::map<LibreSCRS::Plugin::KeyId, KeyEntry> m_keyTable;
    std::vector<CertEntry> m_certTable;
    std::optional<std::size_t> m_certificateListView;
    std::vector<ListedCertificate> m_certificates;
    std::vector<ListedKey> m_keys;
    std::vector<LibreSCRS::Plugin::PinStatusEntry> m_pins;
    std::vector<ReadView> m_readViews;
};

// @p view with every step it offers short added from its supplement source
// (CardView::supplementFor), PIN by listed PIN and then key by listed key.
// @p view itself when nothing is added. The listing of PINs, a step a client
// asks for and the preparation before an operation with a key all go through
// this one rule, and so give the one verdict.
[[nodiscard]] std::shared_ptr<const CardView> withSupplements(std::shared_ptr<const CardView> view,
                                                              LibreSCRS::SmartCard::CardSession& session,
                                                              const LibreSCRS::CancelToken& token);
// The same for @p onlyKey and the PIN it is under alone: an activation of the
// key and the preparation before an operation with it.
[[nodiscard]] std::shared_ptr<const CardView> withSupplements(std::shared_ptr<const CardView> view,
                                                              LibreSCRS::SmartCard::CardSession& session,
                                                              const LibreSCRS::CancelToken& token,
                                                              const LibreSCRS::Plugin::KeyId& onlyKey);
// The same for @p onlyPin and the keys under it alone: a step of that PIN.
[[nodiscard]] std::shared_ptr<const CardView> withSupplements(std::shared_ptr<const CardView> view,
                                                              LibreSCRS::SmartCard::CardSession& session,
                                                              const LibreSCRS::CancelToken& token,
                                                              const LibreSCRS::Plugin::PinId& onlyPin);

// The answer of a signature whose certificate did not resolve to a key: no
// prompt was raised and the card was not asked to sign.
[[nodiscard]] SignOutcome unresolvedKeyOutcome(KeyRefusal refusal);

// Reads the card on @p session through @p candidates -- every plugin that
// serves the card, in priority order -- and resolves what they say.
//
// Only a plugin that reads keys (PKI) or manages PINs (PinManagement) is
// asked anything: certificates and keys of the first kind, PINs of the
// second. The card's view is the first of them whose list the read is for
// has data: certificates for KeyUse and CertificateListing, PINs for
// PinManagement. A plugin whose list is empty is passed over with that one
// call; no plugin after the card's view is touched. Of the card's view each
// list is read once, but that a listing of certificates reads no PIN. A
// plugin after it is read only for a step it does not offer (supplementFor).
//
// The rules of secure messaging apply when one of those plugins says the card
// asks for a channel before a read (asked before the first read), or when the
// session carries secure messaging after any plugin call (asked after each;
// once true it stays). Under them the read sends what a read sent before and
// no more:
//   KeyUse and CertificateListing
//                  a plugin that reads no keys is passed over without a call;
//                  certificates are read plugin by plugin until one has some;
//                  that plugin's keys are read, and the read ends. No PIN is
//                  listed.
//   PinManagement  a plugin that manages no PINs is passed over without a
//                  call; PINs are listed plugin by plugin until one has some;
//                  that plugin's keys are read if it reads keys, and the read
//                  ends. No certificate is read.
// No plugin after the first with data is touched: a second plugin's command
// can end the channel the first one raised. Nothing is added to such a view.
//
// A cancelled @p token ends the read between two plugin calls; the view then
// holds what was read, and the caller asks the token before it uses it.
[[nodiscard]] std::shared_ptr<const CardView> resolveCardView(LibreSCRS::SmartCard::CardSession& session,
                                                              const CandidateList& candidates, CardViewPurpose purpose,
                                                              const LibreSCRS::CancelToken& token);

// What a visit to one plugin found: whether the list that decides for the
// plugin had data, and whether the walk is over.
struct PluginVisit
{
    bool primaryHasData = false;
    bool done = false;
};

// The walk every read of the card's plugins takes, resolveCardView's and the
// certificate exports' alike. Only a plugin that handles a key or a PIN is
// visited. Under the rules of secure messaging -- decided before the first
// visit (startsUnderSecureMessaging), asked again after every visit and kept
// once they hold -- a plugin without @p primary is passed over without a
// call, and the first plugin whose primary list has data is the last one
// visited. @p visit is handed whether the rules hold, and sets it when a call
// it makes raises a channel. A cancelled @p token ends the walk between two
// plugins. Returns whether the rules held at the end.
using PluginVisitor = std::function<PluginVisit(const std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>& plugin,
                                                bool& underSecureMessaging)>;
bool walkCardPlugins(LibreSCRS::SmartCard::CardSession& session, const CandidateList& candidates,
                     LibreSCRS::Plugin::CardCapabilities primary, const LibreSCRS::CancelToken& token,
                     const PluginVisitor& visit);

// Whether a read of the card would start under the rules of secure messaging,
// decided without reading any list: one of the plugins resolveCardView asks
// says the card asks for a channel, or the session carries secure messaging
// already. A change the holder asked for runs under those rules with no read
// of its own.
[[nodiscard]] bool startsUnderSecureMessaging(LibreSCRS::SmartCard::CardSession& session,
                                              const CandidateList& candidates);

// The candidate whose plugin id is @p pluginId; none for an empty id or a
// plugin the card no longer has.
[[nodiscard]] std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> candidateNamed(const CandidateList& candidates,
                                                                                  std::string_view pluginId);

} // namespace LibreSCRS::Agent::Operations
