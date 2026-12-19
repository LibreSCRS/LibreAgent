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
#include <string>
#include <string_view>
#include <vector>

// What the card's plugins say about its certificates, keys and PINs, read
// once and resolved in one place.
//
// A card may be served by several plugins. Each plugin that reads keys or
// manages PINs gives a view: its certificates, its keys, its PINs. This file
// reads the views and answers, for a certificate, a key or a PIN, which plugin
// decides and with which record -- or that nothing can be said. Every list the
// agent publishes and every operation it runs with a key or a PIN starts from
// the answer given here, so a list and an operation cannot disagree about what
// the card offers, and a record and the action taken on it come from one
// plugin.
namespace LibreSCRS::Agent::Operations {

// What a card is read for. Without secure messaging each reads every list of
// every plugin, except that a listing of certificates from a single plugin
// leaves out its PINs (see resolveCardView). They differ again when the rules
// of secure messaging apply, where a read may send only what was sent before.
enum class CardViewPurpose : std::uint8_t {
    // An operation with a key.
    KeyUse,
    // A listing of certificates. Read as for KeyUse, but that a single plugin
    // asked is not asked for its PINs.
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
    // The plugins do not agree about it, or one plugin lists the certificate
    // under two keys. Nothing is chosen between two answers.
    Ambiguous,
};

// Why a PIN was not resolved.
enum class PinRefusal : std::uint8_t {
    NotFound,
    // One plugin lists two PINs under the identity.
    ListedTwice,
    // Two plugins read a different state, or a different way to recover it.
    Disagreed,
};

// A PIN, and the plugin every change of it goes through.
struct ResolvedPin
{
    // Whole, as the deciding plugin publishes it.
    LibreSCRS::Plugin::PinStatusEntry record;
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin; // never null
};

// A key, and the plugin every operation with it goes through: the signature,
// the decryption, the activation and the deposit of its PIN.
struct ResolvedKey
{
    // Whole, as the deciding plugin publishes it. activationPending is true
    // when any plugin read it so: what one plugin did not read does not undo
    // what another did.
    LibreSCRS::Plugin::KeyData record;
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin; // never null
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
    // The record of its key. Engaged exactly when the certificate is offered
    // with one key the plugins agree on and an operation can run with.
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
    };

    // Resolves what @p views say.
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
    // The PINs of the first plugin that lists any, in its order, each as the
    // plugin that decides for it publishes it. A PIN the plugins disagree
    // about is listed with no change offered; a PIN without a name is left
    // out.
    [[nodiscard]] const std::vector<LibreSCRS::Plugin::PinStatusEntry>& pins() const noexcept
    {
        return m_pins;
    }

    // The key of the listed certificate whose SHA-256, in lower-case hex, is
    // @p certId.
    [[nodiscard]] std::expected<ResolvedKey, KeyRefusal> resolveByCert(std::string_view certId) const;
    // The key @p key, when an offered certificate names it.
    [[nodiscard]] std::expected<ResolvedKey, KeyRefusal> resolveByKey(const LibreSCRS::Plugin::KeyId& key) const;
    // The PIN @p pin, from whichever plugin lists it.
    [[nodiscard]] std::expected<ResolvedPin, PinRefusal> pin(const LibreSCRS::Plugin::PinId& pin) const;
    // The record of @p key whether it is offered or not; none when no plugin
    // describes it.
    [[nodiscard]] std::optional<LibreSCRS::Plugin::KeyData> describedKey(const LibreSCRS::Plugin::KeyId& key) const;

    // The plugins that gave a view, in the order they were read.
    [[nodiscard]] const std::vector<ReadView>& readViews() const noexcept
    {
        return m_readViews;
    }

private:
    struct PinEntry
    {
        std::optional<ResolvedPin> resolved; // the deciding plugin's, also when refused
        std::optional<PinRefusal> refusal;
    };
    struct KeyEntry
    {
        LibreSCRS::Plugin::KeyData record;
        std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin; // null: no plugin may run an operation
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
    void resolveCertificates();
    [[nodiscard]] std::expected<ResolvedKey, KeyRefusal> resolved(const CertEntry& entry) const;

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

// The answer of a signature whose certificate did not resolve to a key: no
// prompt was raised and the card was not asked to sign.
[[nodiscard]] SignOutcome unresolvedKeyOutcome(KeyRefusal refusal);

// Reads the card on @p session through @p candidates -- every plugin that
// serves the card, in priority order -- and resolves what they say.
//
// Only a plugin that reads keys (PKI) or manages PINs (PinManagement) is
// asked anything: certificates and keys of the first kind, PINs of the
// second. Without secure messaging every such plugin gives its three lists,
// each read once -- except for a listing of certificates when that plugin is
// the only one: no part of the listing comes from its PINs, and with one
// plugin there is no other reading to agree with or rank against, so its PINs
// are not read.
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
// can end the channel the first one raised.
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
