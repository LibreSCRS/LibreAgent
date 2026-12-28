// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "operations/CardView.h"

#include "operations/PinMutationSteps.h" // holderNameOf
#include "util/Sha256Hex.h"

#include <LibreSCRS/Agent/value/PinIdText.h>
#include <LibreSCRS/Logging.h>

#include <algorithm>
#include <array>
#include <exception>
#include <format>
#include <set>
#include <tuple>
#include <utility>
#include <variant>

namespace LibreSCRS::Agent::Operations {

using LibreSCRS::Plugin::CardCapabilities;
using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CertificateData;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::KeyUse;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;

namespace {

[[nodiscard]] bool has(const CardPlugin& plugin, CardCapabilities capability) noexcept
{
    return LibreSCRS::Plugin::hasCapability(plugin.capabilities(), capability);
}

// --- agreement ------------------------------------------------------------------

// What the card's view and the plugin after it can contradict each other
// about: the state of the PIN. Its recovery cannot: the view is asked only
// about a PIN whose recovery it does not know. Everything else a record
// carries is the view's and is never compared.
struct Facts
{
    PinState state = PinState::Unknown;
};

[[nodiscard]] Facts factsOf(const PinStatusEntry& pin)
{
    Facts facts;
    facts.state = pin.state;
    return facts;
}

// The whole table of agreement. What a plugin did not read (Unknown) never
// contradicts what another did; two different readings do.
[[nodiscard]] bool agree(const Facts& a, const Facts& b)
{
    return a.state == PinState::Unknown || b.state == PinState::Unknown || a.state == b.state;
}

// --- reading --------------------------------------------------------------------

enum class CardList : std::uint8_t { Certificates, Keys, Pins };

[[nodiscard]] CardCapabilities capabilityFor(CardList list) noexcept
{
    return list == CardList::Pins ? CardCapabilities::PinManagement : CardCapabilities::PKI;
}

// A plugin whose read throws gives an empty list.
template <typename Read>
[[nodiscard]] auto guarded(const CardPlugin& plugin, const char* what, Read&& read)
{
    try {
        return read();
    } catch (const std::exception&) {
        LibreSCRS::log::warnf("card-view: plugin {} threw on {}; its list is empty", plugin.pluginId(), what);
    } catch (...) {
        LibreSCRS::log::warnf("card-view: plugin {} threw on {}; its list is empty", plugin.pluginId(), what);
    }
    return decltype(read()){};
}

} // namespace

SignOutcome unresolvedKeyOutcome(KeyRefusal refusal)
{
    SignOutcome out;
    if (refusal == KeyRefusal::Ambiguous) {
        out.status = SignOutcome::Status::KeyAmbiguous;
        out.msgFallback =
            "the present card lists this certificate under two keys, or two keys under its key's identity";
    } else {
        out.status = SignOutcome::Status::KeyNotFound;
        out.msgFallback = "certId did not resolve to a key on the present card";
    }
    return out;
}

namespace {

// The plugins that are asked anything at all. Narrowed first: a plugin that
// handles neither a key nor a PIN takes no part in a read.
[[nodiscard]] CandidateList askedSet(const CandidateList& candidates)
{
    CandidateList set;
    for (const auto& candidate : candidates) {
        if (candidate && (has(*candidate, CardCapabilities::PKI) || has(*candidate, CardCapabilities::PinManagement))) {
            set.push_back(candidate);
        }
    }
    return set;
}

// The key @p certificates name for the certificate @p der. Two keys named for
// it are no answer.
[[nodiscard]] std::expected<KeyId, KeyRefusal> keyNamedFor(const std::vector<CertificateData>& certificates,
                                                           const std::vector<std::uint8_t>& der)
{
    std::expected<KeyId, KeyRefusal> named = std::unexpected(KeyRefusal::NotFound);
    for (const auto& certificate : certificates) {
        if (certificate.derBytes != der || !LibreSCRS::Plugin::offersKey(certificate.pairing) || !certificate.key) {
            continue;
        }
        if (named && *named != *certificate.key) {
            return std::unexpected(KeyRefusal::Ambiguous);
        }
        named = *certificate.key;
    }
    return named;
}

// The key of @p selector, when @p certificates offer it and it can be judged
// without the others.
[[nodiscard]] std::optional<KeyId> keyToReadAlone(const std::vector<CertificateData>& certificates,
                                                  const KeySelector& selector)
{
    std::optional<KeyId> key;
    if (const auto* certId = std::get_if<CertId>(&selector)) {
        const auto asked = std::ranges::find(certificates, certId->hex, [](const CertificateData& certificate) {
            return sha256Hex(certificate.derBytes);
        });
        if (asked != certificates.end()) {
            if (const auto named = keyNamedFor(certificates, asked->derBytes)) {
                key = *named;
            }
        }
    } else {
        key = std::get<KeyId>(selector);
    }
    if (!key) {
        return std::nullopt;
    }
    // A dialog names the holder by the first certificate that offers the key,
    // whichever one the operation named. Without a name there it takes one from
    // another key under the same PIN, which only the listings give.
    const auto offering = std::ranges::find_if(certificates, [&](const CertificateData& certificate) {
        const auto named = keyNamedFor(certificates, certificate.derBytes);
        return named && *named == *key;
    });
    if (offering == certificates.end() || holderNameOf(*offering).empty()) {
        return std::nullopt;
    }
    return key;
}

// Whether @p use shows the key @p asked ready: nothing stands between the
// holder and the operation but the PIN. Every other state is judged on the
// listings, which carry what a step or a notice needs.
[[nodiscard]] bool showsReady(const KeyUse& use, const KeyId& asked)
{
    if (use.key.id != asked || use.key.activationPending) {
        return false;
    }
    switch (use.key.protection) {
    case KeyProtection::None:
        return true;
    case KeyProtection::Pin:
        return use.pin && use.key.pin == use.pin->id && use.pin->state == PinState::Operational &&
               use.pin->retriesLeft.has_value();
    case KeyProtection::Unknown:
        break;
    }
    return false;
}

} // namespace

std::shared_ptr<const CardView> resolveCardView(LibreSCRS::SmartCard::CardSession& session,
                                                const CandidateList& candidates, CardViewPurpose purpose,
                                                const LibreSCRS::CancelToken& token,
                                                const std::optional<KeySelector>& onlyKey)
{
    const CandidateList set = askedSet(candidates);

    // The order the lists are asked for: the first decides whether the plugin
    // has data.
    const bool forPins = purpose == CardViewPurpose::PinManagement;
    const std::array<CardList, 3> order = forPins ? std::array{CardList::Pins, CardList::Certificates, CardList::Keys}
                                                  : std::array{CardList::Certificates, CardList::Keys, CardList::Pins};
    const CardList primary = order.front();
    // A listing of certificates takes nothing from the PINs.
    const bool readsPins = purpose != CardViewPurpose::CertificateListing;

    std::vector<CardView::PluginView> views;
    std::shared_ptr<const CardPlugin> cardView;
    for (const auto& candidate : set) {
        // The first plugin with data is the card's view, and the last one read.
        if (cardView || token.isCancelled()) {
            break;
        }
        CardView::PluginView view;
        view.plugin = candidate;
        bool primaryHasData = false;
        for (const CardList list : order) {
            if (token.isCancelled()) {
                break;
            }
            if (!has(*candidate, capabilityFor(list))) {
                continue;
            }
            if (list == CardList::Pins && !readsPins) {
                continue;
            }
            if (list != primary && !primaryHasData) {
                break; // an empty plugin is passed over with the one call
            }
            bool empty = true;
            switch (list) {
            case CardList::Certificates:
                view.certificates =
                    guarded(*candidate, "readCertificates", [&] { return candidate->readCertificates(session); });
                // A certificate without a body is nothing to list: a plugin
                // that has only those has no certificates.
                empty = std::ranges::all_of(
                    view.certificates, [](const CertificateData& certificate) { return certificate.derBytes.empty(); });
                break;
            case CardList::Keys:
                view.keys = guarded(*candidate, "readKeys", [&] { return candidate->readKeys(session); });
                empty = view.keys.empty();
                break;
            case CardList::Pins:
                view.pins = guarded(*candidate, "getPINList", [&] { return candidate->getPINList(session); });
                empty = view.pins.empty();
                break;
            }
            if (list == primary) {
                primaryHasData = !empty;
                // An answer that does not show the key ready is dropped, and
                // the lists follow for the certificates read above: a second
                // read of those could raise a second window for the channel.
                const auto alone = onlyKey ? keyToReadAlone(view.certificates, *onlyKey) : std::nullopt;
                if (alone && !token.isCancelled()) {
                    auto use =
                        guarded(*candidate, "readKeyUse", [&] { return candidate->readKeyUse(session, *alone); });
                    if (use && showsReady(*use, *alone)) {
                        view.keys.push_back(std::move(use->key));
                        if (use->pin) {
                            view.pins.push_back(std::move(*use->pin));
                        }
                        break;
                    }
                }
            }
        }
        const bool hasData = !view.certificates.empty() || !view.keys.empty() || !view.pins.empty();
        if (hasData) {
            views.push_back(std::move(view));
        }
        if (primaryHasData) {
            cardView = candidate;
        }
    }

    // The one asked for an unblock the card's view has not judged: the next
    // plugin that manages PINs. A listing of certificates asks for no step.
    std::shared_ptr<const CardPlugin> supplementSource;
    if (cardView && purpose != CardViewPurpose::CertificateListing) {
        const auto after = std::ranges::find(set, cardView);
        const auto next = std::find_if(after == set.end() ? set.end() : std::next(after), set.end(),
                                       [](const auto& c) { return has(*c, CardCapabilities::PinManagement); });
        if (next != set.end()) {
            supplementSource = *next;
        }
    }

    const auto any = [&set](CardCapabilities capability) {
        return std::ranges::any_of(set, [&](const auto& candidate) { return has(*candidate, capability); });
    };
    auto resolved = std::make_shared<const CardView>(
        std::move(views), CardView::ReadFacts{.readsKeys = any(CardCapabilities::PKI),
                                              .managesPins = any(CardCapabilities::PinManagement),
                                              .supplementSource = std::move(supplementSource)});
    // The one line of the resolution, at debug priority: the facade's trace
    // level is the one it writes as debug (`<7>`), and it has no other.
    if (LibreSCRS::log::traceEnabled(LibreSCRS::log::TraceChannel::Sign)) {
        const char* what = forPins                                          ? "pin use"
                           : purpose == CardViewPurpose::CertificateListing ? "certificate listing"
                                                                            : "key use";
        std::string line = std::format("card-view: resolved for {};", what);
        for (const auto& read : resolved->readViews()) {
            line += std::format(" {}: certificates={} keys={} pins={};", read.pluginId, read.certificates, read.keys,
                                read.pins);
        }
        LibreSCRS::log::trace(LibreSCRS::log::TraceChannel::Sign, line);
    }
    return resolved;
}

CardView::CardView(std::vector<PluginView> views, ReadFacts facts) : CardView(std::move(views), std::move(facts), {}) {}

CardView::CardView(std::vector<PluginView> views, ReadFacts facts, Supplement supplement)
    : m_given(views), m_supplement(std::move(supplement)), m_views(std::move(views)), m_facts(std::move(facts))
{
    std::erase_if(m_views, [](const PluginView& view) {
        return !view.plugin || (view.certificates.empty() && view.keys.empty() && view.pins.empty());
    });
    for (auto& view : m_views) {
        m_readViews.push_back({view.plugin->pluginId(), view.certificates.size(), view.keys.size(), view.pins.size()});
    }
    for (auto& view : m_views) {

        // A certificate without a body is nothing a caller can name or use.
        const auto bodiless = std::erase_if(
            view.certificates, [](const CertificateData& certificate) { return certificate.derBytes.empty(); });
        if (bodiless != 0) {
            LibreSCRS::log::warnf("card-view: plugin {} listed {} certificate(s) without a body; left out",
                                  view.plugin->pluginId(), bodiless);
        }
        // A PIN nothing can name is not listed, and a key under it is
        // described as a key whose protection is not known: it is never used
        // on whatever the card happens to be verified for.
        const auto nameless =
            std::erase_if(view.pins, [](const PinStatusEntry& pin) { return !pinIdText(pin.id).has_value(); });
        if (nameless != 0) {
            LibreSCRS::log::warnf("card-view: plugin {} listed {} PIN(s) that have no name; left out",
                                  view.plugin->pluginId(), nameless);
        }
        for (auto& key : view.keys) {
            const bool named = key.pin.has_value() && pinIdText(*key.pin).has_value();
            if (key.protection == KeyProtection::Pin && !named) {
                key.protection = KeyProtection::Unknown;
            }
            if (key.protection != KeyProtection::Pin) {
                key.pin.reset();
            }
        }
    }
    // The card's view is the first plugin with data: a plugin before it was
    // passed over with its one empty list, and none after it is read.
    std::erase_if(m_views, [](const PluginView& view) {
        return view.certificates.empty() && view.keys.empty() && view.pins.empty();
    });
    if (m_views.size() > 1) {
        m_views.resize(1);
    }
    resolvePins();
    resolveKeys();
    resolveCertificates();
}

namespace {

// The one record @p list gives under @p id; none for none or two.
template <typename Record, typename Id>
[[nodiscard]] const Record* onlyOne(const std::optional<std::vector<Record>>& list, const Id& id)
{
    if (!list) {
        return nullptr;
    }
    const Record* found = nullptr;
    for (const auto& record : *list) {
        if (record.id == id) {
            if (found != nullptr) {
                return nullptr;
            }
            found = &record;
        }
    }
    return found;
}

// Whether the card's view has left the unblock of @p pin unjudged: the PIN
// is blocked, is no unblocking code, is offered no unblock, and how it is
// recovered is not known. The one rule for both whether the plugin after the
// view is asked and what is taken from it. Every other step the view offers
// or not is its judgement: a plugin that manages PINs carries out their
// change, and one that reads a pending activation carries it out.
[[nodiscard]] bool offersNoUnblock(const PinStatusEntry& pin)
{
    return pin.state == PinState::Blocked && pin.kind != LibreSCRS::Plugin::PinKind::Puk && !pin.unblockable &&
           pin.recovery == PinRecovery::Unknown;
}

} // namespace

void CardView::supplementPin(PinEntry& entry) const
{
    const PinStatusEntry* added = onlyOne(m_supplement.pins, entry.resolved->record.id);
    PinStatusEntry& pin = entry.resolved->record;
    if (added == nullptr || !agree(factsOf(pin), factsOf(*added))) {
        return; // a supplement that reads the PIN apart adds nothing
    }
    // The way to recover the PIN is taken only with the unblock that goes by
    // it. The view offers no unblock of its own here (offersNoUnblock), so none
    // runs on what another plugin knows.
    if (offersNoUnblock(pin) && added->unblockable && added->recovery != PinRecovery::Unknown) {
        pin.unblockable = true;
        pin.unblockedBy = added->unblockedBy;
        pin.unblockStyle = added->unblockStyle;
        pin.unblocksLeft = added->unblocksLeft;
        pin.recovery = added->recovery;
        if (!pin.blockedGuidance) {
            pin.blockedGuidance = added->blockedGuidance;
        }
        entry.resolved->unblockBy = m_facts.supplementSource;
    }
}

void CardView::resolvePins()
{
    if (m_views.empty()) {
        return;
    }
    const PluginView& view = m_views.front();
    // A plugin that manages no PINs decides for none; its PINs are listed as
    // it reads them.
    if (has(*view.plugin, CardCapabilities::PinManagement)) {
        for (const auto& record : view.pins) {
            if (m_pinTable.contains(record.id)) {
                continue;
            }
            PinEntry entry;
            entry.resolved = ResolvedPin{.record = record, .plugin = view.plugin, .unblockBy = {}};
            if (std::ranges::count(view.pins, record.id, &PinStatusEntry::id) > 1) {
                entry.refusal = PinRefusal::ListedTwice;
            } else if (m_supplement.pinIds.contains(record.id)) {
                supplementPin(entry);
            }
            m_pinTable.emplace(record.id, std::move(entry));
        }
    }

    // A PIN no mutation can reach is listed with none offered: the list
    // and the mutation give the one verdict.
    const auto offeringNothing = [](PinStatusEntry record) {
        record.canChange = false;
        record.activatable = false;
        record.unblockable = false;
        record.unblockedBy.reset();
        record.unblockStyle = LibreSCRS::Plugin::UnblockStyle::Unknown;
        return record;
    };
    for (const auto& listed : view.pins) {
        const auto found = m_pinTable.find(listed.id);
        if (found == m_pinTable.end()) {
            m_pins.push_back(listed);
        } else if (found->second.refusal == PinRefusal::ListedTwice) {
            // Two records under one name, of which a mutation could not tell
            // which it changes.
            m_pins.push_back(offeringNothing(listed));
        } else {
            m_pins.push_back(found->second.resolved->record);
        }
    }
}

void CardView::resolveKeys()
{
    if (m_views.empty()) {
        return;
    }
    const PluginView& view = m_views.front();
    for (const auto& record : view.keys) {
        if (m_keyTable.contains(record.id)) {
            continue;
        }
        KeyEntry entry;
        entry.record = record;
        // One plugin describing two keys under one identity describes neither.
        entry.agreed = std::ranges::count(view.keys, record.id, &KeyData::id) == 1;
        // An operation with the key needs a plugin that reads keys, and for a
        // key under a PIN one that also presents PINs.
        const bool able =
            has(*view.plugin, CardCapabilities::PKI) &&
            (record.protection == KeyProtection::None ||
             (record.protection == KeyProtection::Pin && has(*view.plugin, CardCapabilities::PinManagement)));
        if (able) {
            entry.plugin = view.plugin;
        }
        m_keyTable.emplace(record.id, std::move(entry));
    }
}

void CardView::resolveCertificates()
{
    // The list: the certificates of the first plugin that lists any, and the
    // keys of that plugin.
    const auto listView =
        std::ranges::find_if(m_views, [](const PluginView& view) { return !view.certificates.empty(); });
    const auto keyView = listView != m_views.end()
                             ? listView
                             : std::ranges::find_if(m_views, [](const PluginView& view) { return !view.keys.empty(); });

    std::set<KeyId> offered;
    if (listView != m_views.end()) {
        m_certificateListView = static_cast<std::size_t>(listView - m_views.begin());
        for (const auto& certificate : listView->certificates) {
            CertEntry entry;
            entry.certId = sha256Hex(certificate.derBytes);
            entry.listIndex = m_certificates.size();

            const auto key = keyNamedFor(listView->certificates, certificate.derBytes);
            const auto described = key ? m_keyTable.find(*key) : m_keyTable.end();
            if (!key) {
                entry.key = std::unexpected(key.error());
            } else if (described == m_keyTable.end()) {
                entry.key = std::unexpected(KeyRefusal::NotFound);
            } else if (!described->second.agreed) {
                entry.key = std::unexpected(KeyRefusal::Ambiguous);
            } else if (!described->second.plugin) {
                entry.key = std::unexpected(KeyRefusal::NotFound);
            } else {
                entry.key = *key;
                offered.insert(*key);
            }

            ListedCertificate listed;
            listed.certificate = certificate;
            if (entry.key) {
                listed.key = described->second.record;
            }
            m_certificates.push_back(std::move(listed));
            m_certTable.push_back(std::move(entry));
        }
    }
    if (keyView != m_views.end()) {
        for (const auto& key : keyView->keys) {
            const auto described = m_keyTable.find(key.id);
            ListedKey listed{.record = described != m_keyTable.end() ? described->second.record : key,
                             .offered = offered.contains(key.id),
                             .plugin = nullptr};
            if (described != m_keyTable.end() && described->second.agreed) {
                listed.plugin = described->second.plugin;
            }
            m_keys.push_back(std::move(listed));
        }
    }
}

std::expected<ResolvedKey, KeyRefusal> CardView::resolved(const CertEntry& entry) const
{
    if (!entry.key) {
        return std::unexpected(entry.key.error());
    }
    const KeyEntry& key = m_keyTable.at(*entry.key);
    ResolvedKey out;
    out.record = key.record;
    out.plugin = key.plugin;
    out.certificate = m_certificates[entry.listIndex].certificate;
    out.cardCertificates = m_views[*m_certificateListView].certificates;
    return out;
}

std::expected<ResolvedKey, KeyRefusal> CardView::resolveByCert(std::string_view certId) const
{
    // A certificate listed more than once is found through the entry that
    // gives it a key, and failing that through the one that says why not.
    const CertEntry* refused = nullptr;
    for (const auto& entry : m_certTable) {
        if (entry.certId != certId) {
            continue;
        }
        if (entry.key) {
            return resolved(entry);
        }
        if (refused == nullptr) {
            refused = &entry;
        }
    }
    return std::unexpected(refused != nullptr ? refused->key.error() : KeyRefusal::NotFound);
}

std::expected<ResolvedKey, KeyRefusal> CardView::resolveByKey(const KeyId& key) const
{
    for (const auto& entry : m_certTable) {
        if (entry.key && *entry.key == key) {
            return resolved(entry);
        }
    }
    return std::unexpected(KeyRefusal::NotFound);
}

std::expected<ResolvedPin, PinRefusal> CardView::pin(const PinId& pin) const
{
    const auto found = m_pinTable.find(pin);
    if (found == m_pinTable.end()) {
        return std::unexpected(PinRefusal::NotFound);
    }
    if (found->second.refusal) {
        return std::unexpected(*found->second.refusal);
    }
    return *found->second.resolved;
}

std::optional<KeyData> CardView::describedKey(const KeyId& key) const
{
    const auto found = m_keyTable.find(key);
    if (found == m_keyTable.end()) {
        return std::nullopt;
    }
    return found->second.record;
}

std::shared_ptr<const CardView> CardView::supplementFor(const PinId& pin, LibreSCRS::SmartCard::CardSession& session,
                                                        const LibreSCRS::CancelToken& token) const
{
    const auto& source = m_facts.supplementSource;
    if (!source || token.isCancelled() || m_supplement.pinIds.contains(pin)) {
        return nullptr;
    }
    const auto found = m_pinTable.find(pin);
    if (found == m_pinTable.end() || found->second.refusal || !offersNoUnblock(found->second.resolved->record)) {
        return nullptr;
    }
    Supplement next = m_supplement;
    if (!next.pins) {
        next.pins = guarded(*source, "getPINList", [&] { return source->getPINList(session); });
    }
    next.pinIds.insert(pin);
    if (LibreSCRS::log::traceEnabled(LibreSCRS::log::TraceChannel::Sign)) {
        LibreSCRS::log::trace(LibreSCRS::log::TraceChannel::Sign, std::format("card-view: {} supplements {} PIN(s)",
                                                                              source->pluginId(), next.pinIds.size()));
    }
    return std::shared_ptr<const CardView>(new CardView(m_given, m_facts, std::move(next)));
}

namespace {

// @p view with what its supplement source offers for @p pins.
std::shared_ptr<const CardView> supplemented(std::shared_ptr<const CardView> view, const std::vector<PinId>& pins,
                                             LibreSCRS::SmartCard::CardSession& session,
                                             const LibreSCRS::CancelToken& token)
{
    for (const auto& pin : pins) {
        if (auto next = view->supplementFor(pin, session, token)) {
            view = std::move(next);
        }
    }
    return view;
}

} // namespace

std::shared_ptr<const CardView> withSupplements(std::shared_ptr<const CardView> view,
                                                LibreSCRS::SmartCard::CardSession& session,
                                                const LibreSCRS::CancelToken& token)
{
    if (!view) {
        return view;
    }
    std::vector<PinId> pins;
    for (const auto& pin : view->pins()) {
        pins.push_back(pin.id);
    }
    return supplemented(std::move(view), pins, session, token);
}

std::shared_ptr<const CardView> withSupplements(std::shared_ptr<const CardView> view,
                                                LibreSCRS::SmartCard::CardSession& session,
                                                const LibreSCRS::CancelToken& token, const KeyId& onlyKey)
{
    if (!view) {
        return view;
    }
    std::vector<PinId> pins;
    if (const auto key = view->describedKey(onlyKey); key && key->pin) {
        pins.push_back(*key->pin);
    }
    return supplemented(std::move(view), pins, session, token);
}

std::shared_ptr<const CardView> withSupplements(std::shared_ptr<const CardView> view,
                                                LibreSCRS::SmartCard::CardSession& session,
                                                const LibreSCRS::CancelToken& token, const PinId& onlyPin)
{
    if (!view) {
        return view;
    }
    return supplemented(std::move(view), {onlyPin}, session, token);
}

} // namespace LibreSCRS::Agent::Operations
