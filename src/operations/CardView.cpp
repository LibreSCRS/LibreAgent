// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "operations/CardView.h"

#include "util/Sha256Hex.h"

#include <LibreSCRS/Agent/value/PinIdText.h>
#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Logging.h>

#include <algorithm>
#include <array>
#include <exception>
#include <format>
#include <set>
#include <tuple>
#include <utility>

namespace LibreSCRS::Agent::Operations {

using LibreSCRS::Plugin::CardCapabilities;
using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CertificateData;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::KeyProtection;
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

// What two plugins can contradict each other about. Everything else a record
// carries is taken whole from the plugin that decides and is never compared.
struct Facts
{
    // A certificate: the key it is offered with, none when it offers no key.
    std::optional<std::optional<KeyId>> pairedKey;
    // A key: how it is protected, and under which PIN.
    KeyProtection protection = KeyProtection::Unknown;
    std::optional<PinId> keyPin;
    // A PIN: its state and the way it is recovered.
    PinState state = PinState::Unknown;
    PinRecovery recovery = PinRecovery::Unknown;
};

[[nodiscard]] Facts factsOf(const std::optional<KeyId>& pairedKey)
{
    Facts facts;
    facts.pairedKey = pairedKey;
    return facts;
}

[[nodiscard]] Facts factsOf(const KeyData& key)
{
    Facts facts;
    facts.protection = key.protection;
    if (key.protection == KeyProtection::Pin) {
        facts.keyPin = key.pin;
    }
    return facts;
}

[[nodiscard]] Facts factsOf(const PinStatusEntry& pin)
{
    Facts facts;
    facts.state = pin.state;
    facts.recovery = pin.recovery;
    return facts;
}

// The whole table of agreement. What a plugin did not read (Unknown) never
// contradicts what another did; two different readings do. Which key a
// certificate is offered with is an identity: any difference contradicts,
// "no key" against a key included. How the pairing was established (proven or
// declared by the card) is not compared -- only which key it names.
[[nodiscard]] bool agree(const Facts& a, const Facts& b)
{
    if (a.pairedKey && b.pairedKey && *a.pairedKey != *b.pairedKey) {
        return false;
    }
    if (a.protection != KeyProtection::Unknown && b.protection != KeyProtection::Unknown) {
        if (a.protection != b.protection || a.keyPin != b.keyPin) {
            return false;
        }
    }
    if (a.state != PinState::Unknown && b.state != PinState::Unknown && a.state != b.state) {
        return false;
    }
    if (a.recovery != PinRecovery::Unknown && b.recovery != PinRecovery::Unknown && a.recovery != b.recovery) {
        return false;
    }
    return true;
}

[[nodiscard]] bool allAgree(const std::vector<Facts>& facts)
{
    for (std::size_t i = 0; i < facts.size(); ++i) {
        for (std::size_t j = i + 1; j < facts.size(); ++j) {
            if (!agree(facts[i], facts[j])) {
                return false;
            }
        }
    }
    return true;
}

// --- rank -----------------------------------------------------------------------

// What a plugin knows about one PIN or one key, most telling first.
using Knowledge = std::array<bool, 2>;

// The one that knows most decides; among equals, the first in priority order.
// @p known is in priority order and not empty.
[[nodiscard]] std::size_t deciding(const std::vector<Knowledge>& known)
{
    std::size_t best = 0;
    for (std::size_t i = 1; i < known.size(); ++i) {
        if (known[i] > known[best]) {
            best = i;
        }
    }
    return best;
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
        out.msgFallback = "the plugins of the present card do not agree about this certificate's key";
    } else {
        out.status = SignOutcome::Status::KeyNotFound;
        out.msgFallback = "certId did not resolve to a key on the present card";
    }
    return out;
}

namespace {

// The plugins that are asked anything at all. Narrowed first: a plugin that
// handles neither a key nor a PIN takes no part in a read, the question about
// a channel included.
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

// The decision before any list is read: the session carries secure messaging,
// or a plugin of @p set says the card asks for a channel.
[[nodiscard]] bool startsUnderSecureMessagingOver(LibreSCRS::SmartCard::CardSession& session, const CandidateList& set)
{
    bool underSecureMessaging = session.carriesSecureMessaging();
    for (const auto& candidate : set) {
        try {
            if (candidate->preReadAuth(session) != LibreSCRS::Auth::PreReadAuthMethod::None) {
                underSecureMessaging = true;
            }
        } catch (...) {
            // A plugin that cannot say is taken to ask for a channel.
            underSecureMessaging = true;
        }
    }
    return underSecureMessaging;
}

} // namespace

bool startsUnderSecureMessaging(LibreSCRS::SmartCard::CardSession& session, const CandidateList& candidates)
{
    return startsUnderSecureMessagingOver(session, askedSet(candidates));
}

std::shared_ptr<const CardPlugin> candidateNamed(const CandidateList& candidates, std::string_view pluginId)
{
    if (pluginId.empty()) {
        return nullptr;
    }
    const auto found = std::ranges::find_if(
        candidates, [pluginId](const auto& candidate) { return candidate && candidate->pluginId() == pluginId; });
    return found != candidates.end() ? *found : nullptr;
}

bool walkCardPlugins(LibreSCRS::SmartCard::CardSession& session, const CandidateList& candidates,
                     CardCapabilities primary, const LibreSCRS::CancelToken& token, const PluginVisitor& visit)
{
    const CandidateList set = askedSet(candidates);
    bool underSecureMessaging = startsUnderSecureMessagingOver(session, set);
    for (const auto& candidate : set) {
        if (token.isCancelled()) {
            break;
        }
        if (underSecureMessaging && !has(*candidate, primary)) {
            continue; // nothing this plugin could be asked: not a single call
        }
        const PluginVisit visited = visit(candidate, underSecureMessaging);
        // Asked after every visit, and kept: a channel that failed is gone
        // from the session by the next call, and the card still expects
        // secure messaging.
        underSecureMessaging = underSecureMessaging || session.carriesSecureMessaging();
        if (visited.done || (underSecureMessaging && visited.primaryHasData)) {
            break; // the first plugin with data is the only one touched
        }
    }
    return underSecureMessaging;
}

std::shared_ptr<const CardView> resolveCardView(LibreSCRS::SmartCard::CardSession& session,
                                                const CandidateList& candidates, CardViewPurpose purpose,
                                                const LibreSCRS::CancelToken& token)
{
    const CandidateList set = askedSet(candidates);

    // The order the lists are asked for, and what a read under secure
    // messaging is limited to: the first of `order` decides whether the plugin
    // has data, `alsoUnderSecureMessaging` is read of the plugin that has.
    const bool forPins = purpose == CardViewPurpose::PinManagement;
    const std::array<CardList, 3> order = forPins ? std::array{CardList::Pins, CardList::Certificates, CardList::Keys}
                                                  : std::array{CardList::Certificates, CardList::Keys, CardList::Pins};
    const CardList primary = order.front();
    const CardList alsoUnderSecureMessaging = CardList::Keys;
    // A listing of certificates takes nothing from the PINs; they count only
    // where a second plugin may read them differently. With one plugin there
    // is no reading to agree with and no rank to win, so they are not read.
    const bool readsPins = purpose != CardViewPurpose::CertificateListing || set.size() > 1;

    std::vector<CardView::PluginView> views;
    const auto readOne = [&](const std::shared_ptr<const CardPlugin>& candidate, bool& underSecureMessaging) {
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
            if (underSecureMessaging) {
                if (list != primary && list != alsoUnderSecureMessaging) {
                    continue;
                }
                if (list != primary && !primaryHasData) {
                    break; // an empty plugin is passed over with the one call
                }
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
            // After every call, as the walk asks after every visit: a list
            // after this one is read under the rules a channel raised here.
            underSecureMessaging = underSecureMessaging || session.carriesSecureMessaging();
            if (list == primary) {
                primaryHasData = !empty;
            }
        }
        const bool hasData = !view.certificates.empty() || !view.keys.empty() || !view.pins.empty();
        if (hasData) {
            views.push_back(std::move(view));
        }
        return PluginVisit{.primaryHasData = primaryHasData};
    };
    const bool underSecureMessaging = walkCardPlugins(session, candidates, capabilityFor(primary), token, readOne);

    const auto any = [&set](CardCapabilities capability) {
        return std::ranges::any_of(set, [&](const auto& candidate) { return has(*candidate, capability); });
    };
    auto resolved = std::make_shared<const CardView>(
        std::move(views), CardView::ReadFacts{.underSecureMessagingRules = underSecureMessaging,
                                              .readsKeys = any(CardCapabilities::PKI),
                                              .managesPins = any(CardCapabilities::PinManagement)});
    // The one line of the resolution, at debug priority: the facade's trace
    // level is the one it writes as debug (`<7>`), and it has no other.
    if (LibreSCRS::log::traceEnabled(LibreSCRS::log::TraceChannel::Sign)) {
        const char* what = forPins                                          ? "pin use"
                           : purpose == CardViewPurpose::CertificateListing ? "certificate listing"
                                                                            : "key use";
        std::string line = std::format("card-view: resolved for {} under {} rules;", what,
                                       underSecureMessaging ? "secure-messaging" : "plain");
        for (const auto& read : resolved->readViews()) {
            line += std::format(" {}: certificates={} keys={} pins={};", read.pluginId, read.certificates, read.keys,
                                read.pins);
        }
        LibreSCRS::log::trace(LibreSCRS::log::TraceChannel::Sign, line);
    }
    return resolved;
}

CardView::CardView(std::vector<PluginView> views, ReadFacts facts) : m_views(std::move(views)), m_facts(facts)
{
    std::erase_if(m_views, [](const PluginView& view) {
        return !view.plugin || (view.certificates.empty() && view.keys.empty() && view.pins.empty());
    });
    for (auto& view : m_views) {
        m_readViews.push_back({view.plugin->pluginId(), view.certificates.size(), view.keys.size(), view.pins.size()});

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
    resolvePins();
    resolveKeys();
    resolveCertificates();
}

void CardView::resolvePins()
{
    std::set<PinId> ids;
    for (const auto& view : m_views) {
        for (const auto& pin : view.pins) {
            ids.insert(pin.id);
        }
    }
    for (const auto& id : ids) {
        // One record per plugin that lists the PIN, in priority order.
        std::vector<std::pair<const PluginView*, const PinStatusEntry*>> listedBy;
        bool twice = false;
        for (const auto& view : m_views) {
            const auto first = std::ranges::find(view.pins, id, &PinStatusEntry::id);
            if (first == view.pins.end()) {
                continue;
            }
            twice = twice || std::ranges::count(view.pins, id, &PinStatusEntry::id) > 1;
            if (has(*view.plugin, CardCapabilities::PinManagement)) {
                listedBy.emplace_back(&view, &*first);
            }
        }
        if (listedBy.empty()) {
            continue;
        }
        std::vector<Facts> facts;
        std::vector<Knowledge> known;
        for (const auto& [view, record] : listedBy) {
            facts.push_back(factsOf(*record));
            known.push_back({record->state != PinState::Unknown, record->recovery != PinRecovery::Unknown});
        }
        const auto& [view, record] = listedBy[deciding(known)];
        PinEntry entry;
        entry.resolved = ResolvedPin{*record, view->plugin};
        if (twice) {
            entry.refusal = PinRefusal::ListedTwice;
        } else if (!allAgree(facts)) {
            entry.refusal = PinRefusal::Disagreed;
        }
        m_pinTable.emplace(id, std::move(entry));
    }

    // The list: the PINs of the first plugin that lists any.
    const auto listView = std::ranges::find_if(m_views, [](const PluginView& view) { return !view.pins.empty(); });
    if (listView == m_views.end()) {
        return;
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
    for (const auto& listed : listView->pins) {
        const auto found = m_pinTable.find(listed.id);
        if (found == m_pinTable.end()) {
            m_pins.push_back(listed);
            continue;
        }
        const auto& refusal = found->second.refusal;
        if (refusal == PinRefusal::ListedTwice) {
            // As listed, whichever plugin lists it twice: two records under
            // one name, of which a mutation could not tell which it changes.
            m_pins.push_back(offeringNothing(listed));
        } else if (refusal == PinRefusal::Disagreed) {
            // Nothing is chosen between two readings.
            m_pins.push_back(offeringNothing(found->second.resolved->record));
        } else {
            m_pins.push_back(found->second.resolved->record);
        }
    }
}

void CardView::resolveKeys()
{
    std::set<KeyId> ids;
    for (const auto& view : m_views) {
        for (const auto& key : view.keys) {
            ids.insert(key.id);
        }
    }
    for (const auto& id : ids) {
        struct Described
        {
            std::size_t view;
            const KeyData* record;
        };
        std::vector<Described> describedBy;
        bool agreed = true;
        bool pending = false;
        for (std::size_t v = 0; v < m_views.size(); ++v) {
            const auto& keys = m_views[v].keys;
            const auto first = std::ranges::find(keys, id, &KeyData::id);
            if (first == keys.end()) {
                continue;
            }
            // One plugin describing two keys under one identity describes neither.
            agreed = agreed && std::ranges::count(keys, id, &KeyData::id) == 1;
            pending = pending || first->activationPending;
            describedBy.push_back({v, &*first});
        }
        std::vector<Facts> facts;
        for (const auto& described : describedBy) {
            facts.push_back(factsOf(*described.record));
            // A key under a PIN the plugins read differently is as undecided
            // as the PIN.
            if (described.record->protection == KeyProtection::Pin) {
                const auto pin = m_pinTable.find(*described.record->pin);
                agreed = agreed && (pin == m_pinTable.end() || pin->second.refusal != PinRefusal::Disagreed);
            }
        }
        agreed = agreed && allAgree(facts);

        // The plugins that may run an operation with the key: one that reads
        // keys, and for a key under a PIN one that also presents PINs.
        std::vector<Described> able;
        std::vector<Knowledge> known;
        for (const auto& described : describedBy) {
            const KeyData& record = *described.record;
            const CardPlugin& plugin = *m_views[described.view].plugin;
            if (!has(plugin, CardCapabilities::PKI)) {
                continue;
            }
            bool decidesThePin = false;
            if (record.protection == KeyProtection::Pin) {
                if (!has(plugin, CardCapabilities::PinManagement)) {
                    continue;
                }
                const auto pin = m_pinTable.find(*record.pin);
                decidesThePin =
                    pin != m_pinTable.end() && pin->second.resolved->plugin == m_views[described.view].plugin;
            } else if (record.protection != KeyProtection::None) {
                continue;
            }
            able.push_back(described);
            known.push_back(
                {decidesThePin || record.protection == KeyProtection::None, pending && record.activationPending});
        }

        KeyEntry entry;
        entry.agreed = agreed;
        const Described& from = able.empty() ? describedBy.front() : able[deciding(known)];
        entry.record = *from.record;
        entry.record.activationPending = pending;
        if (!able.empty()) {
            entry.plugin = m_views[from.view].plugin;
        }
        m_keyTable.emplace(id, std::move(entry));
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

            // The verdict of every plugin that lists this certificate.
            std::vector<Facts> verdicts;
            bool twoKeysInOnePlugin = false;
            for (const auto& view : m_views) {
                std::optional<std::optional<KeyId>> verdict;
                for (const auto& other : view.certificates) {
                    if (other.derBytes != certificate.derBytes) {
                        continue;
                    }
                    const std::optional<KeyId> names =
                        LibreSCRS::Plugin::offersKey(other.pairing) ? other.key : std::nullopt;
                    if (!verdict || !verdict->has_value()) {
                        verdict = names;
                    } else if (names && *names != **verdict) {
                        twoKeysInOnePlugin = true;
                    }
                }
                if (verdict) {
                    verdicts.push_back(factsOf(*verdict));
                }
            }
            const std::optional<KeyId>& named = *verdicts.front().pairedKey;
            const bool sameKeyEverywhere = !twoKeysInOnePlugin && allAgree(verdicts);
            // What the first plugin's verdict is, is not what decides: with
            // two verdicts there is none.
            std::optional<KeyId> key = sameKeyEverywhere ? named : std::nullopt;
            const auto described = key ? m_keyTable.find(*key) : m_keyTable.end();
            if (!sameKeyEverywhere) {
                entry.key = std::unexpected(KeyRefusal::Ambiguous);
            } else if (!key || described == m_keyTable.end()) {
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

} // namespace LibreSCRS::Agent::Operations
