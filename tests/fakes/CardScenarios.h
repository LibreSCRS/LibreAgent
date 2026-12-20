// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
// The one table of card states the flow suites read.
//
// Each function returns a scripted card in the state its name says, with the
// plugin (or plugins) that read it and a session with no reader behind it. A
// suite takes the state from here and asserts on the card's call log and
// counters; it does not build a card of its own, so two suites that speak of
// "a blocked PIN the holder can reset" mean the same card.
//
// Every value below is made up. None was ever a PIN of a real card.

#include "ScriptedCardPlugin.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <memory>
#include <optional>
#include <ostream>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace LibreSCRS::Agent::Operations::CardScenarios {

inline constexpr std::string_view kPinValue = "246810";      // the PIN of the key
inline constexpr std::string_view kOtherPinValue = "135791"; // the second PIN, where a card has two
inline constexpr std::string_view kTransportValue = "11223"; // the value a transport PIN is issued with
inline constexpr std::string_view kNewPinValue = "8642097";  // what the holder sets
inline constexpr std::string_view kPukValue = "13572468";    // the unblocking code
inline constexpr std::string_view kWrongValue = "999999";    // fits every length rule, matches nothing

struct CardScenario
{
    std::shared_ptr<ScriptedCard> card;
    // In the order a registry would hand them out: the first has priority.
    std::vector<std::shared_ptr<ScriptedCardPlugin>> plugins;
    std::shared_ptr<LibreSCRS::SmartCard::CardSession> session;

    // The key, its PIN, the code that unblocks that PIN and the key's
    // certificate. `other*` name the second of a kind where the state has one.
    LibreSCRS::Plugin::KeyId key{};
    LibreSCRS::Plugin::KeyId otherKey{};
    LibreSCRS::Plugin::PinId pin{};
    LibreSCRS::Plugin::PinId otherPin{};
    LibreSCRS::Plugin::PinId puk{};
    std::vector<std::uint8_t> certificate;
    std::vector<std::uint8_t> otherCertificate;

    [[nodiscard]] ScriptedCardPlugin& plugin(std::size_t index = 0) const
    {
        return *plugins.at(index);
    }
    [[nodiscard]] std::vector<std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>> candidates() const
    {
        return {plugins.begin(), plugins.end()};
    }
    // The record as the plugin publishes it now. Reads the card: the call is
    // in the log.
    [[nodiscard]] std::optional<LibreSCRS::Plugin::PinStatusEntry> publishedPin(const LibreSCRS::Plugin::PinId& id,
                                                                                std::size_t index = 0) const
    {
        for (auto& entry : plugin(index).getPINList(*session)) {
            if (entry.id == id) {
                return std::move(entry);
            }
        }
        return std::nullopt;
    }
    [[nodiscard]] std::optional<LibreSCRS::Plugin::KeyData> publishedKey(const LibreSCRS::Plugin::KeyId& id,
                                                                         std::size_t index = 0) const
    {
        for (auto& record : plugin(index).readKeys(*session)) {
            if (record.id == id) {
                return std::move(record);
            }
        }
        return std::nullopt;
    }
};

// DigestInfo of a SHA-256 digest: what a caller hands to the RSA mechanism
// that signs a block it built itself.
[[nodiscard]] inline std::vector<std::uint8_t> sha256DigestInfo(std::span<const std::uint8_t> digest)
{
    static constexpr std::uint8_t kPrefix[] = {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                               0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
    // Sized once: growing a 19-byte vector by insert draws a false overflow
    // warning from GCC 16.
    std::vector<std::uint8_t> out(std::size(kPrefix) + digest.size());
    std::ranges::copy(kPrefix, out.begin());
    std::ranges::copy(digest, out.begin() + static_cast<std::ptrdiff_t>(std::size(kPrefix)));
    return out;
}

namespace Detail {

using LibreSCRS::Plugin::CardCapabilities;
using LibreSCRS::Plugin::CertificateData;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::Pairing;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::Plugin::UnblockStyle;

inline const PinId kKeyPin{0x81, PinScope::Application, {}};
inline const PinId kUnblockingCode{0x02, PinScope::Global, {}};
inline const PinId kUserPin{0x01, PinScope::Global, {}};
inline const PinId kPinInFirstDirectory{0x81, PinScope::Df, {0x50, 0x16}};
inline const PinId kPinInSecondDirectory{0x81, PinScope::Df, {0x50, 0x17}};

inline LibreSCRS::LocalizedText guidance(std::string key, std::string text)
{
    return LibreSCRS::LocalizedText{std::move(key), std::move(text)};
}

inline ScriptedCard::Pin makePin(PinId id, std::string label, PinKind kind, std::string_view value,
                                 std::size_t minLength, std::size_t maxLength)
{
    ScriptedCard::Pin pin;
    pin.declared.id = std::move(id);
    pin.declared.label = std::move(label);
    pin.declared.kind = kind;
    pin.declared.minLength = minLength;
    pin.declared.maxLength = maxLength;
    pin.value = LibreSCRS::Secure::String{value};
    return pin;
}

// A PIN the holder can change and reset with the unblocking code.
inline ScriptedCard::Pin makeKeyPin(PinId id, std::string_view value = kPinValue)
{
    ScriptedCard::Pin pin = makePin(std::move(id), "Signature PIN", PinKind::SignPin, value, 6, 8);
    pin.declared.canChange = true;
    pin.declared.unblockable = true;
    pin.declared.unblockedBy = kUnblockingCode;
    pin.declared.unblockStyle = UnblockStyle::ResetOnly;
    pin.declared.recovery = PinRecovery::HolderViaPuk;
    return pin;
}

inline ScriptedCard::Pin makeUnblockingCode()
{
    ScriptedCard::Pin code = makePin(kUnblockingCode, "Unblocking code", PinKind::Puk, kPukValue, 8, 8);
    code.declared.usesMax = 5;
    code.usesLeft = 5;
    return code;
}

// A key that signs under `pin`, and the certificate the card proves it with.
inline LibreSCRS::Plugin::KeyId addSigningKey(ScriptedCard& card, const TestKey& material, const std::string& label,
                                              std::vector<std::uint8_t> cardId, const PinId& pin,
                                              std::vector<std::uint8_t>* certificate = nullptr)
{
    ScriptedCard::Key key = ScriptedCard::describeKey(material, label, std::move(cardId));
    key.record.protection = KeyProtection::Pin;
    key.record.pin = pin;
    key.record.canSign = true;
    if (material.algorithm == TestKeyAlgorithm::Rsa2048) {
        key.record.canSignPss = true;
        key.record.canDecipher = true;
    } else {
        key.record.canDerive = true;
    }
    const KeyId id = key.record.id;
    card.keys.push_back(std::move(key));

    CertificateData cert;
    cert.label = label + " certificate";
    cert.derBytes = certificateOver(material, label);
    cert.pairing = Pairing::Proven;
    cert.key = id;
    if (certificate != nullptr) {
        *certificate = cert.derBytes;
    }
    card.certificates.push_back(std::move(cert));
    return id;
}

inline ScriptedCardPlugin& addPlugin(CardScenario& s, std::string id)
{
    s.plugins.push_back(std::make_shared<ScriptedCardPlugin>(std::move(id), s.card));
    return *s.plugins.back();
}

// One key under one PIN the holder can change and reset, read by one plugin
// that has both capabilities. Every state below starts from this card.
inline CardScenario signingCard(TestKeyAlgorithm algorithm = TestKeyAlgorithm::EcP256, const PinId& pinId = kKeyPin)
{
    CardScenario s;
    s.card = std::make_shared<ScriptedCard>();
    s.session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("scripted reader");
    s.pin = pinId;
    s.puk = kUnblockingCode;
    s.card->pins.push_back(makeKeyPin(pinId));
    s.card->pins.push_back(makeUnblockingCode());
    s.key = addSigningKey(*s.card, testKey(algorithm, 0), "Signature key", {0x01}, pinId, &s.certificate);
    addPlugin(s, "scripted-first");
    return s;
}

inline CardScenario twoPluginCard()
{
    CardScenario s = signingCard();
    addPlugin(s, "scripted-second");
    return s;
}

inline void block(CardScenario& s, const PinId& pin)
{
    s.card->pin(pin).retriesLeft = 0;
}

inline void putInTransport(CardScenario& s, bool activatable)
{
    ScriptedCard::Pin& pin = s.card->pin(s.pin);
    pin.lifecycle = PinState::Transport;
    pin.value = LibreSCRS::Secure::String{kTransportValue};
    pin.declared.activatable = activatable;
    pin.declared.canChange = activatable;
}

inline void keyWaitsForActivation(CardScenario& s, bool activatable)
{
    KeyData& key = s.card->key(s.key).record;
    key.activationPending = true;
    key.activatable = activatable;
    if (!activatable) {
        key.activationGuidance =
            guidance("scripted.key.activation", "The key has to be activated where the card was issued.");
    }
}

inline void recoveryOnlyElsewhere(CardScenario& s, PinRecovery recovery)
{
    PinStatusEntry& pin = s.card->pin(s.pin).declared;
    pin.unblockable = false;
    pin.unblockedBy.reset();
    pin.unblockStyle = UnblockStyle::Unknown;
    pin.recovery = recovery;
    if (recovery != PinRecovery::Unknown) {
        pin.blockedGuidance = guidance("scripted.pin.blocked", "Contact the issuer of the card.");
    }
}

// A plugin that reads no state from the card: what it has not read is
// Unknown, never another state.
inline void readsNoState(ScriptedCardPlugin& plugin)
{
    plugin.script.pinView = [](PinStatusEntry& pin) {
        pin.state = PinState::Unknown;
        pin.retriesLeft.reset();
        pin.usesLeft.reset();
        pin.unblocksLeft.reset();
        pin.activatable = false;
        return true;
    };
    plugin.script.keyView = [](KeyData& key) {
        key.activationPending = false;
        return true;
    };
}

// A plugin that reads the state but has no source for how a PIN is
// recovered, offers no step on a transport PIN and cannot tell whether a key
// can be activated.
inline void knowsNoRecovery(ScriptedCardPlugin& plugin)
{
    plugin.script.pinView = [](PinStatusEntry& pin) {
        pin.recovery = PinRecovery::Unknown;
        pin.unblockable = false;
        pin.unblockedBy.reset();
        pin.unblockStyle = UnblockStyle::Unknown;
        pin.usesLeft.reset();
        pin.unblocksLeft.reset();
        if (pin.state == PinState::Transport) {
            pin.canChange = false;
            pin.activatable = false;
        }
        return true;
    };
    plugin.script.keyView = [](KeyData& key) {
        key.activatable = false;
        return true;
    };
}

inline void listsNothing(ScriptedCardPlugin& plugin)
{
    plugin.script.pinView = [](PinStatusEntry&) { return false; };
    plugin.script.keyView = [](KeyData&) { return false; };
    plugin.script.certificateView = [](CertificateData&) { return false; };
}

// A second key with its own certificate, under `pin`.
inline void addSecondKey(CardScenario& s, std::vector<std::uint8_t> cardId, const PinId& pin)
{
    s.otherKey = addSigningKey(*s.card, testKey(TestKeyAlgorithm::EcP256, 1), "Authentication key", std::move(cardId),
                               pin, &s.otherCertificate);
}

inline CardScenario firstReadRaisesChannel(ChannelOnCertificateRead channel, bool announced)
{
    CardScenario s = twoPluginCard();
    s.plugin(0).script.channel = channel;
    s.plugin(0).script.preReadAuth =
        announced ? LibreSCRS::Auth::PreReadAuthMethod::Can : LibreSCRS::Auth::PreReadAuthMethod::None;
    return s;
}

} // namespace Detail

// --- one plugin: the PIN is usable --------------------------------------------

inline CardScenario operationalPinActiveKey()
{
    return Detail::signingCard();
}

inline CardScenario operationalPinActiveRsaKey()
{
    return Detail::signingCard(TestKeyAlgorithm::Rsa2048);
}

inline CardScenario operationalPinOnLastTry()
{
    CardScenario s = Detail::signingCard();
    s.card->pin(s.pin).retriesLeft = 1;
    return s;
}

// --- one plugin: the PIN is blocked -------------------------------------------

inline CardScenario blockedPinHolderRecoveryResetOnly()
{
    CardScenario s = Detail::signingCard();
    Detail::block(s, s.pin);
    return s;
}

inline CardScenario blockedPinHolderRecoverySetsNewPin()
{
    CardScenario s = blockedPinHolderRecoveryResetOnly();
    s.card->pin(s.pin).declared.unblockStyle = LibreSCRS::Plugin::UnblockStyle::SetsNewPin;
    return s;
}

inline CardScenario blockedPinHolderRecoveryNewPinOptional()
{
    CardScenario s = blockedPinHolderRecoveryResetOnly();
    s.card->pin(s.pin).declared.unblockStyle = LibreSCRS::Plugin::UnblockStyle::UnblockAndChange;
    return s;
}

inline CardScenario blockedPinUnblockingCodeOnLastTry()
{
    CardScenario s = blockedPinHolderRecoveryResetOnly();
    s.card->pin(s.puk).retriesLeft = 1;
    return s;
}

inline CardScenario blockedPinIssuerRecovery()
{
    CardScenario s = blockedPinHolderRecoveryResetOnly();
    Detail::recoveryOnlyElsewhere(s, LibreSCRS::Plugin::PinRecovery::IssuerProcess);
    return s;
}

inline CardScenario blockedPinNoRecovery()
{
    CardScenario s = blockedPinHolderRecoveryResetOnly();
    Detail::recoveryOnlyElsewhere(s, LibreSCRS::Plugin::PinRecovery::None);
    return s;
}

inline CardScenario blockedPinRecoveryUnknown()
{
    CardScenario s = blockedPinHolderRecoveryResetOnly();
    Detail::recoveryOnlyElsewhere(s, LibreSCRS::Plugin::PinRecovery::Unknown);
    return s;
}

// The PIN is blocked and so is the code that would reset it.
inline CardScenario blockedPinBlockedUnblockingCode()
{
    CardScenario s = blockedPinHolderRecoveryResetOnly();
    Detail::block(s, s.puk);
    ScriptedCard::Pin& code = s.card->pin(s.puk);
    code.declared.recovery = LibreSCRS::Plugin::PinRecovery::None;
    code.declared.blockedGuidance =
        Detail::guidance("scripted.code.blocked", "The unblocking code is blocked. The card has to be replaced.");
    return s;
}

// --- one plugin: the PIN has to be changed first -------------------------------

inline CardScenario pinNeedsChangeChangeable()
{
    CardScenario s = Detail::signingCard();
    s.card->pin(s.pin).lifecycle = LibreSCRS::Plugin::PinState::NeedsChange;
    return s;
}

inline CardScenario pinNeedsChangeNotChangeable()
{
    CardScenario s = pinNeedsChangeChangeable();
    s.card->pin(s.pin).declared.canChange = false;
    return s;
}

// --- one plugin: the PIN is in transport mode ----------------------------------

inline CardScenario transportPinActivatableKeyActive()
{
    CardScenario s = Detail::signingCard();
    Detail::putInTransport(s, true);
    return s;
}

inline CardScenario transportPinOnLastTry()
{
    CardScenario s = transportPinActivatableKeyActive();
    s.card->pin(s.pin).retriesLeft = 1;
    return s;
}

inline CardScenario transportPinKeyPendingActivatable()
{
    CardScenario s = transportPinActivatableKeyActive();
    Detail::keyWaitsForActivation(s, true);
    return s;
}

inline CardScenario transportPinKeyPendingNotActivatable()
{
    CardScenario s = transportPinActivatableKeyActive();
    Detail::keyWaitsForActivation(s, false);
    return s;
}

inline CardScenario transportPinNotActivatable()
{
    CardScenario s = Detail::signingCard();
    Detail::putInTransport(s, false);
    return s;
}

// The PIN leaves transport mode; the key activation that follows fails once
// after the card accepted the PIN, then succeeds.
inline CardScenario transportPinKeyActivationFailsOnce()
{
    CardScenario s = transportPinKeyPendingActivatable();
    s.card->keyActivationFailures = 1;
    return s;
}

// Blocked, in transport underneath, and the key activation fails once: three
// steps stand between the holder and the key.
inline CardScenario blockedTransportPinKeyActivationFailsOnce()
{
    CardScenario s = transportPinKeyActivationFailsOnce();
    Detail::block(s, s.pin);
    return s;
}

// --- one plugin: the key waits for activation ----------------------------------

inline CardScenario operationalPinKeyPendingActivatable()
{
    CardScenario s = Detail::signingCard();
    Detail::keyWaitsForActivation(s, true);
    return s;
}

inline CardScenario operationalPinKeyPendingNotActivatable()
{
    CardScenario s = Detail::signingCard();
    Detail::keyWaitsForActivation(s, false);
    return s;
}

// --- one plugin: what it cannot tell -------------------------------------------

inline CardScenario pinStateUnread()
{
    CardScenario s = Detail::signingCard();
    Detail::readsNoState(s.plugin());
    return s;
}

inline CardScenario keyWithoutPin()
{
    CardScenario s = Detail::signingCard();
    LibreSCRS::Plugin::KeyData& key = s.card->key(s.key).record;
    key.protection = LibreSCRS::Plugin::KeyProtection::None;
    key.pin.reset();
    return s;
}

inline CardScenario keyWithUnknownProtection()
{
    CardScenario s = Detail::signingCard();
    LibreSCRS::Plugin::KeyData& key = s.card->key(s.key).record;
    key.protection = LibreSCRS::Plugin::KeyProtection::Unknown;
    key.pin.reset();
    return s;
}

// The key's PIN is local to another directory and the card gives no path for
// it: an identity with nothing to name it by.
inline CardScenario pinInDirectoryWithoutPath()
{
    return Detail::signingCard(TestKeyAlgorithm::EcP256,
                               LibreSCRS::Plugin::PinId{0x81, LibreSCRS::Plugin::PinScope::Df, {}});
}

// --- one plugin: certificates and keys that do not pair one to one -------------

// The certificate filed with the key carries another public key.
inline CardScenario certificateWithMismatchedKey()
{
    CardScenario s = Detail::signingCard();
    LibreSCRS::Plugin::CertificateData& cert = s.card->certificates.front();
    cert.derBytes = certificateOver(testKey(TestKeyAlgorithm::EcP256, 7), "Signature key");
    cert.pairing = LibreSCRS::Plugin::Pairing::KeyMismatch;
    cert.key.reset();
    s.certificate = cert.derBytes;
    return s;
}

// `otherKey` is on the card and no certificate names it.
inline CardScenario keyWithoutCertificate()
{
    CardScenario s = Detail::signingCard();
    Detail::addSecondKey(s, {0x02}, s.pin);
    s.card->certificates.pop_back();
    s.otherCertificate.clear();
    return s;
}

inline CardScenario twoKeysSharingCardId()
{
    CardScenario s = Detail::signingCard();
    Detail::addSecondKey(s, {0x01}, s.pin);
    return s;
}

// Two PINs with one reference byte, each local to its own directory, each
// protecting its own key.
inline CardScenario twoPinsSameReferenceInTwoDirectories()
{
    CardScenario s = Detail::signingCard(TestKeyAlgorithm::EcP256, Detail::kPinInFirstDirectory);
    s.otherPin = Detail::kPinInSecondDirectory;
    s.card->pins.push_back(Detail::makeKeyPin(s.otherPin, kOtherPinValue));
    Detail::addSecondKey(s, {0x02}, s.otherPin);
    return s;
}

// `key` signs under the signature PIN (`pin`); `otherKey` authenticates under
// the general PIN (`otherPin`).
inline CardScenario userPinAndSignPinKeys()
{
    CardScenario s = Detail::signingCard();
    s.otherPin = Detail::kUserPin;
    ScriptedCard::Pin user = Detail::makeKeyPin(s.otherPin, kOtherPinValue);
    user.declared.label = "PIN";
    user.declared.kind = LibreSCRS::Plugin::PinKind::UserPin;
    s.card->pins.push_back(std::move(user));
    Detail::addSecondKey(s, {0x02}, s.otherPin);
    return s;
}

// --- one plugin that misbehaves -------------------------------------------------

inline CardScenario pluginSignsWithAnotherKey()
{
    CardScenario s = Detail::signingCard();
    s.card->signFault = SignFault::SignsWithAnotherKey;
    s.card->otherKey = testKey(TestKeyAlgorithm::EcP256, 9);
    return s;
}

inline CardScenario pluginReportsKeyMismatch()
{
    CardScenario s = Detail::signingCard();
    s.card->signFault = SignFault::ReportsKeyMismatch;
    return s;
}

// --- two plugins over one card --------------------------------------------------

// The first reads the state; the second does not, and says Unknown.
inline CardScenario twoPluginsOneReadsState()
{
    CardScenario s = Detail::twoPluginCard();
    Detail::readsNoState(s.plugin(1));
    return s;
}

// Both read a state for the key's PIN, and not the same one.
inline CardScenario twoPluginsDisagreeOnPinState()
{
    CardScenario s = Detail::twoPluginCard();
    s.plugin(1).script.pinView = [id = s.pin](LibreSCRS::Plugin::PinStatusEntry& pin) {
        if (pin.id == id) {
            pin.state = LibreSCRS::Plugin::PinState::Transport;
        }
        return true;
    };
    return s;
}

// The first names the key's PIN as local to another directory, the second as
// the application's own.
inline CardScenario twoPluginsDisagreeOnPinScope()
{
    CardScenario s = Detail::signingCard(TestKeyAlgorithm::EcP256, Detail::kPinInFirstDirectory);
    ScriptedCardPlugin& second = Detail::addPlugin(s, "scripted-second");
    s.otherPin = Detail::kKeyPin;
    second.script.pinView = [from = s.pin, to = s.otherPin](LibreSCRS::Plugin::PinStatusEntry& pin) {
        if (pin.id == from) {
            pin.id = to;
        }
        return true;
    };
    second.script.keyView = [from = s.pin, to = s.otherPin](LibreSCRS::Plugin::KeyData& key) {
        if (key.pin == from) {
            key.pin = to;
        }
        return true;
    };
    return s;
}

// The PIN is blocked. The first plugin says the holder can reset it; the
// second has nothing to say about recovery, and that is not a disagreement.
inline CardScenario twoPluginsOneWithoutRecoveryKnowledge()
{
    CardScenario s = Detail::twoPluginCard();
    Detail::block(s, s.pin);
    Detail::knowsNoRecovery(s.plugin(1));
    return s;
}

// --- what a second plugin adds ---------------------------------------------------
//
// The key's PIN is blocked. The first plugin reads the state and has no source
// for how a PIN is recovered, so it offers no unblock; the second offers it.
inline CardScenario onlyTheSecondPluginOffersTheUnblock()
{
    CardScenario s = Detail::twoPluginCard();
    Detail::block(s, s.pin);
    Detail::knowsNoRecovery(s.plugin(0));
    return s;
}

// As above, and the second plugin names the key's PIN as local to another
// directory: it lists no PIN under the identity the first one names.
inline CardScenario theSecondPluginNamesThePinOtherwise()
{
    CardScenario s = onlyTheSecondPluginOffersTheUnblock();
    s.otherPin = Detail::kPinInFirstDirectory;
    s.plugin(1).script.pinView = [from = s.pin, to = s.otherPin](LibreSCRS::Plugin::PinStatusEntry& pin) {
        if (pin.id == from) {
            pin.id = to;
        }
        return true;
    };
    s.plugin(1).script.keyView = [from = s.pin, to = s.otherPin](LibreSCRS::Plugin::KeyData& key) {
        if (key.pin == from) {
            key.pin = to;
        }
        return true;
    };
    return s;
}

// As above, and the second plugin reads the blocked PIN as usable.
inline CardScenario theSecondPluginReadsAnotherState()
{
    CardScenario s = onlyTheSecondPluginOffersTheUnblock();
    s.plugin(1).script.pinView = [id = s.pin](LibreSCRS::Plugin::PinStatusEntry& pin) {
        if (pin.id == id) {
            pin.state = LibreSCRS::Plugin::PinState::Operational;
        }
        return true;
    };
    return s;
}

// The key's PIN is blocked. The first plugin says only the issuer recovers
// it; the second that the holder can, with the unblocking code.
inline CardScenario theSecondPluginReadsAnotherRecovery()
{
    CardScenario s = Detail::twoPluginCard();
    Detail::block(s, s.pin);
    s.plugin(0).script.pinView = [id = s.pin](LibreSCRS::Plugin::PinStatusEntry& pin) {
        if (pin.id == id) {
            pin.recovery = LibreSCRS::Plugin::PinRecovery::IssuerProcess;
            pin.unblockable = false;
            pin.unblockedBy.reset();
            pin.unblockStyle = LibreSCRS::Plugin::UnblockStyle::Unknown;
        }
        return true;
    };
    return s;
}

// One certificate: the first plugin proves its key, the second finds another
// public key on the card under the same iD.
inline CardScenario twoPluginsPairCertificateAsProvenAndMismatched()
{
    CardScenario s = Detail::twoPluginCard();
    s.plugin(1).script.certificateView = [](LibreSCRS::Plugin::CertificateData& cert) {
        cert.pairing = LibreSCRS::Plugin::Pairing::KeyMismatch;
        cert.key.reset();
        return true;
    };
    return s;
}

// One certificate: the first plugin proves its key, the second finds no key
// for it at all.
inline CardScenario twoPluginsPairCertificateAsProvenAndUnpaired()
{
    CardScenario s = Detail::twoPluginCard();
    s.plugin(1).script.certificateView = [](LibreSCRS::Plugin::CertificateData& cert) {
        cert.pairing = LibreSCRS::Plugin::Pairing::NoKey;
        cert.key.reset();
        return true;
    };
    return s;
}

// One certificate, one key: the first plugin proves the pair, the second takes
// the card's word for it.
inline CardScenario twoPluginsPairCertificateAsProvenAndCardDeclared()
{
    CardScenario s = Detail::twoPluginCard();
    s.plugin(1).script.certificateView = [](LibreSCRS::Plugin::CertificateData& cert) {
        cert.pairing = LibreSCRS::Plugin::Pairing::CardDeclared;
        return true;
    };
    return s;
}

// One certificate (`otherCertificate`): the first plugin takes the card's word
// that it belongs to `key`, the second proves it belongs to `otherKey`.
inline CardScenario twoPluginsPairCertificateWithDifferentKeys()
{
    CardScenario s = Detail::twoPluginCard();
    Detail::addSecondKey(s, {0x01}, s.pin);
    s.plugin(0).script.certificateView = [der = s.otherCertificate,
                                          key = s.key](LibreSCRS::Plugin::CertificateData& cert) {
        if (cert.derBytes == der) {
            cert.pairing = LibreSCRS::Plugin::Pairing::CardDeclared;
            cert.key = key;
        }
        return true;
    };
    return s;
}

// Both read everything and say the same.
inline CardScenario twoPluginsAgree()
{
    return Detail::twoPluginCard();
}

// The first makes nothing of the card; the second has the data. No channel.
inline CardScenario firstPluginListsNothing()
{
    CardScenario s = Detail::twoPluginCard();
    Detail::listsNothing(s.plugin(0));
    return s;
}

// The first has data, but not `otherCertificate` and its key; only the second
// sees those. No channel.
inline CardScenario secondPluginSeesOneMoreCertificate()
{
    CardScenario s = Detail::twoPluginCard();
    Detail::addSecondKey(s, {0x02}, s.pin);
    s.plugin(0).script.certificateView = [der = s.otherCertificate](LibreSCRS::Plugin::CertificateData& cert) {
        return cert.derBytes != der;
    };
    s.plugin(0).script.keyView = [id = s.otherKey](LibreSCRS::Plugin::KeyData& key) { return key.id != id; };
    return s;
}

// The PIN is blocked. The first plugin reads no state and knows how the PIN
// is recovered; the second reads the state and has nothing to say about
// recovery.
inline CardScenario firstPluginReadsNoStateSecondKnowsNoRecovery()
{
    CardScenario s = Detail::twoPluginCard();
    Detail::block(s, s.pin);
    Detail::readsNoState(s.plugin(0));
    Detail::knowsNoRecovery(s.plugin(1));
    return s;
}

// A key the card runs without a PIN waits for activation; only the second
// plugin reads that.
inline CardScenario keyWithoutPinPendingSecondPluginReadsIt()
{
    CardScenario s = Detail::twoPluginCard();
    LibreSCRS::Plugin::KeyData& key = s.card->key(s.key).record;
    key.protection = LibreSCRS::Plugin::KeyProtection::None;
    key.pin.reset();
    key.activationPending = true;
    key.activatable = true;
    s.plugin(0).script.keyView = [](LibreSCRS::Plugin::KeyData& record) {
        record.activationPending = false;
        return true;
    };
    return s;
}

// One plugin lists the key's certificate twice: once with `key`, once with
// `otherKey`.
inline CardScenario certificateListedUnderTwoKeys()
{
    CardScenario s = Detail::signingCard();
    Detail::addSecondKey(s, {0x02}, s.pin);
    LibreSCRS::Plugin::CertificateData again = s.card->certificates.front();
    again.key = s.otherKey;
    s.card->certificates.push_back(std::move(again));
    return s;
}

// The first plugin reads certificates and keys and manages no PIN; the second
// does both.
inline CardScenario firstPluginWithoutPinManagement()
{
    CardScenario s = Detail::twoPluginCard();
    s.plugin(0).script.capabilities = LibreSCRS::Plugin::CardCapabilities::PKI;
    return s;
}

// As above, and the second plugin does not see the key at all.
inline CardScenario firstPluginWithoutPinManagementSecondWithoutKey()
{
    CardScenario s = firstPluginWithoutPinManagement();
    s.plugin(1).script.keyView = [](LibreSCRS::Plugin::KeyData&) { return false; };
    s.plugin(1).script.certificateView = [](LibreSCRS::Plugin::CertificateData&) { return false; };
    return s;
}

// The PIN is in transport mode and the key waits for activation; the plugin
// that decides offers both steps and answers Unsupported to every mutation.
// The second plugin would carry them out.
inline CardScenario decidingPluginAnswersUnsupported()
{
    CardScenario s = Detail::twoPluginCard();
    Detail::putInTransport(s, true);
    Detail::keyWaitsForActivation(s, true);
    LibreSCRS::Plugin::PINResult unsupported;
    unsupported.outcome = LibreSCRS::Plugin::PINResultOutcome::Unsupported;
    for (const CardEntry entry : {CardEntry::ChangePin, CardEntry::UnblockPin, CardEntry::ActivateTransportPin,
                                  CardEntry::ActivateSigningKey}) {
        s.plugin(0).script.pinResults[entry].assign(4, unsupported);
    }
    return s;
}

// --- a session that carries secure messaging, and the ways it comes to ----------
//
// Two plugins read the card in each; the second is there to be left alone.

// The channel is there before any plugin is asked, and no plugin announces
// that the card asks for one.
inline CardScenario secureMessagingAlreadyEstablished()
{
    CardScenario s = Detail::twoPluginCard();
    LibreSCRS::SmartCard::Testing::installStandInChannel(
        *s.session, LibreSCRS::SmartCard::Testing::StandInChannel::LiveSecureMessaging);
    return s;
}

inline CardScenario firstReadRaisesLiveChannelAnnounced()
{
    return Detail::firstReadRaisesChannel(ChannelOnCertificateRead::Live, true);
}

inline CardScenario firstReadRaisesLiveChannelUnannounced()
{
    return Detail::firstReadRaisesChannel(ChannelOnCertificateRead::Live, false);
}

inline CardScenario firstReadRaisesFailedChannelAnnounced()
{
    return Detail::firstReadRaisesChannel(ChannelOnCertificateRead::Failed, true);
}

inline CardScenario firstReadRaisesFailedChannelUnannounced()
{
    return Detail::firstReadRaisesChannel(ChannelOnCertificateRead::Failed, false);
}

// The card asks for a channel and none is ever raised: the first candidate
// manages PINs and reads no certificates.
inline CardScenario channelRequiredFirstCandidateWithoutCertificates()
{
    CardScenario s = Detail::twoPluginCard();
    s.plugin(0).script.capabilities = LibreSCRS::Plugin::CardCapabilities::PinManagement;
    s.plugin(0).script.preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
    return s;
}

// The card asks for a channel and none is ever raised: the first candidate's
// certificate read fails before it gets that far.
inline CardScenario channelRequiredFirstReadFailsBeforeChannel()
{
    CardScenario s = Detail::firstReadRaisesChannel(ChannelOnCertificateRead::Live, true);
    s.plugin(0).script.throwing.insert(CardEntry::ReadCertificates);
    return s;
}

// The first candidate raises the channel and makes nothing of the card; the
// second has the data.
inline CardScenario emptyFirstViewUnderSecureMessaging()
{
    CardScenario s = Detail::firstReadRaisesChannel(ChannelOnCertificateRead::Live, true);
    Detail::listsNothing(s.plugin(0));
    return s;
}

// The first candidate raises the channel and has data, but not
// `otherCertificate` and its key; only the second sees those.
inline CardScenario secureMessagingFirstViewLacksTheCertificate()
{
    CardScenario s = Detail::firstReadRaisesChannel(ChannelOnCertificateRead::Live, true);
    Detail::addSecondKey(s, {0x02}, s.pin);
    s.plugin(0).script.certificateView = [der = s.otherCertificate](LibreSCRS::Plugin::CertificateData& cert) {
        return cert.derBytes != der;
    };
    s.plugin(0).script.keyView = [id = s.otherKey](LibreSCRS::Plugin::KeyData& key) { return key.id != id; };
    return s;
}

// A card with a travel-document application beside its keys, in a contact
// reader. The first candidate reads identity data only and asks for an access
// number; the two that handle keys and PINs ask for nothing, and no channel is
// raised.
inline CardScenario hybridCardOnContactReader()
{
    CardScenario s;
    CardScenario keys = Detail::twoPluginCard();
    s = keys;
    s.plugins.clear();
    ScriptedCardPlugin& document = Detail::addPlugin(s, "scripted-document");
    document.script.capabilities = LibreSCRS::Plugin::CardCapabilities::IdentityData;
    document.script.preReadAuth = LibreSCRS::Auth::PreReadAuthMethod::Can;
    Detail::listsNothing(document);
    s.plugins.insert(s.plugins.end(), keys.plugins.begin(), keys.plugins.end());
    return s;
}

// --- the table ------------------------------------------------------------------

struct NamedScenario
{
    std::string_view name;
    CardScenario (*make)();
};

// For a failed parameterised test: the name, not the bytes of the struct.
inline void PrintTo(const NamedScenario& scenario, std::ostream* os)
{
    *os << scenario.name;
}

#define LIBREAGENT_CARD_SCENARIO(name)                                                                                 \
    NamedScenario                                                                                                      \
    {                                                                                                                  \
        #name, &name                                                                                                   \
    }

[[nodiscard]] inline const std::vector<NamedScenario>& all()
{
    static const std::vector<NamedScenario> scenarios{
        LIBREAGENT_CARD_SCENARIO(operationalPinActiveKey),
        LIBREAGENT_CARD_SCENARIO(operationalPinActiveRsaKey),
        LIBREAGENT_CARD_SCENARIO(operationalPinOnLastTry),
        LIBREAGENT_CARD_SCENARIO(blockedPinHolderRecoveryResetOnly),
        LIBREAGENT_CARD_SCENARIO(blockedPinHolderRecoverySetsNewPin),
        LIBREAGENT_CARD_SCENARIO(blockedPinHolderRecoveryNewPinOptional),
        LIBREAGENT_CARD_SCENARIO(blockedPinUnblockingCodeOnLastTry),
        LIBREAGENT_CARD_SCENARIO(blockedPinIssuerRecovery),
        LIBREAGENT_CARD_SCENARIO(blockedPinNoRecovery),
        LIBREAGENT_CARD_SCENARIO(blockedPinRecoveryUnknown),
        LIBREAGENT_CARD_SCENARIO(blockedPinBlockedUnblockingCode),
        LIBREAGENT_CARD_SCENARIO(pinNeedsChangeChangeable),
        LIBREAGENT_CARD_SCENARIO(pinNeedsChangeNotChangeable),
        LIBREAGENT_CARD_SCENARIO(transportPinActivatableKeyActive),
        LIBREAGENT_CARD_SCENARIO(transportPinOnLastTry),
        LIBREAGENT_CARD_SCENARIO(transportPinKeyPendingActivatable),
        LIBREAGENT_CARD_SCENARIO(transportPinKeyPendingNotActivatable),
        LIBREAGENT_CARD_SCENARIO(transportPinNotActivatable),
        LIBREAGENT_CARD_SCENARIO(transportPinKeyActivationFailsOnce),
        LIBREAGENT_CARD_SCENARIO(blockedTransportPinKeyActivationFailsOnce),
        LIBREAGENT_CARD_SCENARIO(operationalPinKeyPendingActivatable),
        LIBREAGENT_CARD_SCENARIO(operationalPinKeyPendingNotActivatable),
        LIBREAGENT_CARD_SCENARIO(pinStateUnread),
        LIBREAGENT_CARD_SCENARIO(keyWithoutPin),
        LIBREAGENT_CARD_SCENARIO(keyWithUnknownProtection),
        LIBREAGENT_CARD_SCENARIO(pinInDirectoryWithoutPath),
        LIBREAGENT_CARD_SCENARIO(certificateWithMismatchedKey),
        LIBREAGENT_CARD_SCENARIO(keyWithoutCertificate),
        LIBREAGENT_CARD_SCENARIO(twoKeysSharingCardId),
        LIBREAGENT_CARD_SCENARIO(twoPinsSameReferenceInTwoDirectories),
        LIBREAGENT_CARD_SCENARIO(userPinAndSignPinKeys),
        LIBREAGENT_CARD_SCENARIO(pluginSignsWithAnotherKey),
        LIBREAGENT_CARD_SCENARIO(pluginReportsKeyMismatch),
        LIBREAGENT_CARD_SCENARIO(twoPluginsOneReadsState),
        LIBREAGENT_CARD_SCENARIO(twoPluginsDisagreeOnPinState),
        LIBREAGENT_CARD_SCENARIO(twoPluginsDisagreeOnPinScope),
        LIBREAGENT_CARD_SCENARIO(twoPluginsOneWithoutRecoveryKnowledge),
        LIBREAGENT_CARD_SCENARIO(twoPluginsPairCertificateAsProvenAndMismatched),
        LIBREAGENT_CARD_SCENARIO(twoPluginsPairCertificateAsProvenAndUnpaired),
        LIBREAGENT_CARD_SCENARIO(twoPluginsPairCertificateAsProvenAndCardDeclared),
        LIBREAGENT_CARD_SCENARIO(twoPluginsPairCertificateWithDifferentKeys),
        LIBREAGENT_CARD_SCENARIO(twoPluginsAgree),
        LIBREAGENT_CARD_SCENARIO(firstPluginListsNothing),
        LIBREAGENT_CARD_SCENARIO(secondPluginSeesOneMoreCertificate),
        LIBREAGENT_CARD_SCENARIO(firstPluginReadsNoStateSecondKnowsNoRecovery),
        LIBREAGENT_CARD_SCENARIO(keyWithoutPinPendingSecondPluginReadsIt),
        LIBREAGENT_CARD_SCENARIO(certificateListedUnderTwoKeys),
        LIBREAGENT_CARD_SCENARIO(firstPluginWithoutPinManagement),
        LIBREAGENT_CARD_SCENARIO(firstPluginWithoutPinManagementSecondWithoutKey),
        LIBREAGENT_CARD_SCENARIO(decidingPluginAnswersUnsupported),
        LIBREAGENT_CARD_SCENARIO(secureMessagingAlreadyEstablished),
        LIBREAGENT_CARD_SCENARIO(firstReadRaisesLiveChannelAnnounced),
        LIBREAGENT_CARD_SCENARIO(firstReadRaisesLiveChannelUnannounced),
        LIBREAGENT_CARD_SCENARIO(firstReadRaisesFailedChannelAnnounced),
        LIBREAGENT_CARD_SCENARIO(firstReadRaisesFailedChannelUnannounced),
        LIBREAGENT_CARD_SCENARIO(channelRequiredFirstCandidateWithoutCertificates),
        LIBREAGENT_CARD_SCENARIO(channelRequiredFirstReadFailsBeforeChannel),
        LIBREAGENT_CARD_SCENARIO(emptyFirstViewUnderSecureMessaging),
        LIBREAGENT_CARD_SCENARIO(secureMessagingFirstViewLacksTheCertificate),
        LIBREAGENT_CARD_SCENARIO(hybridCardOnContactReader),
    };
    return scenarios;
}

#undef LIBREAGENT_CARD_SCENARIO

} // namespace LibreSCRS::Agent::Operations::CardScenarios
