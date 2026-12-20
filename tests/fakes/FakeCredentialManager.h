// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/operations/Seams.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>

#include <optional>
#include <string>
#include <vector>

namespace LibreSCRS::Agent::Operations {

// Programmable recording double over the CredentialManager seam. Each method
// records its call (plus the PinId or KeyId it was addressed with; secret
// arguments are retained as independently-cleansed Secure::String copies —
// never std::string) and returns the pre-seeded result. Unseeded mutation results
// default to Unsupported — the answer of a card that advertises no credential
// management — so an unwired fake fails the same, valid way a real bare card
// does.
struct FakeCredentialManager final : CredentialManager
{
    // Returned by list() whatever the card view holds: what the card view of
    // a real seam would list.
    std::vector<LibreSCRS::Plugin::PinStatusEntry> listResult;
    // Keys returned with listResult (CredentialListing::keys): what the
    // listing plugin's readKeys would describe.
    std::vector<LibreSCRS::Plugin::KeyData> listKeys;
    LibreSCRS::Plugin::PINResult changePinResult{.outcome = LibreSCRS::Plugin::PINResultOutcome::Unsupported};
    LibreSCRS::Plugin::PINResult unblockPinResult{.outcome = LibreSCRS::Plugin::PINResultOutcome::Unsupported};
    LibreSCRS::Plugin::PINResult activateTransportPinResult{.outcome =
                                                                LibreSCRS::Plugin::PINResultOutcome::Unsupported};
    LibreSCRS::Plugin::PINResult activateSigningKeyResult{.outcome = LibreSCRS::Plugin::PINResultOutcome::Unsupported};

    enum class Call { List, ChangePin, UnblockPin, ActivateTransportPin, ActivateSigningKey };
    std::vector<Call> calls;
    std::optional<LibreSCRS::Plugin::PinId> lastPin; // the PIN the last PIN mutation named
    std::optional<LibreSCRS::Plugin::PinId> lastPuk; // the code the last unblock named
    std::optional<LibreSCRS::Plugin::KeyId> lastKey; // the key the last key activation named
    LibreSCRS::Secure::String lastOldPin;
    LibreSCRS::Secure::String lastNewPin;
    LibreSCRS::Secure::String lastPukValue;
    LibreSCRS::Secure::String lastTransportValue;
    LibreSCRS::Secure::String lastSignPin;

    // The id of the plugin each mutation was handed, in call order.
    std::vector<std::string> mutationPlugins;

    [[nodiscard]] CredentialListing list(const CardView&) override
    {
        calls.push_back(Call::List);
        // Every scripted key is on offer, decided by no plugin.
        std::vector<ListingKey> keys;
        for (const auto& key : listKeys) {
            keys.push_back(ListingKey{.record = key, .offered = true, .pluginId = {}});
        }
        return {listResult, std::move(keys)};
    }
    [[nodiscard]] LibreSCRS::Plugin::PINResult changePIN(LibreSCRS::SmartCard::CardSession&,
                                                         const LibreSCRS::Plugin::CardPlugin& plugin,
                                                         const LibreSCRS::Plugin::PinId& pin,
                                                         const LibreSCRS::Secure::String& oldPin,
                                                         const LibreSCRS::Secure::String& newPin) override
    {
        calls.push_back(Call::ChangePin);
        mutationPlugins.push_back(plugin.pluginId());
        lastPin = pin;
        lastOldPin = oldPin;
        lastNewPin = newPin;
        return changePinResult;
    }
    [[nodiscard]] LibreSCRS::Plugin::PINResult
    unblockPIN(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::CardPlugin& plugin,
               const LibreSCRS::Plugin::PinId& pin, const LibreSCRS::Plugin::PinId& puk,
               const LibreSCRS::Secure::String& pukValue, const LibreSCRS::Secure::String& newPin) override
    {
        calls.push_back(Call::UnblockPin);
        mutationPlugins.push_back(plugin.pluginId());
        lastPin = pin;
        lastPuk = puk;
        lastPukValue = pukValue;
        lastNewPin = newPin;
        return unblockPinResult;
    }
    [[nodiscard]] LibreSCRS::Plugin::PINResult activateTransportPin(LibreSCRS::SmartCard::CardSession&,
                                                                    const LibreSCRS::Plugin::CardPlugin& plugin,
                                                                    const LibreSCRS::Plugin::PinId& pin,
                                                                    const LibreSCRS::Secure::String& transportValue,
                                                                    const LibreSCRS::Secure::String& newPin) override
    {
        calls.push_back(Call::ActivateTransportPin);
        mutationPlugins.push_back(plugin.pluginId());
        lastPin = pin;
        lastTransportValue = transportValue;
        lastNewPin = newPin;
        return activateTransportPinResult;
    }
    [[nodiscard]] LibreSCRS::Plugin::PINResult activateSigningKey(LibreSCRS::SmartCard::CardSession&,
                                                                  const LibreSCRS::Plugin::CardPlugin& plugin,
                                                                  const LibreSCRS::Plugin::KeyId& key,
                                                                  const LibreSCRS::Secure::String& signPin) override
    {
        calls.push_back(Call::ActivateSigningKey);
        mutationPlugins.push_back(plugin.pluginId());
        lastKey = key;
        lastSignPin = signPin;
        return activateSigningKeyResult;
    }
};

} // namespace LibreSCRS::Agent::Operations
