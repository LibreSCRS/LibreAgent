// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
//
// A listing of one signature PIN, made in another session: what the agent
// keeps of a card it reads no PIN of under the rules of secure messaging.
// Its label, bounds and count of tries differ from what the scripted cards
// read, so a test can tell where a dialog took them from.
#include <LibreSCRS/Agent/value/CredentialRecord.h>
#include <LibreSCRS/Agent/value/PinIdText.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>

#include <string>

namespace LibreSCRS::Agent::Operations::ListedPin {

inline constexpr const char* kLabel = "Listed signature PIN";
inline constexpr int kMinLength = 5;
inline constexpr int kMaxLength = 9;

inline CredentialSnapshot listing(const LibreSCRS::Plugin::PinId& pin, const LibreSCRS::Plugin::KeyId& key)
{
    CredentialRecord record;
    record.id = pinIdText(pin).value_or(std::string{});
    record.pin = pin;
    record.kind = "sign";
    record.label = kLabel;
    record.state = "operational";
    record.retriesLeft = 1;
    record.retriesMax = 3;
    record.minLength = kMinLength;
    record.maxLength = kMaxLength;
    record.protects = {key.bytes};
    CredentialSnapshot snapshot;
    snapshot.records.push_back(std::move(record));
    snapshot.version = 1;
    return snapshot;
}

} // namespace LibreSCRS::Agent::Operations::ListedPin
