// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include <LibreSCRS/Agent/operations/Seams.h> // CandidateList
#include <LibreSCRS/SmartCard/CardSession.h>
#include <cstdint>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace LibreSCRS::Agent::Operations {

// Pure: return the DER whose sha256Hex equals @p certId, else nullopt. Exposed
// for unit testing the matcher independently of card I/O.
[[nodiscard]] std::optional<std::vector<std::uint8_t>>
matchCertDer(const std::vector<std::vector<std::uint8_t>>& candidateDers, const std::string& certId);

// Live export: re-read the PKI candidates off @p session and return the DER for
// @p certId: the first plugin that lists it (the applet self-activates on
// the live session). It resolves no key, so it builds no card view; it walks
// the plugins as a card view's read does (walkCardPlugins): under the rules
// of secure messaging only the first plugin with certificates is read.
// nullopt when no candidate read owns it.
[[nodiscard]] std::optional<std::vector<std::uint8_t>>
exportCertDer(const CandidateList& candidates, const std::string& certId, LibreSCRS::SmartCard::CardSession& session);

// Pure: whether @p der is a certificate over the key @p key names -- its own
// public key has that identity. The rule the two functions below and the
// agent's cache lookup answer by.
[[nodiscard]] bool certificateIsOverKey(std::span<const std::uint8_t> der, const LibreSCRS::Plugin::KeyId& key);

// Pure: the DER of the first of @p certificates that offers @p key -- a
// pairing that offers a key, naming @p key -- and is over it.
[[nodiscard]] std::optional<std::vector<std::uint8_t>>
matchKeyCertDer(std::span<const LibreSCRS::Plugin::CertificateData> certificates, const LibreSCRS::Plugin::KeyId& key);

// Live export by key: the same reads as exportCertDer, answered with the DER
// of a certificate that offers @p key (matchKeyCertDer). nullopt when no
// candidate read has one.
[[nodiscard]] std::optional<std::vector<std::uint8_t>> exportKeyCertDer(const CandidateList& candidates,
                                                                        const LibreSCRS::Plugin::KeyId& key,
                                                                        LibreSCRS::SmartCard::CardSession& session);

} // namespace LibreSCRS::Agent::Operations
