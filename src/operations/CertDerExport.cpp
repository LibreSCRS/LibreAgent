// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "operations/CertDerExport.h"
#include "operations/CardView.h" // walkCardPlugins
#include "util/Sha256Hex.h"      // sha256Hex
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/CancelToken.h>
#include <algorithm>
#include <functional>
#include <memory>

namespace LibreSCRS::Agent::Operations {

std::optional<std::vector<std::uint8_t>> matchCertDer(const std::vector<std::vector<std::uint8_t>>& candidateDers,
                                                      const std::string& certId)
{
    for (const auto& der : candidateDers) {
        if (!der.empty() && sha256Hex(der) == certId) {
            return der;
        }
    }
    return std::nullopt;
}

namespace {

// The DER @p match finds in the certificates of the first plugin that has
// it. The plugins are read as every read of the card walks them
// (walkCardPlugins): under the rules of secure messaging only the first
// plugin with certificates is touched, whether or not it has the one asked
// for.
std::optional<std::vector<std::uint8_t>> exportFirst(
    const CandidateList& candidates, LibreSCRS::SmartCard::CardSession& session,
    const std::function<std::optional<std::vector<std::uint8_t>>(std::span<const LibreSCRS::Plugin::CertificateData>)>&
        match)
{
    std::optional<std::vector<std::uint8_t>> found;
    walkCardPlugins(
        session, candidates, LibreSCRS::Plugin::CardCapabilities::PKI, LibreSCRS::CancelToken{},
        [&](const std::shared_ptr<const LibreSCRS::Plugin::CardPlugin>& cand, bool&) -> PluginVisit {
            if (!LibreSCRS::Plugin::hasCapability(cand->capabilities(), LibreSCRS::Plugin::CardCapabilities::PKI)) {
                return {};
            }
            std::vector<LibreSCRS::Plugin::CertificateData> certs;
            try {
                certs = cand->readCertificates(session);
            } catch (...) {
                log::warn("certder: a candidate threw on readCertificates; skipping");
            }
            found = match(certs);
            const bool hasData = std::ranges::any_of(certs, [](const LibreSCRS::Plugin::CertificateData& certificate) {
                return !certificate.derBytes.empty();
            });
            return PluginVisit{.primaryHasData = hasData, .done = found.has_value()};
        });
    return found;
}

} // namespace

std::optional<std::vector<std::uint8_t>> exportCertDer(const CandidateList& candidates, const std::string& certId,
                                                       LibreSCRS::SmartCard::CardSession& session)
{
    return exportFirst(candidates, session, [&](std::span<const LibreSCRS::Plugin::CertificateData> certs) {
        std::vector<std::vector<std::uint8_t>> ders;
        ders.reserve(certs.size());
        for (const auto& cd : certs) {
            ders.push_back(cd.derBytes);
        }
        return matchCertDer(ders, certId);
    });
}

bool certificateIsOverKey(std::span<const std::uint8_t> der, const LibreSCRS::Plugin::KeyId& key)
{
    const auto publicKey = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(der);
    return publicKey.has_value() && publicKey->id == key;
}

std::optional<std::vector<std::uint8_t>>
matchKeyCertDer(std::span<const LibreSCRS::Plugin::CertificateData> certificates, const LibreSCRS::Plugin::KeyId& key)
{
    for (const auto& cd : certificates) {
        if (LibreSCRS::Plugin::offersKey(cd.pairing) && cd.key == key && certificateIsOverKey(cd.derBytes, key)) {
            return cd.derBytes;
        }
    }
    return std::nullopt;
}

std::optional<std::vector<std::uint8_t>> exportKeyCertDer(const CandidateList& candidates,
                                                          const LibreSCRS::Plugin::KeyId& key,
                                                          LibreSCRS::SmartCard::CardSession& session)
{
    return exportFirst(candidates, session, [&](std::span<const LibreSCRS::Plugin::CertificateData> certs) {
        return matchKeyCertDer(certs, key);
    });
}

} // namespace LibreSCRS::Agent::Operations
