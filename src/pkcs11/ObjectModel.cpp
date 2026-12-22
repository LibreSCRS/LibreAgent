// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <LibreSCRS/Agent/pkcs11/ObjectModel.h>

#include <LibreSCRS/Agent/KeyType.h> // the NIST curve table

#include <algorithm>
#include <utility>
#include <vector>

namespace LibreSCRS::Pkcs11Agent {

namespace {

// Whether the model can serve @p cert's key: an RSA or EC key the agent signs
// or (EC) derives with, of a size that names a modulus or a curve. An Other
// key has no attributes this module could serve, and a key of no known size
// would have no curve to name and send every length question to the card.
bool servedAsAKey(const CertEntry& cert)
{
    using LibreSCRS::Agent::KeyType;
    const bool isRsa = cert.keyType == KeyType::Rsa;
    const bool isEc = cert.keyType == KeyType::Ec;
    if (!(isRsa || isEc) || !(cert.signingCapable || (isEc && cert.canDerive)))
        return false;
    return !((isRsa && cert.keyBits == 0) || (isEc && LibreSCRS::Agent::nistCurveByBits(cert.keyBits) == nullptr));
}

CertObject certOnlyOf(const CertEntry& cert)
{
    return CertObject{.certId = cert.certId, .label = cert.label, .ckaId = cert.ckaId};
}

// One key of the card and the accepted entries that offer it. The identity is
// always set: certEntryFrom() makes an entry only for a certificate with a key.
struct KeyGroup
{
    LibreSCRS::Agent::KeyIdentityBytes identity{};
    std::vector<const CertEntry*> entries;
    bool exposed = true;
};

} // namespace

ObjectModel ObjectModel::build(const AgentSnapshot& snapshot)
{
    ObjectModel model;
    model.slots.reserve(snapshot.readers.size());

    for (const auto& reader : snapshot.readers) {
        Slot slot;
        slot.readerPath = reader.readerPath;
        slot.readerName = reader.readerName;
        slot.tokenPresent = reader.hasCard;
        slot.protectedAuthPath = true; // the agent prompter is the protected auth path
        slot.tokenLabel = reader.tokenLabel;
        slot.tokenSerial = reader.tokenSerial;

        if (!reader.hasCard) {
            model.slots.push_back(std::move(slot));
            continue;
        }

        // 1. Each entry on its own: only RSA and EC keys the agent can sign or
        //    derive with, of a size that names a modulus or a curve, are served
        //    as keys. Any other entry is its certificate only, and takes no part
        //    in what follows: not in a key's capabilities, nor its label, nor
        //    the token's mechanisms.
        std::vector<const CertEntry*> accepted;
        std::vector<CertObject> certOnly;
        for (const auto& cert : reader.certs) {
            if (servedAsAKey(cert))
                accepted.push_back(&cert);
            else
                certOnly.push_back(certOnlyOf(cert));
        }
        certOnly.insert(certOnly.end(), reader.certsWithoutKey.begin(), reader.certsWithoutKey.end());

        // 2. One pair per key: the accepted entries grouped by the key they
        //    offer, in the order of the listing.
        std::vector<KeyGroup> keys;
        for (const CertEntry* cert : accepted) {
            const auto it = std::ranges::find(keys, cert->keyIdentity, &KeyGroup::identity);
            if (it == keys.end())
                keys.push_back(KeyGroup{.identity = cert->keyIdentity, .entries = {cert}});
            else
                it->entries.push_back(cert);
        }
        // Two certificates of one key that differ in its CKA_ID, family or size
        // leave a loader two answers about one key: the key is not exposed.
        for (KeyGroup& key : keys) {
            const CertEntry& first = *key.entries.front();
            key.exposed = std::ranges::all_of(key.entries, [&](const CertEntry* e) {
                return e->ckaId == first.ckaId && e->keyType == first.keyType && e->keyBits == first.keyBits;
            });
        }

        // 3. A loader pairs a certificate with its key by CKA_ID, so no two
        //    things it would pair may share one. Two exposed keys of one
        //    CKA_ID: neither is exposed. The CKA_IDs left are the keys'.
        for (KeyGroup& key : keys) {
            if (!key.exposed)
                continue;
            const auto& id = key.entries.front()->ckaId;
            const auto sharing = std::ranges::count_if(
                keys, [&](const KeyGroup& other) { return other.exposed && other.entries.front()->ckaId == id; });
            if (sharing > 1) {
                for (KeyGroup& other : keys) {
                    if (other.exposed && other.entries.front()->ckaId == id)
                        other.exposed = false;
                }
            }
        }
        std::vector<std::vector<std::uint8_t>> keyIds;
        for (const KeyGroup& key : keys) {
            if (key.exposed)
                keyIds.push_back(key.entries.front()->ckaId);
        }

        bool anyRsaSign = false;
        bool anyRsaDecrypt = false;
        bool anyRsaHashOnCard = false;
        bool anyRsaPss = false;
        bool anyEcSign = false;
        bool anyDerive = false;

        for (const KeyGroup& key : keys) {
            if (!key.exposed) {
                for (const CertEntry* cert : key.entries)
                    certOnly.push_back(certOnlyOf(*cert));
                continue;
            }
            using LibreSCRS::Agent::KeyType;
            const CertEntry& first = *key.entries.front();
            const bool isRsa = first.keyType == KeyType::Rsa;
            const bool isEc = first.keyType == KeyType::Ec;

            // What the key may do is the union over its certificates. A key
            // signs only where its certificate does AND the agent can drive it
            // -- whatever a transport reported for the second -- and RSA-PSS
            // needs a key that signs a caller-built block: never an EC key,
            // never one that hashes on the card.
            bool signs = false;
            bool signsPss = false;
            bool hashesOnCard = false;
            bool decrypts = false;
            bool derives = false;
            bool alwaysAuthenticate = false;
            for (const CertEntry* cert : key.entries) {
                const bool entrySigns = cert->signingCapable && cert->canSign;
                signs = signs || entrySigns;
                signsPss = signsPss || (isRsa && entrySigns && cert->canSignPss && !cert->signsHashOnCard);
                hashesOnCard = hashesOnCard || (entrySigns && cert->signsHashOnCard);
                decrypts = decrypts || (isRsa && cert->canDecrypt); // decryption is RSA's alone
                derives = derives || (isEc && cert->canDerive);     // and key agreement EC's
                alwaysAuthenticate = alwaysAuthenticate || cert->alwaysAuthenticate;

                // CKO_CERTIFICATE — public DER, fetched lazily by the module.
                Object certObj;
                certObj.cls = CKO_CERTIFICATE;
                certObj.ckaId = cert->ckaId;
                certObj.label = cert->label;
                certObj.certId = cert->certId;
                certObj.keyIdentity = cert->keyIdentity;
                slot.objects.push_back(std::move(certObj));
            }

            // CKO_PUBLIC_KEY — sharing the certificates' CKA_ID, named after the first.
            Object pubObj;
            pubObj.cls = CKO_PUBLIC_KEY;
            pubObj.ckaId = first.ckaId;
            pubObj.label = first.label;
            pubObj.certId = first.certId;
            pubObj.keyIdentity = key.identity;
            pubObj.keyType = first.keyType;
            pubObj.keyBits = first.keyBits;
            slot.objects.push_back(std::move(pubObj));

            // CKO_PRIVATE_KEY — non-extractable; capabilities gated by the agent.
            Object privObj;
            privObj.cls = CKO_PRIVATE_KEY;
            privObj.ckaId = first.ckaId;
            privObj.label = first.label;
            privObj.certId = first.certId;
            privObj.keyIdentity = key.identity;
            privObj.keyType = first.keyType;
            privObj.keyBits = first.keyBits;
            privObj.sign = signs;
            privObj.signPss = signsPss;
            privObj.decrypt = decrypts;
            privObj.derive = derives;
            privObj.alwaysAuthenticate = alwaysAuthenticate;
            slot.objects.push_back(std::move(privObj));

            if (isRsa) {
                anyRsaSign = anyRsaSign || signs;
                anyRsaDecrypt = anyRsaDecrypt || decrypts;
                anyRsaHashOnCard = anyRsaHashOnCard || hashesOnCard;
                anyRsaPss = anyRsaPss || signsPss;
            } else {
                anyEcSign = anyEcSign || signs;
                anyDerive = anyDerive || derives;
            }
        }

        // The certificates exposed without a key: each its CKO_CERTIFICATE
        // alone -- except one under an exposed key's CKA_ID, which a loader
        // would pair with a key it does not belong to, or offer for a use its
        // certificate does not allow. Two of them under one CKA_ID are both
        // exposed: there is no key to pair either with.
        for (const CertObject& cert : certOnly) {
            if (std::ranges::find(keyIds, cert.ckaId) != keyIds.end())
                continue;
            Object certObj;
            certObj.cls = CKO_CERTIFICATE;
            certObj.ckaId = cert.ckaId;
            certObj.label = cert.label;
            certObj.certId = cert.certId;
            slot.objects.push_back(std::move(certObj));
        }

        // Mechanism table is capability-advertised per card family. For RSA
        // keys: CKM_RSA_PKCS or CKM_SHA256_RSA_PKCS, never both on one slot,
        // chosen by where the SHA-256 digest is computed. A token whose keys are all
        // capability-gated (no canSign, no canDecrypt) advertises NOTHING.
        // The module is libcrypto-free in BOTH cases: it never hashes — it
        // forwards the caller's bytes verbatim and the CARD or the CALLER owns
        // the digest.
        //
        //  * DigestInfo family (opensc/PKS, PreReadAuthMethod "None"): advertise
        //    CKM_RSA_PKCS. The caller supplies the complete, ready-to-pad block
        //    (a full DigestInfo for sign, or the ciphertext for decrypt) and the
        //    agent runs the raw private-key op on-card. The combined
        //    CKM_SHAxxx_RSA_PKCS mechanisms are NOT advertised here — the module
        //    cannot build the DigestInfo, so honouring them would sign a
        //    never-hashed message. NSS/Firefox, the openssl engine and the LM
        //    AdES path all drive CKM_RSA_PKCS with a pre-built DigestInfo.
        //  * Hash-on-card family (pkcs15/NAM IAS-ECC SSCD, PreReadAuthMethod
        //    "Can"): advertise CKM_SHA256_RSA_PKCS, sign-only. The card
        //    REJECTS a caller-supplied DigestInfo and instead hashes the RAW
        //    message itself, so the caller supplies the message bytes and the
        //    module relays them verbatim (still no host-side hashing). Decrypt is
        //    not advertised (the pkcs15 plugin has no decipher primitive).
        if (anyRsaHashOnCard) {
            slot.mechanisms.push_back(CKM_SHA256_RSA_PKCS);
        } else if (anyRsaSign || anyRsaDecrypt) {
            // CKM_RSA_PKCS covers raw RSA PKCS#1 v1.5 sign AND/OR decrypt; the
            // per-key CKA_SIGN / CKA_DECRYPT flags decide which the caller may use.
            slot.mechanisms.push_back(CKM_RSA_PKCS);
        }
        // RSA-PSS over the caller's digest, for the keys the agent signs it
        // with; it comes with CKM_RSA_PKCS, never in place of it. The combined
        // CKM_SHAxxx_RSA_PKCS_PSS are not advertised for the reason given above:
        // the module never hashes.
        if (anyRsaPss) {
            slot.mechanisms.push_back(CKM_RSA_PKCS_PSS);
        }
        // An EC key signs the caller's digest (CKM_ECDSA); the card never hashes for it.
        if (anyEcSign) {
            slot.mechanisms.push_back(CKM_ECDSA);
        }
        // ECDH with an EC key the agent derives with (CKD_NULL only).
        if (anyDerive) {
            slot.mechanisms.push_back(CKM_ECDH1_DERIVE);
        }

        model.slots.push_back(std::move(slot));
    }

    return model;
}

} // namespace LibreSCRS::Pkcs11Agent
