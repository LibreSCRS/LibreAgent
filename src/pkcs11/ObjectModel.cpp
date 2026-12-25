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
            // is an RSA key's alone.
            bool signs = false;
            bool signsPss = false;
            bool decrypts = false;
            bool derives = false;
            bool alwaysAuthenticate = false;
            for (const CertEntry* cert : key.entries) {
                const bool entrySigns = cert->signingCapable && cert->canSign;
                signs = signs || entrySigns;
                signsPss = signsPss || (isRsa && entrySigns && cert->canSignPss);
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

        // The mechanism table is the union of what the slot's keys do. A token
        // whose keys are all capability-gated advertises NOTHING. The module is
        // libcrypto-free: it never hashes, it forwards the caller's bytes as
        // they are.
        //
        //  * CKM_RSA_PKCS: the caller supplies the complete, ready-to-pad block
        //    (a full DigestInfo to sign, or the ciphertext to decrypt). The
        //    per-key CKA_SIGN / CKA_DECRYPT flags decide which it may use.
        //  * CKM_SHA256_RSA_PKCS: the caller supplies the message, and the agent
        //    signs it hashed. No other CKM_SHAxxx_RSA_PKCS is offered: the agent
        //    runs none.
        //
        // Both, for every RSA key that signs: whether a card signs a block it
        // did not hash itself cannot be told before it is asked.
        if (anyRsaSign || anyRsaDecrypt) {
            slot.mechanisms.push_back(CKM_RSA_PKCS);
        }
        if (anyRsaSign) {
            slot.mechanisms.push_back(CKM_SHA256_RSA_PKCS);
        }
        // RSA-PSS over the caller's digest, for the keys the agent signs it
        // with. The combined CKM_SHAxxx_RSA_PKCS_PSS are not advertised: the
        // module never hashes.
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
