// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "Marshal.h"

#include "../CertFieldsExtra.h"
#include "../FieldExtraKeys.h"
#include "../KeyRecords.h"

#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDateTime>

#include <fcntl.h>
#include <utility>

namespace LibreSCRS::AgentClient {

// (sssv) struct marshalling for the Identity1 field tuple.
QDBusArgument& operator<<(QDBusArgument& arg, const IdentityFieldWire& f)
{
    arg.beginStructure();
    arg << f.labelKey << f.labelFallback << f.type << f.value;
    arg.endStructure();
    return arg;
}
const QDBusArgument& operator>>(const QDBusArgument& arg, IdentityFieldWire& f)
{
    arg.beginStructure();
    arg >> f.labelKey >> f.labelFallback >> f.type >> f.value;
    arg.endStructure();
    return arg;
}

// (ssv) struct marshalling for the Certificates1 field tuple (NO type string —
// distinct from Identity1's (sssv)).
QDBusArgument& operator<<(QDBusArgument& arg, const CertFieldWire& f)
{
    arg.beginStructure();
    arg << f.labelKey << f.labelFallback << f.value;
    arg.endStructure();
    return arg;
}
const QDBusArgument& operator>>(const QDBusArgument& arg, CertFieldWire& f)
{
    arg.beginStructure();
    arg >> f.labelKey >> f.labelFallback >> f.value;
    arg.endStructure();
    return arg;
}

// Certificates1 cert struct `(s b a{sa{s(ssv)}} u as as u b ay s u b s ay)`. The nested
// field-group maps are the registered CertFieldGroupsWire type, so Qt derives
// the exact `a{sa{s(ssv)}}` signature in both directions (a fake agent reuses
// the `<<` to emit a faithful payload; the client uses `>>`). Both must exist
// for qDBusRegisterMetaType<CertListWire>().
QDBusArgument& operator<<(QDBusArgument& arg, const CertInfoWire& c)
{
    // Seeded from the whole-dict member, then overlaid with the cells derived
    // from the convenience members below -- a producer that set only those
    // members emits precisely what it always did.
    CertFieldGroupsWire fields = c.fields;
    if (!c.subjectCn.isEmpty()) {
        fields[QStringLiteral("subject")][QStringLiteral("cn")] = {
            QStringLiteral("label_subject_cn"), QStringLiteral("Subject CN"), QDBusVariant(c.subjectCn)};
    }
    if (!c.issuerCn.isEmpty()) {
        fields[QStringLiteral("issuer")][QStringLiteral("cn")] = {
            QStringLiteral("label_issuer_cn"), QStringLiteral("Issuer CN"), QDBusVariant(c.issuerCn)};
    }
    if (!c.notBefore.isEmpty()) {
        fields[QStringLiteral("validity")][QStringLiteral("notBefore")] = {
            QStringLiteral("label_not_before"), QStringLiteral("Not before"), QDBusVariant(c.notBefore)};
    }
    if (!c.notAfter.isEmpty()) {
        fields[QStringLiteral("validity")][QStringLiteral("notAfter")] = {
            QStringLiteral("label_not_after"), QStringLiteral("Not after"), QDBusVariant(c.notAfter)};
    }
    // "security" group: one field per token, keyed by the token itself (the
    // closed vocabulary guarantees uniqueness) -- mirrors the agent's own
    // encoding (see CertReadFlow.cpp's makeSecurityGroup).
    for (const QString& token : c.securityStatus) {
        fields[QStringLiteral("security")][token] = {QStringLiteral("cert.security.") + token, token,
                                                     QDBusVariant(token)};
    }

    // chainSubjectCns falls back to [leaf CN] when the caller left it empty
    // (the single-entry chain), so an operator<<-built payload always has a
    // non-empty chain like the agent's.
    const QStringList chain = c.chainSubjectCns.isEmpty() ? QStringList{c.subjectCn} : c.chainSubjectCns;

    arg.beginStructure();
    arg << c.certId << c.signingCapable << fields;
    arg << static_cast<uint>(c.keyUsageBits); // keyUsageBits
    arg << c.extendedKeyUsageOids;            // extendedKeyUsageOids
    arg << chain;                             // chainSubjectCns
    arg << static_cast<uint>(c.trustStatus);  // trustStatus
    arg << c.alwaysAuthenticate;              // alwaysAuthenticate
    arg << c.keyId << c.keyType << static_cast<uint>(c.keyBits) << c.canDerive;
    arg << c.pairing << c.keyIdentity;
    arg.endStructure();
    return arg;
}

const QDBusArgument& operator>>(const QDBusArgument& arg, CertInfoWire& c)
{
    CertFieldGroupsWire fields;
    arg.beginStructure();
    arg >> c.certId >> c.signingCapable >> fields;

    // Trailing members: u keyUsageBits, as EKU OIDs, as chainSubjectCns,
    // u trustStatus, b alwaysAuthenticate, ay keyId, s keyType, u keyBits,
    // b canDerive, s pairing, ay keyIdentity. keyUsageBits/trustStatus are `u`;
    // the client localizes the KeyUsage bitmask and renders the trust verdict
    // (Unknown until evaluated).
    uint keyUsageBits = 0;
    uint trustStatus = 0;
    uint keyBits = 0;
    arg >> keyUsageBits >> c.extendedKeyUsageOids >> c.chainSubjectCns >> trustStatus >> c.alwaysAuthenticate >>
        c.keyId >> c.keyType >> keyBits >> c.canDerive >> c.pairing >> c.keyIdentity;
    c.keyBits = keyBits;
    c.keyUsageBits = keyUsageBits;
    c.trustStatus = trustStatus;
    arg.endStructure();

    // Pull the display fields out of the demarshaled field-groups. Each field
    // value is a D-Bus variant `v` (the agent wire is (ssv)); the string lives
    // inside it. Looked up by value, not through a found iterator: an absent
    // group or field reads as empty either way, and GCC's -Wnull-dereference
    // cannot prove a QMap iterator's node non-null in an optimised build.
    const auto text = [&fields](const QString& group, const QString& key) {
        return fields.value(group).value(key).value.variant().toString();
    };
    c.subjectCn = text(QStringLiteral("subject"), QStringLiteral("cn"));
    c.issuerCn = text(QStringLiteral("issuer"), QStringLiteral("cn"));
    c.notBefore = text(QStringLiteral("validity"), QStringLiteral("notBefore"));
    c.notAfter = text(QStringLiteral("validity"), QStringLiteral("notAfter"));
    const CertFieldGroupWire security = fields.value(QStringLiteral("security"));
    for (const CertFieldWire& field : security) {
        c.securityStatus.append(field.value.variant().toString());
    }
    // The convenience members above are an EXTRACTION, not a filter: the dict
    // itself is kept whole for the decode to surface, groups this build knows
    // nothing about included.
    c.fields = std::move(fields);
    return arg;
}

// (sh) struct marshalling for the SignBatch request's `a(sh) documents`.
QDBusArgument& operator<<(QDBusArgument& arg, const BatchDocumentWire& d)
{
    arg.beginStructure();
    arg << d.name << d.fd;
    arg.endStructure();
    return arg;
}
const QDBusArgument& operator>>(const QDBusArgument& arg, BatchDocumentWire& d)
{
    arg.beginStructure();
    arg >> d.name >> d.fd;
    arg.endStructure();
    return arg;
}

// (sha{sv}u) struct marshalling for Operation.SignBatch1's Result/GetResult rows.
QDBusArgument& operator<<(QDBusArgument& arg, const SignBatchRowWire& r)
{
    arg.beginStructure();
    arg << r.displayName << r.artifact << r.meta << r.errorCode;
    arg.endStructure();
    return arg;
}
const QDBusArgument& operator>>(const QDBusArgument& arg, SignBatchRowWire& r)
{
    arg.beginStructure();
    arg >> r.displayName >> r.artifact >> r.meta >> r.errorCode;
    arg.endStructure();
    return arg;
}

// (sbb) struct marshalling for Config1's `a(sbb) TslSources` property.
QDBusArgument& operator<<(QDBusArgument& arg, const TslSourceWire& s)
{
    arg.beginStructure();
    arg << s.url << s.isLotl << s.eager;
    arg.endStructure();
    return arg;
}
const QDBusArgument& operator>>(const QDBusArgument& arg, TslSourceWire& s)
{
    arg.beginStructure();
    arg >> s.url >> s.isLotl >> s.eager;
    arg.endStructure();
    return arg;
}

void ensureDBusMetatypes()
{
    static const bool done = [] {
        qDBusRegisterMetaType<AgentInterfaceProps>();
        qDBusRegisterMetaType<QMap<QDBusObjectPath, AgentInterfaceProps>>();
        qDBusRegisterMetaType<IdentityFieldWire>();
        qDBusRegisterMetaType<IdentityFieldGroupWire>();
        qDBusRegisterMetaType<IdentityFieldsWire>();
        qDBusRegisterMetaType<CertFieldWire>();
        qDBusRegisterMetaType<CertFieldGroupWire>();
        qDBusRegisterMetaType<CertFieldGroupsWire>();
        qDBusRegisterMetaType<CertInfoWire>();
        qDBusRegisterMetaType<CertListWire>();
        qDBusRegisterMetaType<PhotoMapWire>();
        qDBusRegisterMetaType<CredentialRecordsWire>();
        // The same type as CredentialRecordsWire, registered above; this adds
        // only its name, which QtDBus looks a reference out-parameter up by.
        qRegisterMetaType<KeyRecordsWire>("LibreSCRS::AgentClient::KeyRecordsWire");
        // `aay`: a PIN record's "protects". QtDBus marshals QByteArray and
        // QStringList natively, but a list of byte arrays only once registered.
        qDBusRegisterMetaType<QList<QByteArray>>();
        qDBusRegisterMetaType<BatchDocumentWire>();
        qDBusRegisterMetaType<BatchDocumentsWire>();
        qDBusRegisterMetaType<SignBatchRowWire>();
        qDBusRegisterMetaType<SignBatchRowsWire>();
        qDBusRegisterMetaType<TslSourceWire>();
        qDBusRegisterMetaType<TslSourcesWire>();
        return true;
    }();
    Q_UNUSED(done)
}

QVariantMap scrubObjectPaths(const QVariantMap& props)
{
    QVariantMap out;
    for (auto it = props.constBegin(); it != props.constEnd(); ++it) {
        if (it->metaType() == QMetaType::fromType<QDBusObjectPath>()) {
            out.insert(it.key(), qvariant_cast<QDBusObjectPath>(*it).path());
        } else {
            out.insert(it.key(), it.value());
        }
    }
    return out;
}

QVariantMap demarshalVariantMap(const QVariant& arg)
{
    if (arg.metaType().id() == qMetaTypeId<QDBusArgument>()) {
        QVariantMap map;
        arg.value<QDBusArgument>() >> map;
        return map;
    }
    return arg.toMap();
}

FdHandle toFdHandle(const QDBusUnixFileDescriptor& fd)
{
    if (!fd.isValid()) {
        return {};
    }
    // O_CLOEXEC dup: the descriptor must never leak into a child the consumer
    // spawns (the payloads are PII / signed artifacts).
    return FdHandle{::fcntl(fd.fileDescriptor(), F_DUPFD_CLOEXEC, 0)};
}

FieldGroup toFieldGroup(const QString& groupKey, const IdentityFieldGroupWire& fields)
{
    FieldGroup group;
    group.key = groupKey;
    for (auto fieldIt = fields.constBegin(); fieldIt != fields.constEnd(); ++fieldIt) {
        const IdentityFieldWire& wireField = fieldIt.value();
        Field field;
        field.key = fieldIt.key();
        field.extra.insert(kFieldExtraLabelKey, wireField.labelKey);
        field.extra.insert(kFieldExtraLabelFallback, wireField.labelFallback);
        field.extra.insert(kFieldExtraType, wireField.type);
        const QVariant value = wireField.value.variant();
        if (wireField.type == kFieldTypeBinary) {
            // Binary payloads (raw photo bytes etc.) are not display text:
            // the bytes ride `detail`, the display value stays empty.
            field.detail = value.toByteArray();
        } else {
            field.value = value.toString();
        }
        group.fields.append(std::move(field));
    }
    return group;
}

QList<FieldGroup> toFieldGroups(const IdentityFieldsWire& fields)
{
    QList<FieldGroup> groups;
    for (auto groupIt = fields.constBegin(); groupIt != fields.constEnd(); ++groupIt) {
        groups.append(toFieldGroup(groupIt.key(), groupIt.value()));
    }
    return groups;
}

std::optional<QList<CertificateInfo>> toCertificateInfos(const CertListWire& certs)
{
    QList<CertificateInfo> out;
    out.reserve(certs.size());
    for (const CertInfoWire& wire : certs) {
        CertificateInfo info;
        info.id = wire.certId;
        info.signingCapable = wire.signingCapable;
        info.subject = wire.subjectCn;
        info.issuer = wire.issuerCn;
        info.notBefore = QDateTime::fromString(wire.notBefore, Qt::ISODate);
        info.notAfter = QDateTime::fromString(wire.notAfter, Qt::ISODate);
        // Wire trust verdict -> the client-facing display set. The wire's three
        // untrusted causes (untrusted root / broken chain / invalid cert)
        // collapse to Untrusted; the raw value rides `extra` for consumers
        // that render the cause. Revoked (5) maps to the client's own Revoked
        // case; OfflineUnverified (6) and any value this build does not yet
        // know about both collapse to Unknown -- the finer "why unknown"
        // distinction rides securityStatus below for a consumer that cares.
        switch (wire.trustStatus) {
        case 0U:
            info.trust = TrustStatus::Trusted;
            break;
        case 1U:
        case 2U:
        case 3U:
            info.trust = TrustStatus::Untrusted;
            break;
        case 4U:
            info.trust = TrustStatus::Expired;
            break;
        case 5U:
            info.trust = TrustStatus::Revoked;
            break;
        default:
            info.trust = TrustStatus::Unknown;
            break;
        }
        info.securityStatus = wire.securityStatus;
        // Certificate metadata: TYPED members, and deliberately NOT also an
        // `extra` entry -- one source of truth, so a consumer cannot read a
        // duplicate that nothing keeps in step. The socket transport's own
        // toCertificateInfos populates the same three members from its wire
        // shape; the shared parity scenario asserts both against one body.
        info.keyUsageBits = wire.keyUsageBits;
        info.extendedKeyUsageOids = wire.extendedKeyUsageOids;
        info.chainSubjectCns = wire.chainSubjectCns;
        // The pairing and the key on offer, by the rule both transports share
        // (KeyRecords.h): a token this build does not know offers nothing; a
        // malformed entry refuses the whole result, as the socket codec
        // refuses the frame.
        const std::optional<CertificateKey> key = certificateKeyOf(wire.pairing, wire.keyIdentity);
        if (!key) {
            return std::nullopt;
        }
        info.pairing = key->pairing;
        info.keyIdentity = key->keyIdentity;
        // The grouped fields dict, whole. The typed members above are the four
        // cells a caller needs without knowing the group vocabulary; a viewer
        // needs the rest -- serial, version, DN components, public-key detail,
        // SKI/AKI, basic constraints, SAN/IAN, CRL DPs, AIA, policies and every
        // remaining extension -- and all of it has been arriving here and being
        // dropped. Shape single-sourced with the socket transport, which walks
        // its own container into the same builder.
        CertFieldsExtra fieldsExtra;
        for (auto group = wire.fields.constBegin(); group != wire.fields.constEnd(); ++group) {
            for (auto cell = group->constBegin(); cell != group->constEnd(); ++cell) {
                fieldsExtra.add(group.key(), cell.key(), cell->labelKey, cell->labelFallback,
                                cell->value.variant().toString());
            }
        }
        info.qualifiedESignature = fieldsExtra.qualifiedESignature();
        fieldsExtra.installInto(info.extra);
        out.append(std::move(info));
    }
    return out;
}

std::vector<PhotoItem> toPhotoItems(const PhotoMapWire& photos)
{
    std::vector<PhotoItem> out;
    out.reserve(static_cast<std::size_t>(photos.size()));
    for (auto it = photos.constBegin(); it != photos.constEnd(); ++it) {
        PhotoItem item;
        item.key = it.key();
        item.fd = toFdHandle(it.value());
        out.push_back(std::move(item));
    }
    return out;
}

std::vector<BatchSignRow> toBatchSignRows(const SignBatchRowsWire& rows)
{
    std::vector<BatchSignRow> out;
    out.reserve(static_cast<std::size_t>(rows.size()));
    for (const SignBatchRowWire& row : rows) {
        BatchSignRow item;
        item.displayName = row.displayName;
        item.artifact = toFdHandle(row.artifact);
        item.meta = row.meta;
        item.error = static_cast<ErrorCode>(row.errorCode);
        out.push_back(std::move(item));
    }
    return out;
}

std::optional<QList<KeyInfo>> toKeyInfos(const KeyRecordsWire& keys)
{
    QList<KeyInfo> out;
    out.reserve(keys.size());
    for (const QVariantMap& record : keys) {
        std::optional<KeyInfo> key = keyInfoFromRecord(record);
        if (!key) {
            return std::nullopt;
        }
        out.append(std::move(*key));
    }
    return out;
}

std::optional<CredentialList> toCredentialList(const CredentialRecordsWire& records)
{
    CredentialList out;
    out.reserve(records.size());
    for (QVariantMap record : records) {
        // `protects` is an `aay` inside the record's `a{sv}`: it arrives as a
        // QDBusArgument, which the public parser does not read. Demarshalled
        // here into the byte-array list the socket transport hands over too.
        const auto protects = record.constFind(QStringLiteral("protects"));
        if (protects != record.constEnd() && protects->metaType() == QMetaType::fromType<QDBusArgument>()) {
            const auto arg = protects->value<QDBusArgument>();
            if (arg.currentSignature() != QLatin1String("aay")) {
                return std::nullopt;
            }
            QList<QByteArray> keys;
            arg >> keys;
            record.insert(QStringLiteral("protects"), QVariant::fromValue(keys));
        }
        if (!credentialRecordIsWellFormed(record)) {
            return std::nullopt;
        }
        out.append(CredentialRecord::fromVariantMap(record));
    }
    return out;
}

} // namespace LibreSCRS::AgentClient
