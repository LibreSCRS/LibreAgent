// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Every request round-trips through the typed model and the canonical CBOR wire
// (parseRequest(encode(toCbor(env))) == env). Reply/event builders produce the
// reconciled shapes. Malformed / unknown requests fail closed.
//
// This binary doubles as the cross-implementation fixture generator for the
// LibreMac Swift client's decode tests: run with `--dump-fixtures <dir>` to
// write the canonical FRAME BODY bytes (CBOR only, no 8-byte frame header) of
// one instance of every reply/event shape to `<dir>/<ShapeName>.cbor`, instead
// of running the gtest suite. See dumpFixtures() below.
#include <LibreSCRS/Agent/wire/Messages.h>

#include <gtest/gtest.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string_view>
#include <vector>

using namespace LibreSCRS::Agent::Wire;

namespace {

// Encode an envelope to canonical frame bytes, then parse it back.
std::expected<RequestEnvelope, WireError> roundTrip(const RequestEnvelope& env)
{
    const std::vector<std::uint8_t> bytes = toCbor(env).encode();
    return parseRequest(bytes);
}

void expectStable(const RequestEnvelope& env)
{
    const auto parsed = roundTrip(env);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(*parsed, env);
    // Byte-stable: re-encoding the parsed envelope reproduces the same bytes.
    EXPECT_EQ(toCbor(*parsed).encode(), toCbor(env).encode());
}

// A key identity as the wire carries it: 32 bytes.
const std::vector<std::uint8_t> kKey(32, 0x11);

LibreSCRS::Agent::KeyIdentityBytes keyIdentity(std::uint8_t fill)
{
    LibreSCRS::Agent::KeyIdentityBytes id{};
    id.fill(fill);
    return id;
}

// A credential record with EVERY optional present (exercises all 17 wire keys).
CredentialRecord makeFullCredentialRecord()
{
    CredentialRecord rec;
    rec.id = "sign:0x92";
    rec.label = "Signing PIN";
    rec.kind = "sign";
    rec.state = "operational";
    rec.retriesLeft = 3;
    rec.retriesMax = 3;
    rec.usesLeft = 5;
    rec.usesMax = 20;
    rec.unblocksLeft = 10;
    rec.canChange = true;
    rec.unblockable = true;
    rec.activatable = true;
    rec.recovery = "holderViaPuk";
    rec.protects = {keyIdentity(0x11), keyIdentity(0x22)};
    rec.unblockedBy = "0x93";
    rec.blockedGuidanceKey = "guidance.blocked.key";
    rec.blockedGuidanceFallback = "Blocked; contact issuer";
    return rec;
}

// A credential record with EVERY optional absent (only the 9 required keys).
CredentialRecord makeBareCredentialRecord()
{
    CredentialRecord rec;
    rec.id = "unknown:0x00";
    rec.label = "";
    rec.kind = "unknown";
    rec.state = "unknown";
    rec.recovery = "unknown";
    // all optionals nullopt (default); all bools false (default)
    return rec;
}

TEST(MessagesRoundTrip, EveryRequestType)
{
    expectStable({1, Hello{1}});
    expectStable({3, GetState{}});
    expectStable({4, ReadIdentity{"reader/0:card/0"}});
    expectStable({5, GetPhoto{"reader/0:card/0"}});
    expectStable({6, ReadCertificates{"reader/0:card/0"}});
    expectStable({20, ReadTokenInfo{"reader/0:card/0"}});
    expectStable({7, Sign{"card/0", "abc123", 0,
                          SignOpts{"pades", "b-lt", "enveloped", true, std::string("Doc"), std::string("why"),
                                   std::string("Belgrade")}}});
    expectStable({8, Sign{"card/0", "abc123", 2,
                          SignOpts{"auto", "b-b", "auto", std::nullopt, std::nullopt, std::nullopt, std::nullopt}}});
    // tsaUrl + visualSignature (nested map) round-trip byte-stable.
    expectStable({21, Sign{"card/0", "abc123", 0,
                           SignOpts{"pades", "b-t", "enveloped", std::nullopt, std::nullopt, std::nullopt, std::nullopt,
                                    std::string("https://tsa.example.com/ts"),
                                    VisualSignatureOpts{1, 10.5, 20.25, 150.0, 60.0, "Signed by {cn}"}}}});
    expectStable(
        {22, SignBatch{"card/0",
                       "abc123",
                       {BatchDocument{"invoice-1.pdf", 0}, BatchDocument{"invoice-2.pdf", 1}},
                       SignOpts{"pades", "b-b", "enveloped", std::nullopt, std::nullopt, std::nullopt, std::nullopt}}});
    expectStable({9, GetCertDer{"reader/0", "certid"}});
    expectStable({10, GetConfig{}});
    expectStable({11, SetConfig{"DefaultLevel", CborValue(std::string("b-t"))}});
    expectStable({12, ResetConfig{"TsaUrls"}});
    expectStable({13, CancelOp{42}});
    expectStable({14, GetSignResult{42}});
    expectStable({15, PkLogin{"reader/0"}});
    expectStable({16, PkLogout{"reader/0"}});
    expectStable({24, PkLoginState{"reader/0"}});
    expectStable({17, PkPublicKey{"reader/0", kKey}});
    expectStable({18, PkSignRaw{"reader/0", kKey, "rsa-pkcs", {0xDE, 0xAD}}});
    expectStable({19, PkDecrypt{"reader/0", kKey, "rsa-pkcs", {0xBE, 0xEF}}});
    expectStable({23, PkDerive{"reader/0", kKey, std::vector<std::uint8_t>(97, 0x04)}});
}

TEST(MessagesRoundTrip, HelloWantsEventsRoundTripsAndDefaultsTrue)
{
    // An explicit opt-out survives the round trip byte-stably.
    expectStable({7, Hello{7, false}});

    // A Hello with no such key means the client wants events: that is what
    // every client sent before the key existed, and what they still send.
    const std::vector<std::uint8_t> bytes = toCbor(RequestEnvelope{8, Hello{7}}).encode();
    const auto parsed = parseRequest(bytes);
    ASSERT_TRUE(parsed.has_value());
    const auto* hello = std::get_if<Hello>(&parsed->body);
    ASSERT_NE(hello, nullptr);
    EXPECT_TRUE(hello->wantsEvents) << "an absent key decodes as the old behaviour";

    // The encoder omits the key in that case, so a client that wants events
    // puts no new bytes on the wire.
    EXPECT_EQ(bytes, toCbor(RequestEnvelope{8, Hello{7, true}}).encode());
    EXPECT_NE(bytes, toCbor(RequestEnvelope{8, Hello{7, false}}).encode());
}

TEST(MessagesRoundTrip, SetConfigCarriesAnyValue)
{
    // The `value` field is `any` — an array here — and survives round-trip.
    CborValue::Array tsl;
    tsl.push_back(CborValue(std::string("https://example/tl.xml")));
    expectStable({20, SetConfig{"TsaUrls", CborValue(std::move(tsl))}});
}

TEST(MessagesRoundTrip, CredentialManagementRequestsRoundTrip)
{
    expectStable({30, ListCredentials{"reader/0:card/0"}});
    // ManagePin with activateKey ABSENT (verb "change").
    expectStable({31, ManagePin{"reader/0:card/0", "sign:0x92", "change", std::nullopt}});
    // ManagePin with activateKey PRESENT (verb "activate_pin").
    expectStable({32, ManagePin{"reader/0:card/0", "0x01", "activate_pin", kKey}});
    expectStable({34, ActivateSigningKey{"reader/0:card/0", kKey}});
}

// Card-independent visual-signature layout preview requests.
TEST(MessagesRoundTrip, LayoutRequestsRoundTrip)
{
    expectStable({35, LayoutVisual{"Signed by\nJohn Doe", 10.5, 20.25, 150.0, 60.0}});
    // Serbian Cyrillic UTF-8 text round-trips byte-stable.
    expectStable({36, LayoutVisual{"Потписао\nНемања", 0.0, 0.0, 200.0, 50.0}});
    // A tiny (but still positive) box — the caller's isValidLayoutRect gate
    // admits this; whether the RESULT is clipped is an LM/agent concern, not
    // this wire's (VisualLayoutServiceTest exercises the clipped==true case).
    expectStable({37, LayoutVisual{"Hello World", 0.0, 0.0, 4.0, 50.0}});
    expectStable({38, GetAppearanceFont{}});
}

// Config1.ImportCscaMasterList: one fd-index and nothing else, exactly like
// Sign's `in`. Two cases because a zero index and a non-zero one encode to
// different byte widths and a codec that hardcoded either would still pass one
// of them.
TEST(MessagesRoundTrip, ImportCscaMasterListRoundTrips)
{
    expectStable({39, ImportCscaMasterList{0}});
    expectStable({40, ImportCscaMasterList{3}});
}

// Tolerant decode: an unknown EXTRA map key inside a known request is ignored
// (mirrors the wire-wide tolerant decode; the parsed body drops the extra key).
TEST(MessagesRoundTrip, IgnoresUnknownRequestMapKeys)
{
    CborValue::Map m;
    m.emplace("t", CborValue("ManagePin"));
    m.emplace("req", CborValue::uint(7));
    m.emplace("card", CborValue(std::string("reader/0:card/0")));
    m.emplace("pinId", CborValue(std::string("sign:0x92")));
    m.emplace("verb", CborValue(std::string("change")));
    m.emplace("futureField", CborValue(std::string("ignored"))); // unknown extra key
    const auto r = parseRequest(CborValue(std::move(m)).encode());
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(r->req, 7u);
    ASSERT_TRUE(std::holds_alternative<ManagePin>(r->body));
    EXPECT_EQ(std::get<ManagePin>(r->body), (ManagePin{"reader/0:card/0", "sign:0x92", "change", std::nullopt}));
}

// The two credential-management named errors carry their exact wire names.
TEST(MessagesRoundTrip, SyncErrorNamesForCredentialErrors)
{
    EXPECT_EQ(syncErrorName(SyncError::UnknownCredential), "UnknownCredential");
    EXPECT_EQ(syncErrorName(SyncError::InvalidRequest), "InvalidRequest");

    const auto reply = makeErrorReply(7, ErrInfo{SyncError::UnknownCredential, std::nullopt, std::nullopt});
    const auto* err = reply.find("err");
    ASSERT_NE(err, nullptr);
    ASSERT_NE(err->find("name"), nullptr);
    EXPECT_EQ(*err->find("name")->asText(), "UnknownCredential");
    EXPECT_EQ(err->find("code"), nullptr); // named error, never numeric
}

// An Ok listing result: two records, one with every optional present (17 keys)
// and one with every optional absent (only the 9 required keys). The agent only
// ENCODES results, so this inspects the built frame (no decode side).
TEST(MessagesRoundTrip, CredentialsResultOkListingEncodesEveryRecordKey)
{
    CredentialsResult listing;
    listing.result.outcome = CredentialOutcome::Ok;
    listing.result.blocked = false;
    listing.records = {makeFullCredentialRecord(), makeBareCredentialRecord()};

    const CborValue c = toCbor(OpResultReady{40, listing});
    EXPECT_EQ(*c.find("t")->asText(), "OpResultReady");
    const auto* result = c.find("result");
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(*result->find("kind")->asText(), "Credentials");

    // cred-result: outcome "ok", blocked written, optional numerics omitted.
    const auto* cr = result->find("result");
    ASSERT_NE(cr, nullptr);
    EXPECT_EQ(*cr->find("outcome")->asText(), "ok");
    ASSERT_NE(cr->find("blocked"), nullptr);
    EXPECT_EQ(cr->find("blocked")->asBool(), false);
    EXPECT_EQ(cr->find("retriesLeft"), nullptr);

    const auto* records = result->find("records");
    ASSERT_NE(records, nullptr);
    ASSERT_NE(records->asArray(), nullptr);
    ASSERT_EQ(records->asArray()->size(), 2u);

    // Record 0: every key present.
    const auto& full = (*records->asArray())[0];
    ASSERT_NE(full.asMap(), nullptr);
    EXPECT_EQ(full.asMap()->size(), 17u);
    EXPECT_EQ(*full.find("id")->asText(), "sign:0x92");
    EXPECT_EQ(*full.find("kind")->asText(), "sign");
    EXPECT_EQ(*full.find("state")->asText(), "operational");
    EXPECT_EQ(full.find("retriesLeft")->asUInt(), 3u);
    EXPECT_EQ(full.find("canChange")->asBool(), true);
    EXPECT_EQ(*full.find("recovery")->asText(), "holderViaPuk");
    EXPECT_EQ(*full.find("blockedGuidanceKey")->asText(), "guidance.blocked.key");
    EXPECT_EQ(*full.find("unblockedBy")->asText(), "0x93");

    // Record 1: only the 9 required keys; every optional omitted.
    const auto& bare = (*records->asArray())[1];
    ASSERT_NE(bare.asMap(), nullptr);
    EXPECT_EQ(bare.asMap()->size(), 9u);
    for (const char* omitted : {"retriesLeft", "retriesMax", "usesLeft", "usesMax", "unblocksLeft", "unblockedBy",
                                "blockedGuidanceKey", "blockedGuidanceFallback"}) {
        EXPECT_EQ(bare.find(omitted), nullptr) << "expected optional key '" << omitted << "' to be omitted";
    }
    // Required keys present even when default-valued.
    EXPECT_EQ(*bare.find("kind")->asText(), "unknown");
    EXPECT_EQ(bare.find("canChange")->asBool(), false);
}

// A failed mutation: outcome invalidPin, retriesLeft=2, blocked=false, records=[].
TEST(MessagesRoundTrip, CredentialsResultFailedMutationEncoding)
{
    CredentialsResult failed;
    failed.result.outcome = CredentialOutcome::InvalidPin;
    failed.result.retriesLeft = 2;
    failed.result.blocked = false;

    const CborValue c = toCbor(OpResultReady{41, failed});
    const auto* result = c.find("result");
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(*result->find("kind")->asText(), "Credentials");
    const auto* cr = result->find("result");
    ASSERT_NE(cr, nullptr);
    EXPECT_EQ(*cr->find("outcome")->asText(), "invalidPin");
    EXPECT_EQ(cr->find("retriesLeft")->asUInt(), 2u);
    EXPECT_EQ(cr->find("blocked")->asBool(), false);
    // A mutation carries an always-present (empty) records array.
    const auto* records = result->find("records");
    ASSERT_NE(records, nullptr);
    ASSERT_NE(records->asArray(), nullptr);
    EXPECT_TRUE(records->asArray()->empty());
}

TEST(MessagesRoundTrip, RejectsUnknownTag)
{
    CborValue::Map m;
    m.emplace("t", CborValue("Nope"));
    m.emplace("req", CborValue::uint(1));
    const auto r = parseRequest(CborValue(std::move(m)).encode());
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), WireError::UnknownMessage);
}

TEST(MessagesRoundTrip, RejectsMissingTag)
{
    CborValue::Map m;
    m.emplace("req", CborValue::uint(1));
    const auto r = parseRequest(CborValue(std::move(m)).encode());
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), WireError::NoTag);
}

TEST(MessagesRoundTrip, RejectsMissingRequiredField)
{
    CborValue::Map m;
    m.emplace("t", CborValue("ReadIdentity")); // no "card"
    m.emplace("req", CborValue::uint(1));
    const auto r = parseRequest(CborValue(std::move(m)).encode());
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), WireError::MissingField);
}

// The mechanism travels with the bytes, as the caller named it.
TEST(MessagesRoundTrip, PkSignRawCarriesItsMechanism)
{
    expectStable({30, PkSignRaw{"reader/0", kKey, "ecdsa", std::vector<std::uint8_t>(48, 0xAB)}});
    expectStable({31, PkSignRaw{"reader/0", kKey, "sha256-rsa-pkcs", {0x01}}});
    expectStable({32, PkSignRaw{"reader/0", kKey, "rsa-pss-sha256", std::vector<std::uint8_t>(32, 0xAB)}});
    expectStable({33, PkSignRaw{"reader/0", kKey, "rsa-pss-sha384", std::vector<std::uint8_t>(48, 0xAB)}});
    expectStable({34, PkSignRaw{"reader/0", kKey, "rsa-pss-sha512", std::vector<std::uint8_t>(64, 0xAB)}});
}

// The raw operations name their key by its identity under `key`; a request
// that still names a certificate under `cert` is missing its key and is not
// run as anything. A key of another length is carried as it came: the agent
// refuses it as InvalidRequest before the card is read, which a frame it could
// not parse would not allow.
TEST(MessagesRoundTrip, PkSignRawCarriesKeyNotCert)
{
    const CborValue encoded = toCbor(RequestEnvelope{1, PkSignRaw{"r", kKey, "rsa-pkcs", {0x01}}});
    ASSERT_NE(encoded.find("key"), nullptr);
    ASSERT_NE(encoded.find("key")->asBytes(), nullptr) << "the identity is a byte string";
    EXPECT_EQ(*encoded.find("key")->asBytes(), kKey);
    EXPECT_EQ(encoded.find("cert"), nullptr) << "no certificate names the key";

    for (const char* tag : {"Pkcs11.PublicKey", "Pkcs11.SignRaw", "Pkcs11.Decrypt", "Pkcs11.Derive"}) {
        CborValue::Map m;
        m.emplace("t", CborValue(tag));
        m.emplace("req", CborValue::uint(1));
        m.emplace("reader", CborValue("r"));
        m.emplace("cert", CborValue(std::string(64, 'a')));
        m.emplace("mech", CborValue("rsa-pkcs"));
        m.emplace("data", CborValue(std::vector<std::uint8_t>{0x01}));
        const auto old = parseRequest(CborValue(m).encode());
        ASSERT_FALSE(old.has_value()) << tag << ": an older client's request";
        EXPECT_EQ(old.error(), WireError::MissingField) << tag;

        m.emplace("key", CborValue(std::string(64, 'a')));
        const auto text = parseRequest(CborValue(m).encode());
        ASSERT_FALSE(text.has_value()) << tag << ": a key named in text";
        EXPECT_EQ(text.error(), WireError::WrongType) << tag;
    }
    const std::vector<std::uint8_t> shorter(31, 0x11);
    expectStable({2, PkSignRaw{"r", shorter, "rsa-pkcs", {0x01}}});
    expectStable({3, PkPublicKey{"r", {}}});
}

// activateKey names a key by its identity, as a byte string.
TEST(MessagesRoundTrip, ManagePinActivateKeyIsThirtyTwoBytes)
{
    const CborValue encoded = toCbor(RequestEnvelope{1, ManagePin{"c", "0x01", "activate_pin", kKey}});
    ASSERT_NE(encoded.find("activateKey"), nullptr);
    ASSERT_NE(encoded.find("activateKey")->asBytes(), nullptr);
    EXPECT_EQ(encoded.find("activateKey")->asBytes()->size(), 32u);
    expectStable({1, ManagePin{"c", "0x01", "activate_pin", kKey}});
    expectStable({2, ManagePin{"c", "0x01", "change", std::nullopt}});
    // Another length parses: the entry check refuses it as InvalidRequest.
    expectStable({3, ManagePin{"c", "0x01", "activate_pin", std::vector<std::uint8_t>(31, 0x11)}});
}

// The old type of activateKey -- a bool -- is a malformed frame: the
// connection is closed without a reply, never read as "no key".
TEST(MessagesRoundTrip, ManagePinActivateKeyBoolIsWrongType)
{
    for (const bool value : {true, false}) {
        CborValue::Map m;
        m.emplace("t", CborValue("ManagePin"));
        m.emplace("req", CborValue::uint(1));
        m.emplace("card", CborValue("c"));
        m.emplace("pinId", CborValue("0x01"));
        m.emplace("verb", CborValue("activate_pin"));
        m.emplace("activateKey", CborValue(value));
        const auto r = parseRequest(CborValue(std::move(m)).encode());
        ASSERT_FALSE(r.has_value()) << value;
        EXPECT_EQ(r.error(), WireError::WrongType) << value;
    }
}

// ActivateSigningKey names its key; a request without one is malformed.
TEST(MessagesRoundTrip, ActivateSigningKeyRequiresKey)
{
    CborValue::Map m;
    m.emplace("t", CborValue("ActivateSigningKey"));
    m.emplace("req", CborValue::uint(1));
    m.emplace("card", CborValue("c"));
    const auto without = parseRequest(CborValue(m).encode());
    ASSERT_FALSE(without.has_value());
    EXPECT_EQ(without.error(), WireError::MissingField);
    m.emplace("key", CborValue(true));
    const auto wrongType = parseRequest(CborValue(m).encode());
    ASSERT_FALSE(wrongType.has_value());
    EXPECT_EQ(wrongType.error(), WireError::WrongType);
    expectStable({2, ActivateSigningKey{"c", kKey}});
}

// The PIN's state once the attempt is over rides the result when the agent
// knows it, as a cred-state token, and is absent otherwise.
TEST(MessagesRoundTrip, CredResultPinStateAfterRoundTrips)
{
    CredentialsResult result;
    result.result.outcome = CredentialOutcome::KeyActivationFailed;
    result.result.pinStateAfter = "operational";
    const CborValue known = toCbor(OpResultReady{1, result});
    const auto* cr = known.find("result")->find("result");
    ASSERT_NE(cr, nullptr);
    ASSERT_NE(cr->find("pinStateAfter"), nullptr);
    EXPECT_EQ(*cr->find("pinStateAfter")->asText(), "operational");

    result.result.pinStateAfter.reset();
    const CborValue unknown = toCbor(OpResultReady{2, result});
    EXPECT_EQ(unknown.find("result")->find("result")->find("pinStateAfter"), nullptr);
}

// A PIN record lists the keys it protects by identity and names the PIN that
// unblocks it; nothing about one key's activation rides it any more.
TEST(MessagesRoundTrip, CredRecordHasProtectsAndNoKeyActivation)
{
    CredentialsResult listing;
    listing.result.outcome = CredentialOutcome::Ok;
    listing.records = {makeFullCredentialRecord(), makeBareCredentialRecord()};
    const CborValue c = toCbor(OpResultReady{3, listing});
    const auto& records = *c.find("result")->find("records")->asArray();
    for (const auto& record : records) {
        for (const auto& entry : *record.asMap()) {
            EXPECT_FALSE(entry.first.starts_with("keyActivation")) << entry.first;
        }
        ASSERT_NE(record.find("protects"), nullptr) << "protects is always written";
        ASSERT_NE(record.find("protects")->asArray(), nullptr);
    }
    const auto& protects = *records[0].find("protects")->asArray();
    ASSERT_EQ(protects.size(), 2u);
    for (const auto& key : protects) {
        ASSERT_NE(key.asBytes(), nullptr);
        EXPECT_EQ(key.asBytes()->size(), 32u);
    }
    EXPECT_EQ(*protects[1].asBytes(), std::vector<std::uint8_t>(32, 0x22));
    EXPECT_TRUE(records[1].find("protects")->asArray()->empty());
    EXPECT_EQ(*records[0].find("unblockedBy")->asText(), "0x93");
    EXPECT_EQ(records[1].find("unblockedBy"), nullptr);
}

// mech is required: a tolerant decoder skips keys it does not know, so a
// mechanism added later would otherwise run as whatever an older agent ran.
TEST(MessagesRoundTrip, PkSignRawWithoutAMechanismIsMissingField)
{
    for (const char* tag : {"Pkcs11.SignRaw", "Pkcs11.Decrypt"}) {
        CborValue::Map m;
        m.emplace("t", CborValue(tag));
        m.emplace("req", CborValue::uint(1));
        m.emplace("reader", CborValue("r"));
        m.emplace("key", CborValue(kKey));
        m.emplace("data", CborValue(std::vector<std::uint8_t>{0x01}));
        const auto r = parseRequest(CborValue(std::move(m)).encode());
        ASSERT_FALSE(r.has_value()) << tag;
        EXPECT_EQ(r.error(), WireError::MissingField) << tag;
    }
}

// A mechanism is a token, never a number: a mech of another CBOR type is
// refused by the decoder rather than read as some default.
TEST(MessagesRoundTrip, AMechanismOfTheWrongTypeIsWrongType)
{
    for (const char* tag : {"Pkcs11.SignRaw", "Pkcs11.Decrypt"}) {
        CborValue::Map m;
        m.emplace("t", CborValue(tag));
        m.emplace("req", CborValue::uint(1));
        m.emplace("reader", CborValue("r"));
        m.emplace("key", CborValue(kKey));
        m.emplace("mech", CborValue::uint(1));
        m.emplace("data", CborValue(std::vector<std::uint8_t>{0x01}));
        const auto r = parseRequest(CborValue(std::move(m)).encode());
        ASSERT_FALSE(r.has_value()) << tag;
        EXPECT_EQ(r.error(), WireError::WrongType) << tag;
    }
}

TEST(MessagesRoundTrip, RejectsWrongFieldType)
{
    CborValue::Map m;
    m.emplace("t", CborValue("CancelOp"));
    m.emplace("req", CborValue::uint(1));
    m.emplace("op", CborValue(std::string("not-a-number")));
    const auto r = parseRequest(CborValue(std::move(m)).encode());
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), WireError::WrongType);
}

TEST(MessagesRoundTrip, RejectsNonCanonicalOrGarbageBytes)
{
    const std::vector<std::uint8_t> garbage{0xff, 0x00, 0x9f};
    const auto r = parseRequest(garbage);
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), WireError::NotDecodable);
}

TEST(MessagesRoundTrip, RejectsNonMapTopLevel)
{
    const auto r = parseRequest(CborValue::uint(7).encode());
    ASSERT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), WireError::NotAMap);
}

// --- reply / event shape checks (agent builds these; the client decodes) -----

TEST(MessagesRoundTrip, ErrorReplyCarriesNumericOrNamedError)
{
    const auto numeric = makeErrorReply(5, ErrInfo{ErrorCode::CardRemoved, std::nullopt, std::nullopt});
    const auto* nm = numeric.find("err");
    ASSERT_NE(nm, nullptr);
    ASSERT_NE(nm->find("code"), nullptr);
    EXPECT_EQ(nm->find("code")->asUInt(), static_cast<std::uint64_t>(ErrorCode::CardRemoved));
    EXPECT_EQ(numeric.find("req")->asUInt(), 5u);

    const auto named = makeErrorReply(6, ErrInfo{SyncError::UnknownCard, std::string("k"), std::string("f")});
    const auto* nmd = named.find("err");
    ASSERT_NE(nmd, nullptr);
    ASSERT_NE(nmd->find("name"), nullptr);
    EXPECT_EQ(*nmd->find("name")->asText(), "UnknownCard");
    EXPECT_EQ(nmd->find("code"), nullptr); // one or the other, never both
}

TEST(MessagesRoundTrip, SignResultEventCarriesFdIndexNotBytes)
{
    OpResultReady ev{9, SignResult{0, SignMeta{"pades", "b-lta", true, false}}};
    const CborValue c = toCbor(ev);
    EXPECT_EQ(*c.find("t")->asText(), "OpResultReady");
    const auto* result = c.find("result");
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(*result->find("kind")->asText(), "Sign");
    // artifact is an fd-index (uint), never inline bytes.
    ASSERT_NE(result->find("artifact"), nullptr);
    EXPECT_TRUE(result->find("artifact")->asUInt().has_value());
}

// Card-state's cardType/atr are OPTIONAL keys, encoded only when known
// (empty-until-known semantics; never an empty-string key). This is the first
// real byte growth of this wire -- everything else on it is append-only in
// SHAPE but every existing fixture stayed byte-identical.
TEST(MessagesRoundTrip, CardStateOmitsCardTypeAndAtrWhenUnset)
{
    const CborValue c = toCbor(CardAdded{CardState{"c1", "r1", 0x3, PreReadAuth::Can}});
    const auto* card = c.find("card");
    ASSERT_NE(card, nullptr);
    EXPECT_EQ(card->find("cardType"), nullptr);
    EXPECT_EQ(card->find("atr"), nullptr);
}

TEST(MessagesRoundTrip, CardStateEncodesCardTypeAndAtrWhenSet)
{
    CardState cs{"c1", "r1", 0x3, PreReadAuth::Can};
    cs.cardType = "SRB-eID";
    cs.atr = "3B7F96000080318065B085040132900085";
    const CborValue c = toCbor(CardAdded{cs});
    const auto* card = c.find("card");
    ASSERT_NE(card, nullptr);
    ASSERT_NE(card->find("cardType"), nullptr);
    EXPECT_EQ(*card->find("cardType")->asText(), "SRB-eID");
    ASSERT_NE(card->find("atr"), nullptr);
    EXPECT_EQ(*card->find("atr")->asText(), "3B7F96000080318065B085040132900085");
}

// The GetConfig reply exactly as the macOS socket frontend builds it: nine
// entries, one an array of maps, one an array of text. That reply's encoding
// faulted on macOS inside this map's copy -- and this case is the measurement
// that says the encoding is NOT why. It passes under ASan and UBSan on
// libstdc++ and on libc++ alike, which is what retired the reading that blamed
// `Map`'s incomplete value type. The fault itself is still open, and needs what
// this case deliberately does not have: a real config store, a dispatch queue,
// and Apple's own libc++.
//
// It stays because the shape is worth pinning either way -- a nested map inside
// an array inside a map is the deepest thing the config reply carries.
TEST(MessagesRoundTrip, ConfigReplyWithEveryEntryKindEncodes)
{
    ConfigReply reply;
    reply.entries.emplace("DefaultLevel", CborValue(std::string("b-b")));
    {
        CborValue::Array urls;
        urls.emplace_back(CborValue(std::string("https://tsa.example.com")));
        urls.emplace_back(CborValue(std::string("https://tsa.other.com")));
        reply.entries.emplace("TsaUrls", CborValue(std::move(urls)));
    }
    reply.entries.emplace("LastTsaUrl", CborValue(std::string("https://tsa.example.com")));
    {
        CborValue::Array sources;
        for (int i = 0; i < 3; ++i) {
            CborValue::Map m;
            m.emplace("url", CborValue(std::string("https://tl.example.com/lotl.xml")));
            m.emplace("isLotl", CborValue(true));
            m.emplace("eager", CborValue(false));
            sources.emplace_back(CborValue(std::move(m)));
        }
        reply.entries.emplace("TslSources", CborValue(std::move(sources)));
    }
    reply.entries.emplace("TslCacheDir", CborValue(std::string("/var/cache/tsl")));
    reply.entries.emplace("DefaultReason", CborValue(std::string()));
    reply.entries.emplace("DefaultLocation", CborValue(std::string()));

    const CborValue msg = makeReply(7, reply);
    const auto bytes = msg.encode();
    EXPECT_FALSE(bytes.empty());

    const CborValue* entries = msg.find("entries");
    ASSERT_NE(entries, nullptr);
    ASSERT_NE(entries->asMap(), nullptr);
    EXPECT_EQ(entries->asMap()->size(), 7u);
}

TEST(MessagesRoundTrip, EveryEventEncodesWithItsTag)
{
    EXPECT_EQ(*toCbor(ReaderAdded{ReaderState{"r", "n", false, std::nullopt}}).find("t")->asText(), "ReaderAdded");
    EXPECT_EQ(*toCbor(ReaderRemoved{"r"}).find("t")->asText(), "ReaderRemoved");
    EXPECT_EQ(*toCbor(CardAdded{CardState{"c", "r", 0x3, PreReadAuth::Can}}).find("t")->asText(), "CardAdded");
    EXPECT_EQ(*toCbor(CardRemoved{"c"}).find("t")->asText(), "CardRemoved");
    EXPECT_EQ(*toCbor(ConfigChanged{"DefaultLevel"}).find("t")->asText(), "ConfigChanged");
    EXPECT_EQ(*toCbor(OpProgress{1, OperationPhase::Signing}).find("t")->asText(), "OpProgress");
    {
        OpIdentityGroup group;
        group.op = 1;
        group.groupKey = "personal";
        EXPECT_EQ(*toCbor(group).find("t")->asText(), "OpIdentityGroup");
    }
    EXPECT_EQ(*toCbor(OpFinished{1, OperationStatus::Ok, ErrorCode::None, "", ""}).find("t")->asText(), "OpFinished");
    EXPECT_EQ(*toCbor(AgentQuiesced{QuiesceReason::SystemSleep}).find("t")->asText(), "AgentQuiesced");
    EXPECT_EQ(*toCbor(AgentResumed{QuiesceReason::SystemSleep}).find("t")->asText(), "AgentResumed");
}

// --- --dump-fixtures: cross-implementation fixture generator ----------------
// One representative instance of every reply/event shape, written as raw
// canonical CBOR frame bodies (no frame header) for the LibreMac Swift
// client's MessagesRoundTripTests to decode and typecheck against. Covers the
// op-path shapes (OpProgress/OpResultReady/OpFinished) the card-free smoke
// tests cannot reach.

CertInfo makeSampleCertInfo()
{
    CertInfo ci;
    ci.certId = "deadbeef";
    ci.signingCapable = true;
    ci.fields["Subject"]["CN"] = CertField{"cn.subject.key", "Common Name", "John Doe"};
    ci.keyUsageBits = 1;
    ci.ekus = {"clientAuth"};
    ci.chainSubjectCns = {"Root CA"};
    ci.trustStatus = 0;
    ci.alwaysAuthenticate = true;
    ci.keyId = {0xF7, 0x13, 0x4B, 0x02};
    ci.keyType = LibreSCRS::Agent::KeyType::Ec;
    ci.keyBits = 384;
    ci.canDerive = true;
    ci.pairing = LibreSCRS::Agent::CertPairing::Proven;
    ci.keyIdentity = keyIdentity(0x11);
    return ci;
}

// One key the card describes, under a PIN.
KeyInfo makeSampleKeyInfo()
{
    KeyInfo key;
    key.keyIdentity = keyIdentity(0x11);
    key.label = "Signing key";
    key.keyType = LibreSCRS::Agent::KeyType::Ec;
    key.keyBits = 384;
    key.canSign = true;
    key.canDerive = true;
    key.protection = LibreSCRS::Agent::KeyProtectionKind::Pin;
    key.pinId = "0x92@app";
    key.cardId = {0xF7, 0x13};
    return key;
}

// The agent's cert-info carries whether it signs RSA-PSS with the key, as a
// boolean under its own key, in both states.
TEST(MessagesRoundTrip, CertInfoEncodesTheRsaPssCapability)
{
    for (const bool signsPss : {true, false}) {
        CertListReply certList;
        CertInfo ci = makeSampleCertInfo();
        ci.canSignPss = signsPss;
        certList.certs.push_back(ci);
        const auto top = makeReply(4, certList);
        const CborValue* list = top.find("certs");
        ASSERT_NE(list, nullptr);
        const auto* certs = list->asArray();
        ASSERT_NE(certs, nullptr);
        ASSERT_EQ(certs->size(), 1u);
        const auto* cert = certs->front().asMap();
        ASSERT_NE(cert, nullptr);
        const auto it = cert->find("canSignPss");
        ASSERT_NE(it, cert->end()) << "the key is always sent";
        ASSERT_TRUE(it->second.asBool().has_value()) << "a boolean, nothing else";
        EXPECT_EQ(*it->second.asBool(), signsPss);
    }
}

void writeFixture(const std::filesystem::path& dir, std::string_view name, const CborValue& v)
{
    const auto bytes = v.encode();
    std::ofstream out(dir / (std::string(name) + ".cbor"), std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

int dumpFixtures(const std::filesystem::path& dir)
{
    std::filesystem::create_directories(dir);

    // ---- replies ----
    writeFixture(dir, "HelloAck", makeReply(1, HelloAck{"0.1.0", {"pki", "sign"}}));
    writeFixture(dir, "OpStarted", makeReply(2, OpStarted{42}));
    {
        StateReply state;
        state.readers.push_back(ReaderState{"r1", "Reader One", true, std::string("c1")});
        // A labelled reader: model + interface, the keys a client shows
        // instead of parsing the PC/SC name.
        state.readers.push_back(ReaderState{.handle = "r2",
                                            .name = "HID Global OMNIKEY 5422 Smartcard Reader [OMNIKEY 5422CL "
                                                    "Smartcard Reader] (IM0O2C00NF10456904) 00 00",
                                            .hasCard = false,
                                            .card = std::nullopt,
                                            .model = "OMNIKEY 5422",
                                            .iface = ReaderInterface::Contactless});
        CardState card{"c1", "r1", 0x3, PreReadAuth::Can};
        // cardType/atr populated -- the first real byte growth of this
        // wire (both keys were absent before this task).
        card.cardType = "SRB-eID";
        card.atr = "3B7F96000080318065B085040132900085";
        state.cards.push_back(card);
        writeFixture(dir, "State", makeReply(3, state));
    }
    {
        CertListReply certList;
        certList.certs.push_back(makeSampleCertInfo());
        certList.keys.push_back(makeSampleKeyInfo());
        writeFixture(dir, "CertList", makeReply(4, certList));
    }
    writeFixture(dir, "CertDer", makeReply(5, CertDerReply{{0xDE, 0xAD, 0xBE, 0xEF}}));
    {
        ConfigReply config;
        config.entries.emplace("DefaultLevel", CborValue(std::string("b-t")));
        writeFixture(dir, "Config", makeReply(6, config));
    }
    writeFixture(dir, "Ack", makeReply(7, AckReply{}));
    writeFixture(dir, "SignRecovery", makeSignRecoveryReply(8, SignResult{5, SignMeta{"pades", "b-lta", true, true}}));
    writeFixture(
        dir, "ErrCode",
        makeErrorReply(9, ErrInfo{ErrorCode::CardRemoved, std::string("cardRemoved"), std::string("Card removed")}));
    writeFixture(dir, "ErrName", makeErrorReply(10, ErrInfo{SyncError::UnknownCard, std::nullopt, std::nullopt}));
    writeFixture(dir, "ErrNameUnknownCredential",
                 makeErrorReply(11, ErrInfo{SyncError::UnknownCredential, std::nullopt, std::nullopt}));
    // GetSignResult's dedicated missing-result name -- a real, byte-exact
    // fixture for the Swift decoder to exercise instead of hand-crafting the
    // frame bytes locally.
    writeFixture(dir, "ErrNameNoResult", makeErrorReply(14, ErrInfo{SyncError::NoResult, std::nullopt, std::nullopt}));
    // The Swift client has no layout API (out of scope) -- these two
    // fixtures exist so its decoder's UNKNOWN-reply-arm tolerance can be
    // exercised against a real, byte-exact new arm rather than a hand-rolled
    // stand-in (see CrossImplementationFixtureTests.swift's
    // layoutArmDoesNotDisturbAnOlderClient case).
    writeFixture(dir, "Layout", makeReply(12, LayoutReply{9.5, 11.4, {"Signed by", "John Doe"}, false}));
    writeFixture(dir, "AppearanceFont", makeReply(13, AppearanceFontReply{0}));
    writeFixture(dir, "PublicKeyEc",
                 makeReply(15, PublicKeyReply{EcPublicKey{"P-256", std::vector<std::uint8_t>(32, 0x11),
                                                          std::vector<std::uint8_t>(32, 0x22)}}));
    writeFixture(
        dir, "PkSignRaw",
        toCbor(RequestEnvelope{1, PkSignRaw{"r", kKey, "rsa-pss-sha256", std::vector<std::uint8_t>(32, 0xAB)}}));
    writeFixture(dir, "PkDecrypt", toCbor(RequestEnvelope{1, PkDecrypt{"r", kKey, "rsa-pkcs", {0x01, 0x02}}}));
    writeFixture(dir, "DerivedSecret", makeReply(16, DerivedSecretReply{std::vector<std::uint8_t>(32, 0x5A)}));
    {
        std::vector<std::uint8_t> point(65, 0x33);
        point[0] = 0x04;
        writeFixture(dir, "PkDerive", toCbor(RequestEnvelope{1, PkDerive{"r", kKey, point}}));
    }

    // ---- requests (client -> agent; the Swift client mirrors encode(req: 1)) ----
    writeFixture(dir, "ReadTokenInfo", toCbor(RequestEnvelope{1, ReadTokenInfo{"reader/0:card/0"}}));
    // SignBatch: NOT copied into LibreMac's committed fixture set by this task
    // -- the Swift client has no SignBatch encoder yet (the client-facing
    // surface is a later task), so there is nothing on that side to byte-
    // compare against. Dumped here anyway so this generator's own coverage
    // of "every request shape" stays complete for LibreAgent's own use.
    writeFixture(dir, "SignBatch",
                 toCbor(RequestEnvelope{1, SignBatch{"reader/0:card/0",
                                                     "abc123",
                                                     {BatchDocument{"invoice-1.pdf", 0}},
                                                     SignOpts{"pades", "b-b", "enveloped", std::nullopt, std::nullopt,
                                                              std::nullopt, std::nullopt}}}));
    writeFixture(dir, "ListCredentials", toCbor(RequestEnvelope{1, ListCredentials{"reader/0:card/0"}}));
    writeFixture(dir, "ManagePin",
                 toCbor(RequestEnvelope{1, ManagePin{"reader/0:card/0", "sign:0x92", "change", std::nullopt}}));
    writeFixture(dir, "ActivateSigningKey", toCbor(RequestEnvelope{1, ActivateSigningKey{"reader/0:card/0", kKey}}));

    // ---- events ----
    writeFixture(dir, "ReaderAdded", toCbor(ReaderAdded{ReaderState{"r1", "Reader One", false, std::nullopt}}));
    writeFixture(dir, "ReaderRemoved", toCbor(ReaderRemoved{"r1"}));
    {
        CardState card{"c1", "r1", 0x3, PreReadAuth::Can};
        card.cardType = "SRB-eID";
        card.atr = "3B7F96000080318065B085040132900085";
        writeFixture(dir, "CardAdded", toCbor(CardAdded{card}));
    }
    writeFixture(dir, "CardRemoved", toCbor(CardRemoved{"c1"}));
    {
        std::map<std::string, CborValue> props;
        props.emplace("hasCard", CborValue(true));
        writeFixture(dir, "PropertyChanged", toCbor(PropertyChanged{"r1", "org.librescrs.Reader1", props}));
    }
    writeFixture(dir, "ConfigChanged", toCbor(ConfigChanged{"DefaultLevel"}));
    writeFixture(dir, "OpProgress", toCbor(OpProgress{9, OperationPhase::Signing}));
    {
        // Progressive delivery, same op id as OpResultReadyIdentity below (the
        // group that streamed before that op's eventual Result) -- one
        // representative group, mirroring the Result fixture's own field.
        OpIdentityGroup group;
        group.op = 20;
        group.groupKey = "MRZ";
        group.fields["Name"] = IdentityField{"name.key", "Name", "text", std::string("JOHN DOE")};
        writeFixture(dir, "OpIdentityGroup", toCbor(group));
    }
    {
        IdentityResult idResult;
        idResult.fields["MRZ"]["Name"] = IdentityField{"name.key", "Name", "text", std::string("JOHN DOE")};
        writeFixture(dir, "OpResultReadyIdentity", toCbor(OpResultReady{20, idResult}));
    }
    {
        PhotoResult photoResult;
        photoResult.photos.push_back(PhotoItem{"MRZ:Photo", 0});
        writeFixture(dir, "OpResultReadyPhoto", toCbor(OpResultReady{21, photoResult}));
    }
    {
        CertListResult certListResult;
        certListResult.certs.push_back(makeSampleCertInfo());
        certListResult.keys.push_back(makeSampleKeyInfo());
        writeFixture(dir, "OpResultReadyCertificates", toCbor(OpResultReady{22, certListResult}));
    }
    // fd index (never inline bytes) for the signed artifact.
    writeFixture(dir, "OpResultReadySign",
                 toCbor(OpResultReady{23, SignResult{5, SignMeta{"pades", "b-lta", true, true}}}));
    {
        // A partial batch: one signed row, one row past a halt (the SAME
        // halt code CredentialWrong) -- exercises the new "SignBatch" op-
        // result kind's rows array and the pinned per-row errorCode field
        // in the SAME fixture pass.
        SignBatchResult batch;
        batch.rows.push_back(SignBatchRow{"invoice-1.pdf", 6, SignMeta{"pades", "b-b", false, false}, ErrorCode::None});
        batch.rows.push_back(SignBatchRow{"invoice-2.pdf", 7, SignMeta{}, ErrorCode::CredentialWrong});
        writeFixture(dir, "OpResultReadySignBatch", toCbor(OpResultReady{27, batch}));
    }
    {
        // Ok listing: one fully-populated record (exercises all 17 cred-record keys).
        CredentialsResult listing;
        listing.result.outcome = CredentialOutcome::Ok;
        listing.result.blocked = false;
        listing.records.push_back(makeFullCredentialRecord());
        writeFixture(dir, "OpResultReadyCredentialsList", toCbor(OpResultReady{25, listing}));
    }
    {
        // Failed mutation: invalidPin, retriesLeft=2, blocked=false, records=[].
        CredentialsResult failed;
        failed.result.outcome = CredentialOutcome::InvalidPin;
        failed.result.retriesLeft = 2;
        failed.result.blocked = false;
        writeFixture(dir, "OpResultReadyCredentialsFailed", toCbor(OpResultReady{26, failed}));
    }
    writeFixture(dir, "OpFinished",
                 toCbor(OpFinished{24, OperationStatus::Error, ErrorCode::CardRemoved, "op.failed", "Card removed"}));
    writeFixture(dir, "AgentQuiesced", toCbor(AgentQuiesced{QuiesceReason::ScreenLocked}));
    writeFixture(dir, "AgentResumed", toCbor(AgentResumed{QuiesceReason::ScreenLocked}));

    std::fprintf(stderr, "wrote fixtures to %s\n", dir.c_str());
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--dump-fixtures" && i + 1 < argc) {
            return dumpFixtures(std::filesystem::path(argv[i + 1]));
        }
    }
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
