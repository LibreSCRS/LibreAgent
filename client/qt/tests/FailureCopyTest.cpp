// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// Which part of a failure's report a user reads: one table, every client.

#include <LibreSCRS/AgentClient/FailureCopy.h>

#include <gtest/gtest.h>

#include <utility>

using namespace LibreSCRS::AgentClient;

namespace {

struct Case
{
    const char* name;
    ErrorCode code;
    CallError call;
    const char* key;
    const char* fallback;
    FailureSource source;
    const char* detail;
};

TEST(FailureCopy, ResolutionOrder)
{
    const Case cases[] = {
        // A cancellation carries no code: without its key the agent's English
        // line was what a user read.
        {"cancelled", ErrorCode::None, CallError::None, "op.cancelled", "Operation cancelled",
         FailureSource::MessageKey, ""},
        {"helper too old", ErrorCode::PrompterError, CallError::None, "op.helper_too_old",
         "The prompt helper is too old", FailureSource::MessageKey, ""},
        {"entry expired beats its code", ErrorCode::EntryExpired, CallError::None, "op.entry_expired", "Time ran out",
         FailureSource::MessageKey, ""},
        // A key no client has a sentence for falls through to the code.
        {"unlisted key", ErrorCode::CommunicationError, CallError::None, "op.read_failed", "reader said 6F00",
         FailureSource::ErrorCode, "reader said 6F00"},
        // One code, many engine complaints: the agent's words ride as detail.
        {"signing engine", ErrorCode::SigningEngineError, CallError::None, "op.sign_failed", "PAdES: xref broken",
         FailureSource::ErrorCode, "PAdES: xref broken"},
        {"code without message", ErrorCode::CredentialWrong, CallError::None, "", "", FailureSource::ErrorCode, ""},
        {"blank message is none", ErrorCode::CardRemoved, CallError::None, "", "   ", FailureSource::ErrorCode, ""},
        {"answered refusal", ErrorCode::None, CallError::AccessDenied, "", "caller not permitted",
         FailureSource::AgentMessage, "caller not permitted"},
        {"answered refusal without words", ErrorCode::None, CallError::InvalidArguments, "", "",
         FailureSource::Transport, ""},
        {"transport", ErrorCode::None, CallError::Timeout, "", "org.freedesktop.DBus.Error.NoReply",
         FailureSource::Transport, ""},
        {"only a message", ErrorCode::None, CallError::None, "", "something specific", FailureSource::AgentMessage,
         "something specific"},
        {"nothing", ErrorCode::None, CallError::None, "", "", FailureSource::Generic, ""},
        {"unknown code", static_cast<ErrorCode>(200), CallError::None, "", "new failure", FailureSource::ErrorCode,
         "new failure"},
    };
    for (const Case& c : cases) {
        const FailureCopy copy =
            describeFailure(c.code, c.call, QString::fromLatin1(c.key), QString::fromLatin1(c.fallback));
        EXPECT_EQ(copy.source, c.source) << c.name;
        EXPECT_EQ(copy.detail, QString::fromLatin1(c.detail)) << c.name;
        if (c.source == FailureSource::MessageKey) {
            EXPECT_EQ(copy.messageKey, QString::fromLatin1(c.key)) << c.name;
        }
        if (c.source == FailureSource::ErrorCode) {
            EXPECT_EQ(copy.errorCode, c.code) << c.name;
        }
        if (c.source == FailureSource::Transport) {
            EXPECT_EQ(copy.callError, c.call) << c.name;
        }
    }
}

// Code 21 has one sentence every client shows as it is: general, because the
// code covers more than one cause (a key not yet activated, a PIN still in its
// transport state or one that must be changed, each a step this software does
// not offer here). The cause is the notice's to name, never the code's.
TEST(FailureCopy, KeyNotActiveHasItsGeneralSentence)
{
    const QString sentence = errorCodeSentence(ErrorCode::KeyNotActive);
    EXPECT_EQ(sentence, QStringLiteral("The key cannot be used until a step that this software does not offer for "
                                       "it has been completed."));
    EXPECT_FALSE(sentence.contains(QStringLiteral("activat"), Qt::CaseInsensitive))
        << "the sentence of the code must not name one of its causes";
    // Not the default: a code without a sentence of its own answers none, so
    // the client's catalog decides it.
    EXPECT_TRUE(errorCodeSentence(ErrorCode::None).isEmpty());
    EXPECT_TRUE(errorCodeSentence(ErrorCode::CommunicationError).isEmpty());
    EXPECT_TRUE(errorCodeSentence(static_cast<ErrorCode>(200)).isEmpty());
    EXPECT_TRUE(errorCodeSentence(ErrorCode::EntryExpired).isEmpty());
}

// A refused long-term signature has one sentence every client translates: what
// happened and what the user can do. None claims a revocation, which may only
// be a status nobody could obtain.
TEST(FailureCopy, LongTermRefusalsHaveTheirSentences)
{
    const std::pair<ErrorCode, QString> cases[] = {
        {ErrorCode::ChainIncomplete,
         QStringLiteral("The document was not signed: the issuer of the signing certificate was not found in the "
                        "Trusted Lists that could be loaded. Check the internet connection and the Trusted Lists in "
                        "the settings, then try again, or choose level B-T.")},
        {ErrorCode::RevocationUnavailable,
         QStringLiteral("The document was not signed: the signing certificate could not be confirmed as valid. It may "
                        "be revoked, or its status is not available right now. Check the internet connection and try "
                        "again; if it keeps happening, contact the certificate's issuer.")},
        {ErrorCode::TsaRevocationUnavailable,
         QStringLiteral("The document was not signed: the certificate of the timestamp server (TSA) could not be "
                        "confirmed as valid. Choose level B-T or another TSA server.")},
    };
    for (const auto& [code, sentence] : cases) {
        EXPECT_EQ(errorCodeSentence(code), sentence);

        // The agent sends the same sentence in English. It says nothing a
        // translated headline does not, so it is no detail; other words are.
        const FailureCopy same = describeFailure(code, CallError::None, QStringLiteral("op.sign_failed"), sentence);
        EXPECT_EQ(same.source, FailureSource::ErrorCode);
        EXPECT_EQ(same.errorCode, code);
        EXPECT_TRUE(same.detail.isEmpty()) << same.detail.toStdString();
        const FailureCopy other =
            describeFailure(code, CallError::None, QStringLiteral("op.sign_failed"), QStringLiteral("trust store"));
        EXPECT_EQ(other.detail, QStringLiteral("trust store"));
    }
}

} // namespace
