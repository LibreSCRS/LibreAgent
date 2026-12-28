// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <LibreSCRS/AgentClient/FailureCopy.h>

#include <algorithm>

namespace LibreSCRS::AgentClient {

FailureCopy describeFailure(ErrorCode code, CallError call, const QString& messageKey, const QString& messageFallback)
{
    // A whitespace-only message is no message: non-empty to QString, blank to
    // a reader. Normalised once so no rule hands a user an empty line.
    const QString message = messageFallback.trimmed().isEmpty() ? QString() : messageFallback;
    FailureCopy copy;

    if (std::ranges::any_of(kLocalizedMessageKeys, [&](QLatin1StringView key) { return messageKey == key; })) {
        copy.source = FailureSource::MessageKey;
        copy.messageKey = messageKey;
        return copy;
    }
    if (code != ErrorCode::None) {
        copy.source = FailureSource::ErrorCode;
        copy.errorCode = code;
        // The shared sentence sent as the message adds nothing to its own
        // translation in the headline.
        copy.detail = message == errorCodeSentence(code) ? QString() : message;
        return copy;
    }
    const bool answered =
        call == CallError::InvalidArguments || call == CallError::AccessDenied || call == CallError::ProtocolError;
    if (answered && !message.isEmpty()) {
        copy.source = FailureSource::AgentMessage;
        copy.detail = message;
        return copy;
    }
    if (call != CallError::None) {
        copy.source = FailureSource::Transport;
        copy.callError = call;
        return copy;
    }
    if (!message.isEmpty()) {
        copy.source = FailureSource::AgentMessage;
        copy.detail = message;
        return copy;
    }
    return copy;
}

QString errorCodeSentence(ErrorCode code)
{
    switch (code) {
    case ErrorCode::KeyNotActive:
        return QStringLiteral("The key cannot be used until a step that this software does not offer for it has "
                              "been completed.");
    case ErrorCode::ChainIncomplete:
        return QStringLiteral("The document was not signed: the issuer of the signing certificate was not found in the "
                              "Trusted Lists that could be loaded. Check the internet connection and the Trusted Lists "
                              "in the settings, then try again, or choose level B-T.");
    case ErrorCode::RevocationUnavailable:
        return QStringLiteral("The document was not signed: the signing certificate could not be confirmed as valid. "
                              "It may be revoked, or its status is not available right now. Check the internet "
                              "connection and try again; if it keeps happening, contact the certificate's issuer.");
    case ErrorCode::TsaRevocationUnavailable:
        return QStringLiteral("The document was not signed: the certificate of the timestamp server (TSA) could not be "
                              "confirmed as valid. Choose level B-T or another TSA server.");
    default:
        return {};
    }
}

} // namespace LibreSCRS::AgentClient
