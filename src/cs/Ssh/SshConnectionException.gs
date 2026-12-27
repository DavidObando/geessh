// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import System

open class SshConnectionException : Exception {
    init() { }

    init(message string) : base(message) { }

    init(message string, innerException Exception?) : base(message, innerException) { }

    init(message string, disconnectReason SshDisconnectReason) : base(FormatMessage(message, disconnectReason)) {
        DisconnectReason = disconnectReason
    }

    init(message string, disconnectReason SshDisconnectReason, innerException Exception?) : base(
        FormatMessage(message, disconnectReason),
        innerException
    ) {
        DisconnectReason = disconnectReason
    }

    prop DisconnectReason SshDisconnectReason {
        get;
        private set;
    }

    shared {
        private func FormatMessage(message string, reason SshDisconnectReason) string -> if reason == default(
            SshDisconnectReason
        ) {
            message
        } else {
            ("$message" + `
Reason: ` + "$reason")
        }
    }
}
