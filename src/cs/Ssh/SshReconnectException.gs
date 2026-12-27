// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Messages
import System

open class SshReconnectException : Exception {
    init() { }

    init(message string) : base(message) { }

    init(message string, innerException Exception?) : base(message, innerException) { }

    init(message string, failureReason SshReconnectFailureReason) : base(FormatMessage(message, failureReason)) {
        FailureReason = failureReason
    }

    init(message string, failureReason SshReconnectFailureReason, innerException Exception?) : base(
        FormatMessage(message, failureReason),
        innerException
    ) {
        FailureReason = failureReason
    }

    prop FailureReason SshReconnectFailureReason {
        get;
        private set;
    }

    shared {
        private func FormatMessage(message string, reason SshReconnectFailureReason) string -> if reason == default(
            SshReconnectFailureReason
        ) {
            message
        } else {
            ("$message" + `
Reason: ` + "$reason")
        }
    }
}
