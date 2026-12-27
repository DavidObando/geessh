// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Messages
import System

open class SshChannelException : Exception {
    init() { }

    init(message string) : base(message) { }

    init(message string, innerException Exception) : base(message, innerException) { }

    init(message string, openFailureReason SshChannelOpenFailureReason) : base(
        FormatMessage(message, openFailureReason)
    ) {
        OpenFailureReason = openFailureReason
    }

    prop OpenFailureReason SshChannelOpenFailureReason {
        get;
        private set;
    }

    shared {
        private func FormatMessage(message string, reason SshChannelOpenFailureReason) string -> if reason == default(
            SshChannelOpenFailureReason
        ) {
            message
        } else {
            ("$message" + `
Reason: ` + "$reason")
        }
    }
}
