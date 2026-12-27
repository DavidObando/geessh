// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import System.ComponentModel

enum SshReconnectFailureReason {
    None,
    UnknownServerFailure,
    SessionNotFound,
    InvalidClientReconnectToken,
    ServerDroppedMessages,
    UnknownClientFailure = 101,
    DifferentServerHostKey,
    InvalidServerReconnectToken,
    ClientDroppedMessages
}
