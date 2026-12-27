// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Messages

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
