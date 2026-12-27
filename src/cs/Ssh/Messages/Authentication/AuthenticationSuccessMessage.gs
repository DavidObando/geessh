// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System

@SshMessage("SSH_MSG_USERAUTH_SUCCESS", uint8(52))
open class AuthenticationSuccessMessage : AuthenticationMessage {
    open override prop MessageType uint8 -> MessageNumber

    protected open override func OnRead(ref reader SshDataReader) { }

    protected open override func OnWrite(ref writer SshDataWriter) { }

    shared {
        internal const MessageNumber uint8 = uint8(52)
    }
}
