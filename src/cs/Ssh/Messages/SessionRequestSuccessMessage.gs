// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO

@SshMessage("SSH_MSG_REQUEST_SUCCESS", uint8(81))
open class SessionRequestSuccessMessage : SshMessage {
    open override prop MessageType uint8 -> MessageNumber

    protected open override func OnRead(ref reader SshDataReader) { }

    protected open override func OnWrite(ref writer SshDataWriter) { }

    shared {
        internal const MessageNumber uint8 = uint8(81)
    }
}
