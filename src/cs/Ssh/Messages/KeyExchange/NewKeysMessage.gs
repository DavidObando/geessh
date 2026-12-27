// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System

@SshMessage("SSH_MSG_NEWKEYS", uint8(21))
internal open class NewKeysMessage : KeyExchangeMessage {
    open override prop MessageType uint8 -> MessageNumber

    protected open override func OnRead(ref reader SshDataReader) { }

    protected open override func OnWrite(ref writer SshDataWriter) { }

    shared {
        internal const MessageNumber uint8 = uint8(21)
    }
}
