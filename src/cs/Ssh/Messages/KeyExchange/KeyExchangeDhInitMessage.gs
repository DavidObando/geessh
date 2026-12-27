// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO
import System

@SshMessage("SSH_MSG_KEXDH_INIT", uint8(30))
internal open class KeyExchangeDhInitMessage : KeyExchangeMessage {
    open override prop MessageType uint8 -> MessageNumber
    prop E Microsoft.DevTunnels.Ssh.Buffer

    protected open override func OnRead(ref reader SshDataReader) {
        E = reader.ReadBinary()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        writer.WriteBinary(E)
    }

    shared {
        internal const MessageNumber uint8 = uint8(30)
    }
}
