// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO
import System

@SshMessage("SSH_MSG_KEXDH_REPLY", uint8(31))
internal open class KeyExchangeDhReplyMessage : KeyExchangeMessage {
    open override prop MessageType uint8 -> MessageNumber
    prop HostKey Microsoft.DevTunnels.Ssh.Buffer
    prop F Microsoft.DevTunnels.Ssh.Buffer
    prop Signature Microsoft.DevTunnels.Ssh.Buffer

    protected open override func OnRead(ref reader SshDataReader) {
        HostKey = reader.ReadBinary()
        F = reader.ReadBinary()
        Signature = reader.ReadBinary()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        writer.WriteBinary(HostKey)
        writer.WriteBinary(F)
        writer.WriteBinary(Signature)
    }

    shared {
        internal const MessageNumber uint8 = uint8(31)
    }
}
