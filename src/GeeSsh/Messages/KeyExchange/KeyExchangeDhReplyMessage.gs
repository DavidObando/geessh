// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Messages

import GeeSsh
import GeeSsh.IO
import System

@SshMessage("SSH_MSG_KEXDH_REPLY", uint8(31))
internal open class KeyExchangeDhReplyMessage : KeyExchangeMessage {
    open override prop MessageType uint8 -> MessageNumber
    prop HostKey GeeSsh.Buffer
    prop F GeeSsh.Buffer
    prop Signature GeeSsh.Buffer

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
