// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO

@SshMessage("SSH_MSG_UNIMPLEMENTED", uint8(3))
open class UnimplementedMessage : SshMessage {
    open override prop MessageType uint8 -> MessageNumber
    prop SequenceNumber uint32
    prop UnimplementedMessageType uint8?

    protected open override func OnRead(ref reader SshDataReader) {
        SequenceNumber = reader.ReadUInt32()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        writer.Write(SequenceNumber)
    }

    open override func ToString() string {
        return if UnimplementedMessageType != nil {
            "${base.ToString()}(MessageType: $UnimplementedMessageType)"
        } else {
            "${base.ToString()}(SequenceNumber: $SequenceNumber)"
        }
    }

    shared {
        internal const MessageNumber uint8 = uint8(3)
    }
}
