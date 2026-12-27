// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO

@SshMessage("SSH_MSG_CHANNEL_OPEN_CONFIRMATION", uint8(91))
open class ChannelOpenConfirmationMessage : ChannelMessage {
    prop SenderChannel uint32
    prop MaxWindowSize uint32
    prop MaxPacketSize uint32
    open override prop MessageType uint8 -> MessageNumber

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        SenderChannel = reader.ReadUInt32()
        MaxWindowSize = reader.ReadUInt32()
        MaxPacketSize = reader.ReadUInt32()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.Write(SenderChannel)
        writer.Write(MaxWindowSize)
        writer.Write(MaxPacketSize)
    }

    open override func ToString() string {
        return base.ToString() + "(SenderChannel: $SenderChannel)"
    }

    shared {
        internal const MessageNumber uint8 = uint8(91)
    }
}
