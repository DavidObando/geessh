// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

@SshMessage("SSH_MSG_CHANNEL_OPEN", uint8(90))
open class ChannelOpenMessage : ConnectionMessage {
    private var senderChannel uint32
    prop ChannelType string?

    prop SenderChannel uint32 {
        get {
            return this.senderChannel
        }
        set {
            if value != this.senderChannel {
                this.senderChannel = value
                if RawBytes.Count > 0 && ChannelType != nil {
                    // The SenderChannel can be updated without re-serializing the message.
                    // This supports piping channel messages with re-mapped channel IDs.
                    // The SenderChannel field follows the 1-byte message type and
                    // length-prefixed ChannelType string.
                    SshDataWriter.Write(RawBytes, 1 + 4 + ChannelType!!.Length, value)
                }
            }
        }
    }

    prop MaxWindowSize uint32
    prop MaxPacketSize uint32
    open override prop MessageType uint8 -> MessageNumber

    init() {
        MaxWindowSize = SshChannel.DefaultMaxWindowSize
        MaxPacketSize = SshChannel.DefaultMaxPacketSize
    }

    protected open override func OnRead(ref reader SshDataReader) {
        ChannelType = reader.ReadString(Encoding.ASCII)
        this.senderChannel = reader.ReadUInt32()
        MaxWindowSize = reader.ReadUInt32()
        MaxPacketSize = reader.ReadUInt32()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        if ChannelType == nil {
            throw InvalidOperationException("Channel type not set.")
        }
        writer.Write(ChannelType, Encoding.ASCII)
        writer.Write(this.senderChannel)
        writer.Write(MaxWindowSize)
        writer.Write(MaxPacketSize)
    }

    open override func ToString() string {
        return base.ToString() + "(ChannelType: $ChannelType, SenderChannel: $SenderChannel)"
    }

    shared {
        internal const MessageNumber uint8 = uint8(90)
    }
}
