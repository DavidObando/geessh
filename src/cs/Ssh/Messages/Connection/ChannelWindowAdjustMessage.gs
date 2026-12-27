// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO

@SshMessage("SSH_MSG_CHANNEL_WINDOW_ADJUST", uint8(93))
open class ChannelWindowAdjustMessage : ChannelMessage {
    prop BytesToAdd uint32
    open override prop MessageType uint8 -> MessageNumber

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        BytesToAdd = reader.ReadUInt32()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.Write(BytesToAdd)
    }

    open override func ToString() string {
        return base.ToString() + "(BytesToAdd: $BytesToAdd)"
    }

    shared {
        internal const MessageNumber uint8 = uint8(93)
    }
}
