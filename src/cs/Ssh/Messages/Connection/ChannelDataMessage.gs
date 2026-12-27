// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO

@SshMessage("SSH_MSG_CHANNEL_DATA", uint8(94))
open class ChannelDataMessage : ChannelMessage {
    prop Data Buffer
    open override prop MessageType uint8 -> MessageNumber

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        Data = reader.ReadBinary()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.WriteBinary(Data)
    }

    open override func ToString() string {
        return Data.ToString(base.ToString())
    }

    shared {
        internal const MessageNumber uint8 = uint8(94)
    }
}
