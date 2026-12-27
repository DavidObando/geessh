// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System.Text

@SshMessage("SSH_MSG_CHANNEL_OPEN_FAILURE", uint8(92))
open class ChannelOpenFailureMessage : ChannelMessage {
    prop ReasonCode SshChannelOpenFailureReason
    prop Description string?
    prop Language string?
    open override prop MessageType uint8 -> MessageNumber

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        ReasonCode = SshChannelOpenFailureReason(reader.ReadUInt32())
        Description = reader.ReadString(Encoding.UTF8)
        Language = reader.ReadString(Encoding.ASCII)
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.Write(uint32(ReasonCode))
        writer.Write(Description ?? string.Empty, Encoding.UTF8)
        writer.Write(Language ?? "en", Encoding.ASCII)
    }

    open override func ToString() string {
        return "${base.ToString()}(ReasonCode: $ReasonCode, Description: $Description)"
    }

    shared {
        internal const MessageNumber uint8 = uint8(92)
    }
}
