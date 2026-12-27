// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

@SshMessage("SSH_MSG_CHANNEL_REQUEST", uint8(98))
open class ChannelRequestMessage : ChannelMessage {
    prop RequestType string?
    prop WantReply bool
    open override prop MessageType uint8 -> MessageNumber

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        RequestType = reader.ReadString(Encoding.ASCII)
        WantReply = reader.ReadBoolean()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        if RequestType == nil {
            throw InvalidOperationException("Request type not set.")
        }
        writer.Write(RequestType, Encoding.ASCII)
        writer.Write(WantReply)
    }

    open override func ToString() string {
        return base.ToString() + "(RequestType: $RequestType)"
    }

    shared {
        internal const MessageNumber uint8 = uint8(98)
    }
}
