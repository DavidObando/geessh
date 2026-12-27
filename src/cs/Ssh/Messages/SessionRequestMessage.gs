// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

@SshMessage("SSH_MSG_GLOBAL_REQUEST", uint8(80))
open class SessionRequestMessage : SshMessage {
    prop RequestType string?
    prop WantReply bool
    open override prop MessageType uint8 -> MessageNumber

    protected open override func OnRead(ref reader SshDataReader) {
        RequestType = reader.ReadString(Encoding.ASCII)
        WantReply = reader.ReadBoolean()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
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
        internal const MessageNumber uint8 = uint8(80)
    }
}
