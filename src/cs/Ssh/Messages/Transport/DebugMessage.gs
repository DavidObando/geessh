// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System.Text

@SshMessage("SSH_MSG_DEBUG", uint8(4))
open class DebugMessage : SshMessage {
    open override prop MessageType uint8 -> MessageNumber
    prop AlwaysDisplay bool
    prop Message string?
    prop Language string?

    init() { }

    init(message string) {
        Message = message
    }

    protected open override func OnRead(ref reader SshDataReader) {
        AlwaysDisplay = reader.ReadBoolean()
        Message = reader.ReadString(Encoding.UTF8)
        Language = reader.ReadString(Encoding.ASCII)
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        writer.Write(AlwaysDisplay)
        writer.Write(Message ?? string.Empty, Encoding.UTF8)
        writer.Write(Language ?? string.Empty, Encoding.ASCII)
    }

    open override func ToString() string {
        return "${base.ToString()}: $Message"
    }

    shared {
        internal const MessageNumber uint8 = uint8(4)
    }
}
