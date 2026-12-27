// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

@SshMessage("SSH_MSG_USERAUTH_FAILURE", uint8(51))
open class AuthenticationFailureMessage : AuthenticationMessage {
    open override prop MessageType uint8 -> MessageNumber
    prop MethodNames[]?string
    prop PartialSuccess bool

    protected open override func OnRead(ref reader SshDataReader) {
        MethodNames = reader.ReadList(Encoding.ASCII)
        PartialSuccess = reader.ReadBoolean()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        writer.Write(MethodNames ?? Array.Empty[string](), Encoding.ASCII)
        writer.Write(PartialSuccess)
    }

    shared {
        internal const MessageNumber uint8 = uint8(51)
    }
}
