// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

@SshMessage("SSH_MSG_USERAUTH_REQUEST", uint8(50))
open class AuthenticationRequestMessage : AuthenticationMessage {
    open override prop MessageType uint8 -> MessageNumber

    prop Username string? {
        get;
        private set;
    }

    prop ServiceName string? {
        get;
        private set;
    }

    prop MethodName string? {
        get;
        private set;
    }

    init() { }

    init(serviceName string, methodName string, username string) {
        ServiceName = serviceName
        MethodName = methodName
        Username = username
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        if string.IsNullOrEmpty(MethodName) {
            throw InvalidOperationException("Method name must be set.")
        }
        writer.Write(Username ?? string.Empty, Encoding.UTF8)
        writer.Write(ServiceName ?? string.Empty, Encoding.ASCII)
        writer.Write(MethodName!!, Encoding.ASCII)
    }

    protected open override func OnRead(ref reader SshDataReader) {
        Username = reader.ReadString(Encoding.UTF8)
        ServiceName = reader.ReadString(Encoding.ASCII)
        MethodName = reader.ReadString(Encoding.ASCII)
    }

    open override func ToString() string {
        return "${base.ToString()}(Method: $MethodName, Username: $Username)"
    }

    shared {
        const MessageNumber uint8 = uint8(50)
    }
}
