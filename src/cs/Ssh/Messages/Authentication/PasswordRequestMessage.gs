// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

open class PasswordRequestMessage : AuthenticationRequestMessage {
    prop Password string? {
        get;
        private set;
    }

    init() { }

    init(serviceName string, username string, password string?) : base(
        serviceName,
        AuthenticationMethods.Password,
        username
    ) {
        Password = password
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.Write(false)
        writer.Write(Password ?? string.Empty, Encoding.UTF8)
    }

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        if MethodName != AuthenticationMethods.Password {
            throw ArgumentException("Method name $MethodName is not valid.")
        }
        reader.ReadBoolean()
        Password = reader.ReadString(Encoding.UTF8)
    }
}
