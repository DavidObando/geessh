// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

@SshMessage("SSH_MSG_SERVICE_REQUEST", uint8(5))
open class ServiceRequestMessage : SshMessage {
    open override prop MessageType uint8 -> MessageNumber
    prop ServiceName string?

    protected open override func OnRead(ref reader SshDataReader) {
        ServiceName = reader.ReadString(Encoding.ASCII)
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        if ServiceName == nil {
            throw InvalidOperationException("Service name not set.")
        }
        writer.Write(ServiceName, Encoding.ASCII)
    }

    open override func ToString() string {
        return "${base.ToString()}(Service: $ServiceName)"
    }

    shared {
        internal const MessageNumber uint8 = uint8(5)
    }
}
