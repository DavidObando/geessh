// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import Microsoft.DevTunnels.Ssh.Tcp
import System.Text

open class PortForwardRequestMessage : SessionRequestMessage {
    prop AddressToBind string?
    prop Port uint32

    init() {
        RequestType = PortForwardingService.PortForwardRequestType
        WantReply = true
    }

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        AddressToBind = reader.ReadString(Encoding.ASCII)
        Port = reader.ReadUInt32()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.Write(AddressToBind ?? string.Empty, Encoding.ASCII)
        writer.Write(Port)
    }

    open override func ToString() string {
        return base.ToString() + "(AddressToBind: $AddressToBind, Port: $Port)"
    }
}
