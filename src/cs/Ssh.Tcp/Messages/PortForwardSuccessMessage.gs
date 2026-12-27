// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO

open class PortForwardSuccessMessage : SessionRequestSuccessMessage {
    prop Port uint32

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        // The port may be omitted from the response if it is the same as the requested port.
        if reader.Available >= int64(4) {
            Port = reader.ReadUInt32()
        }
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.Write(Port)
    }

    open override func ToString() string {
        return base.ToString() + "(Port: $Port)"
    }
}
