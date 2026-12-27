// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO

internal open class SessionReconnectRequestMessage : SessionRequestMessage {
    prop ClientReconnectToken Buffer
    prop LastReceivedSequenceNumber uint64

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        ClientReconnectToken = reader.ReadBinary()
        LastReceivedSequenceNumber = reader.ReadUInt64()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.WriteBinary(ClientReconnectToken)
        writer.Write(LastReceivedSequenceNumber)
    }

    open override func ToString() string {
        return "${GetType().Name}(LastReceivedSequenceNumber: $LastReceivedSequenceNumber)"
    }
}
