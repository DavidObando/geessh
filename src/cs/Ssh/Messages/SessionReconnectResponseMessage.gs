// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO

internal open class SessionReconnectResponseMessage : SessionRequestSuccessMessage {
    prop ServerReconnectToken Buffer
    prop LastReceivedSequenceNumber uint64

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        ServerReconnectToken = reader.ReadBinary()
        LastReceivedSequenceNumber = reader.ReadUInt64()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.WriteBinary(ServerReconnectToken)
        writer.Write(LastReceivedSequenceNumber)
    }

    open override func ToString() string {
        return base.ToString() + "(LastReceivedSequenceNumber: $LastReceivedSequenceNumber)"
    }
}
