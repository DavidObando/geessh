// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System.Text

internal open class SessionReconnectFailureMessage : SessionRequestFailureMessage {
    prop ReasonCode SshReconnectFailureReason
    prop Description string?
    prop Language string?

    protected open override func OnRead(ref reader SshDataReader) {
        if reader.Available > int64(0) {
            ReasonCode = SshReconnectFailureReason(reader.ReadUInt32())
            Description = reader.ReadString(Encoding.UTF8)
            Language = reader.ReadString(Encoding.ASCII)
        } else {
            ReasonCode = SshReconnectFailureReason.UnknownClientFailure
        }
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.Write(uint32(ReasonCode))
        writer.Write(Description ?? string.Empty, Encoding.UTF8)
        writer.Write(Language ?? "en", Encoding.ASCII)
    }

    open override func ToString() string {
        return "${base.ToString()}(ReasonCode: $ReasonCode, Description: $Description)"
    }
}
