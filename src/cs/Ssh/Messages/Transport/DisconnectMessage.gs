// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

@SshMessage("SSH_MSG_DISCONNECT", uint8(1))
open class DisconnectMessage : SshMessage {
    init() { }

    init(reasonCode SshDisconnectReason, description string?, language string? = nil) {
        if description == nil {
            throw ArgumentNullException("description")
        }
        ReasonCode = reasonCode
        Description = description
        Language = language
    }

    open override prop MessageType uint8 -> MessageNumber

    prop ReasonCode SshDisconnectReason {
        get;
        private set;
    }

    prop Description string? {
        get;
        private set;
    }

    prop Language string? {
        get;
        private set;
    }

    protected open override func OnRead(ref reader SshDataReader) {
        ReasonCode = SshDisconnectReason(reader.ReadUInt32())
        Description = reader.ReadString(Encoding.UTF8)
        if reader.Available >= int64(4) {
            Language = reader.ReadString(Encoding.ASCII)
        } else {
            Language = nil
        }
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        writer.Write(uint32(ReasonCode))
        writer.Write(Description ?? string.Empty, Encoding.UTF8)
        if Language != nil {
            writer.Write(Language, Encoding.ASCII)
        }
    }

    open override func ToString() string {
        return "${base.ToString()}(Reason: $ReasonCode, Description: $Description)"
    }

    shared {
        internal const MessageNumber uint8 = uint8(1)
    }
}
