// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO

abstract class ChannelMessage : ConnectionMessage {
    private var recipientChannel uint32

    prop RecipientChannel uint32 {
        get {
            return this.recipientChannel
        }
        set {
            if value != this.recipientChannel {
                this.recipientChannel = value
                if RawBytes.Count > 0 {
                    // The RecipientChannel can be updated without re-serializing the message.
                    // This supports piping channel messages with re-mapped channel IDs.
                    // The RecipientChannel field follows the 1-byte message type.
                    SshDataWriter.Write(RawBytes, 1, value)
                }
            }
        }
    }

    protected open override func OnRead(ref reader SshDataReader) {
        this.recipientChannel = reader.ReadUInt32()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        writer.Write(this.recipientChannel)
    }

    open override func ToString() string {
        return base.ToString() + "(RecipientChannel: $RecipientChannel)"
    }
}
