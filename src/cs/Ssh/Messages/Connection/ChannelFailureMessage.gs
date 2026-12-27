// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

@SshMessage("SSH_MSG_CHANNEL_FAILURE", uint8(100))
open class ChannelFailureMessage : ChannelMessage {
    open override prop MessageType uint8 -> MessageNumber

    shared {
        internal const MessageNumber uint8 = uint8(100)
    }
}
