// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

@SshMessage("SSH_MSG_CHANNEL_SUCCESS", uint8(99))
open class ChannelSuccessMessage : ChannelMessage {
    open override prop MessageType uint8 -> MessageNumber

    shared {
        internal const MessageNumber uint8 = uint8(99)
    }
}
