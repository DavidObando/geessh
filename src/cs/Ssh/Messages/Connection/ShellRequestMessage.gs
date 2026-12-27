// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

open class ShellRequestMessage : ChannelRequestMessage {
    init() {
        RequestType = ChannelRequestTypes.Shell
    }
}
