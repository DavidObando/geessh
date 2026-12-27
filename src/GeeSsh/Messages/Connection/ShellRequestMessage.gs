// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Messages

open class ShellRequestMessage : ChannelRequestMessage {
    init() {
        RequestType = ChannelRequestTypes.Shell
    }
}
