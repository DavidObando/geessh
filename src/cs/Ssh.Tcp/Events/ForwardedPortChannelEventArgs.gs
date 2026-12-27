// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp.Events

import Microsoft.DevTunnels.Ssh
import System.Diagnostics

@DebuggerDisplay("{ToString(),nq}")
open class ForwardedPortChannelEventArgs : ForwardedPortEventArgs {
    init(port ForwardedPort, channel SshChannel) : base(port) {
        Channel = channel
    }

    prop Channel SshChannel {
        get;
    }

    open override func ToString() string {
        return "$Port $Channel"
    }
}
