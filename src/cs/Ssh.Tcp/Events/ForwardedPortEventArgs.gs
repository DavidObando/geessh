// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp.Events

import System
import System.Diagnostics

@DebuggerDisplay("{ToString(),nq}")
open class ForwardedPortEventArgs : EventArgs {
    init(port ForwardedPort) {
        Port = port
    }

    prop Port ForwardedPort {
        get;
    }

    open override func ToString() string {
        return Port.ToString()
    }
}
