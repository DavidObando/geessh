// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Events

import System
import System.Diagnostics

/// Event raised when a keep-alive message respose is not received.
@DebuggerStepThrough
open class SshKeepAliveEventArgs : EventArgs {
    init(count int32) {
        Count = count
    }

    /// The number of keep-alive messages that have been sent without a response.
    prop Count int32 {
        get;
    }
}
