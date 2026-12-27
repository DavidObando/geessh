// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Events

import GeeSsh
import System
import System.Diagnostics

@DebuggerStepThrough
open class SshSessionClosedEventArgs : EventArgs {
    init(reason SshDisconnectReason, message string, ex Exception?) {
        Reason = reason
        Message = message
        Exception = ex
    }

    prop Reason SshDisconnectReason {
        get;
    }

    prop Message string {
        get;
    }

    prop Exception Exception? {
        get;
    }
}
