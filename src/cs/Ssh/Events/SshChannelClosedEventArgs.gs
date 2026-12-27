// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Events

import System
import System.Diagnostics

@DebuggerStepThrough
open class SshChannelClosedEventArgs : EventArgs {
    init() { }

    init(exitStatus uint32) {
        ExitStatus = exitStatus
    }

    init(exitSignal string, errorMessage string? = nil) {
        ExitSignal = exitSignal
        ErrorMessage = errorMessage
    }

    init(ex Exception) {
        Exception = ex
    }

    /// Gets the exit status of the command that the channel was connected to, if supplied.
    prop ExitStatus uint32? {
        get;
    }

    /// Gets the abnormal-exit signal of the command that the channel was connected to, if supplied.
    prop ExitSignal string? {
        get;
    }

    /// Gets the optional error message associated with the exit signal.
    prop ErrorMessage string? {
        get;
    }

    /// Gets the exception, if any, that caused the channel to close unexpectedly.
    /// @remarks If the channel closed due to a connectivity issue, this will be a
    /// (cref:SshConnectionException).
    prop Exception Exception? {
        get;
    }

    shared {
        private let _empty SshChannelClosedEventArgs = SshChannelClosedEventArgs()

        internal prop Empty SshChannelClosedEventArgs {
            get {
                return _empty
            }
        }
    }
}
