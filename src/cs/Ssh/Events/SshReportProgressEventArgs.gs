// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Events

import Microsoft.DevTunnels.Ssh
import System
import System.Diagnostics

/// Event raised to report connection progress.
@DebuggerStepThrough
open class SshReportProgressEventArgs : EventArgs {
    init(progress Progress, sessionNumber int32? = nil) {
        Progress = progress
        SessionNumber = sessionNumber
    }

    /// Specifies the progress event that is being reported. See (cref:Progress)
    /// for a description of the different progress events that can be reported.
    prop Progress Progress {
        get;
    }

    /// The session number associated with an SSH session progress event.
    prop SessionNumber int32? {
        get;
    }
}
