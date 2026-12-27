// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp.Events

import Microsoft.DevTunnels.Ssh
import System
import System.IO
import System.Threading
import System.Threading.Tasks

/// Event raised when an incoming or outgoing connection to a forwarded port is
/// about to be established.
open class ForwardedPortConnectingEventArgs : EventArgs {
    /// Creates a new instance of (cref:ForwardedPortConnectingEventArgs) class.
    init(port int32, isIncoming bool, stream SshStream, cancellation CancellationToken) {
        Port = port
        IsIncoming = isIncoming
        Stream = stream
        Cancellation = cancellation
    }

    /// Gets the remote forwarded port number.
    /// @remarks This may be different from the local port number, if the local TCP listener chose a
    /// different port.
    prop Port int32 {
        get;
    }

    /// Gets or sets a value that indicates whether this connection is incoming (remote connection
    /// to a local port) or outgoing (local connection to a remote port).
    prop IsIncoming bool

    /// Gets a stream for the forwarded connection.
    prop Stream SshStream {
        get;
    }

    /// Gets or sets an optional task that transforms the stream.
    /// @remarks An event-handler may apply a transformation to the stream before the stream is connected
    /// to the local port or returned to the application. If the task result is null, the
    /// connection is rejected.
    prop TransformTask Task[Stream?]?

    /// Gets a cancellation token that is cancelled when the session is closed.
    prop Cancellation CancellationToken {
        get;
    }
}
