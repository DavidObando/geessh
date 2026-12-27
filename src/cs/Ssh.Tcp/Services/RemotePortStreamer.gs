// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Events
import System
import System.Net
import System.Threading
import System.Threading.Tasks

/// Receives SSH channels forwarded from a remote port and exposes them as streams.
open class RemotePortStreamer : RemotePortConnector {
    internal init(session SshSession, remoteIPAddress IPAddress, remotePort int32) : base(
        session,
        remoteIPAddress,
        remotePort
    ) { }

    /// Event raised when a new connection stream is forwarded from the remote port.
    event StreamOpened EventHandler[SshStream]

    internal open override func OnForwardedChannelOpeningAsync(
        request SshChannelOpeningEventArgs,
        cancellation CancellationToken
    ) Task {
        // The channel stream should be owned by the event-handler;
        // otherwise the channel is owned and disposed by the session.
        let stream = SshStream(request.Channel)
        StreamOpened?(this, stream)
        return Task.CompletedTask
    }
}
