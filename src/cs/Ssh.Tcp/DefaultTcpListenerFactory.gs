// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp

import System
import System.Diagnostics
import System.Net
import System.Net.Sockets
import System.Threading
import System.Threading.Tasks

/// Default implementation of a TCP listener factory.
internal class DefaultTcpListenerFactory : ITcpListenerFactory {
    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func CreateTcpListenerAsync(
        remotePort int32?,
        localIPAddress IPAddress?,
        localPort int32,
        canChangeLocalPort bool,
        trace TraceSource,
        cancellation CancellationToken
    ) Task[TcpListener] {
        if localIPAddress == nil {
            throw ArgumentNullException("localIPAddress")
        }
        let listener = TcpListener(localIPAddress, localPort)
        listener.Start()
        return Task.FromResult(listener)
    }
}
