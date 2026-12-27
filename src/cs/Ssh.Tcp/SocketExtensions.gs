// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp

import System
import System.Net.Sockets

internal shared class SocketExtensions { }

/// Closes the socket in a way that simulates an aborted connection, causing the other end
/// to receive a "connection reset" error.
@ExtensionOwner(typeof(SocketExtensions))
func (socket Socket?) Abort() {
    if socket == nil {
        throw ArgumentNullException("socket")
    }
    socket.Close(timeout: 0)
}

/// Closes the network stream socket in a way that simulates an aborted connection, causing
/// the other end to receive a "connection reset" error.
@ExtensionOwner(typeof(SocketExtensions))
func (stream NetworkStream?) Abort() {
    if stream == nil {
        throw ArgumentNullException("stream")
    }
    stream.Close(timeout: 0)
}
