// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import System
import System.Net.Sockets

/// Extensions for running SSH over TCP sockets.
/// @remarks This class is not in the `Ssh.Tcp` assembly because some applications
/// use this library with TCP sockets without referencing that other assembly.
shared class SocketExtensions { }

/// Sets TCP socket options for optimal performance. Not required, because
/// the library can work with any kind of stream, not only a TCP socket.
@ExtensionOwner(typeof(SocketExtensions))
func (socket Socket?) ConfigureSocketOptionsForSsh() {
    if socket == nil {
        throw ArgumentNullException("socket")
    }
    const SocketBufferSize = int32((uint32(2) * SshChannel.DefaultMaxPacketSize))
    socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.NoDelay, true)
    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.SendBuffer, SocketBufferSize)
    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReceiveBuffer, SocketBufferSize)
}
