// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Tcp
import System
import System.Collections.Generic
import System.IO
import System.Net
import System.Net.Sockets
import System.Threading
import System.Threading.Tasks

/// (cref:SshSession) extension methods for port-forwarding.
/// @remarks Use (cref:SshSessionConfiguration.AddService) on both client and server side
/// configurations to add the (cref:PortForwardingService) used by these methods.
shared class SshSessionExtensions {
    private func GetPortForwardingService(session SshSession?) PortForwardingService {
        if session == nil {
            throw ArgumentNullException("session")
        }
        try {
            return session.ActivateService[PortForwardingService]()
        } catch (ex KeyNotFoundException) {
            throw SshChannelException("The port-forwarding service is not configured for this session.", ex)
        }
    }
}

/// Sends a request to the remote side to listen on a port and forward incoming connections
/// as SSH channels of type 'forwarded-tcpip', which will then be relayed to the same port
/// number on the local side.
/// @param remoteIPAddress IP address of the interface to bind to on the remote
/// side.
/// @param port The port number to forward. (Must not be 0.)
/// @param cancellation Cancellation token for the request; note this cannot
/// cancel forwarding once it has started; use the returned disposable do do that.
/// @returns A disposable object that when disposed will cancel forwarding the port, or
/// null if the request was rejected by the remote side, possibly because the port
/// was already in use.
/// @remarks The [`remoteIPAddress`](paramref) may be any of the following values:
/// - `IPAddress.Loopback`: Bind to IPv4 and IPv6 loopback interfaces.
/// - `IPAddress.IPv6Loopback`: Bind to only the IPv6 loopback interfaces.
/// - `IPAddress.Any`: Bind to all IPv4 and IPv6 interfaces.
/// - `IPAddress.IPv6Any`: Bind to only IPv6 interfaces.
/// - Any other IP address: Bind to the interface with the specified IP address.
///
///
/// Disposing the returned object does not close any channels currently forwarding
/// connections; it only sends a request to the remote side to stop listening on the remote
/// port.
@ExtensionOwner(typeof(SshSessionExtensions))
func (session SshSession) ForwardFromRemotePortAsync(
    remoteIPAddress IPAddress,
    port int32,
    cancellation CancellationToken = default(CancellationToken)
) Task[RemotePortForwarder?] {
    return session.ForwardFromRemotePortAsync(remoteIPAddress, port, IPAddress.Loopback.ToString(), port, cancellation)
}

/// Sends a request to the remote side to listen on a port and forward incoming connections
/// as SSH channels of type 'forwarded-tcpip', which will then be relayed to a specified
/// local port.
/// @param remoteIPAddress IP address of the interface to bind to on the remote
/// side.
/// @param remotePort The remote port to listen on, or 0 to choose an
/// available port. (The chosen port can then be obtained via the
/// (cref:RemotePortConnector.RemotePort) property on the returned object.)
/// @param localHost The destination hostname (such as `localhost`) or IP address for
/// forwarded connections, to be resolved on the local side. WARNING: OpenSSH does not
/// recognize `localhost` as a valid destination host.
/// @param localPort The destination port for forwarded connections.
/// (Must not be 0.)
/// @param cancellation Cancellation token for the request; note this cannot
/// cancel forwarding once it has started; use the returned disposable do do that.
/// @returns A disposable object that when disposed will cancel forwarding the port, or
/// null if the request was rejected by the remote side, possibly because the remote port
/// was already in use.
/// @remarks The [`remoteIPAddress`](paramref) may be any of the following values:
/// - `IPAddress.Loopback`: Bind to IPv4 and IPv6 loopback interfaces.
/// - `IPAddress.IPv6Loopback`: Bind to only the IPv6 loopback interfaces.
/// - `IPAddress.Any`: Bind to all IPv4 and IPv6 interfaces.
/// - `IPAddress.IPv6Any`: Bind to only IPv6 interfaces.
/// - Any other IP address: Bind to the interface with the specified IP address.
///
///
/// Disposing the returned object does not close any channels currently forwarding
/// connections; it only sends a request to the remote side to stop listening on the remote
/// port.
@ExtensionOwner(typeof(SshSessionExtensions))
async func (session SshSession) ForwardFromRemotePortAsync(
    remoteIPAddress IPAddress,
    remotePort int32,
    localHost string,
    localPort int32,
    cancellation CancellationToken = default(CancellationToken)
) RemotePortForwarder? {
    let pfs = SshSessionExtensions.GetPortForwardingService(session)
    return await pfs.ForwardFromRemotePortAsync(remoteIPAddress, remotePort, localHost, localPort, cancellation)
        .ConfigureAwait(false)
}

/// Starts listening on a local port and forwards incoming connections as SSH channels
/// of type 'direct-tcpip', which will then be relayed to the same port number on the
/// remote side, regardless of whether the remote side has explicitly forwarded that port.
/// @param localIPAddress IP address of the interface to bind to on the local
/// side.
/// @param port The port number to forward. (Must not be 0.)
/// @param cancellation Cancellation token for the request; note this cannot
/// cancel forwarding once it has started; use the returned disposable do do that.
/// @returns A disposable object that when disposed will cancel forwarding the port.
/// @exception SocketException The local port is already in use.
/// @remarks The [`localIPAddress`](paramref) may be any of the following values:
/// - `IPAddress.Loopback`: Bind to IPv4 and IPv6 loopback interfaces.
/// - `IPAddress.IPv6Loopback`: Bind to only the IPv6 loopback interfaces.
/// - `IPAddress.Any`: Bind to all IPv4 and IPv6 interfaces.
/// - `IPAddress.IPv6Any`: Bind to only IPv6 interfaces.
/// - Any other IP address: Bind to the interface with the specified IP address.
///
///
/// Disposing the returned object does not close any channels currently forwarding
/// connections; it only stops listening on the local port.
@ExtensionOwner(typeof(SshSessionExtensions))
func (session SshSession) ForwardToRemotePortAsync(
    localIPAddress IPAddress,
    port int32,
    cancellation CancellationToken = default(CancellationToken)
) Task[LocalPortForwarder] {
    return session.ForwardToRemotePortAsync(localIPAddress, port, IPAddress.Loopback.ToString(), port, cancellation)
}

/// Starts listening on a local port and forwards incoming connections as SSH channels
/// of type 'direct-tcpip', which will then be relayed to a specified remote port,
/// regardless of whether the remote side has explicitly forwarded that port.
/// @param localIPAddress IP address of the interface to bind to on the local
/// side.
/// @param localPort The local port number to lsiten on, or 0 to choose an
/// available port. (The chosen port can then be obtained via the
/// (cref:LocalPortForwarder.LocalPort) property on the returned object.)
/// @param remoteHost The destination hostname (such as `localhost`) or IP address for
/// forwarded connections, to be resolved on the remote side. WARNING: OpenSSH does not
/// recognize `localhost` as a valid destination host.
/// @param remotePort The destination port for forwarded connections.
/// (Must not be 0.)
/// @param cancellation Cancellation token for the request; note this cannot
/// cancel forwarding once it has started; use the returned disposable do do that.
/// @returns A disposable object that when disposed will cancel forwarding the port.
/// @exception SocketException The local port is already in use.
/// @remarks The [`localIPAddress`](paramref) may be any of the following values:
/// - `IPAddress.Loopback`: Bind to IPv4 and IPv6 loopback interfaces.
/// - `IPAddress.IPv6Loopback`: Bind to only the IPv6 loopback interfaces.
/// - `IPAddress.Any`: Bind to all IPv4 and IPv6 interfaces.
/// - `IPAddress.IPv6Any`: Bind to only IPv6 interfaces.
/// - Any other IP address: Bind to the interface with the specified IP address.
///
///
/// Disposing the returned object does not close any channels currently forwarding
/// connections; it only stops listening on the local port.
@ExtensionOwner(typeof(SshSessionExtensions))
async func (session SshSession) ForwardToRemotePortAsync(
    localIPAddress IPAddress,
    localPort int32,
    remoteHost string,
    remotePort int32,
    cancellation CancellationToken = default(CancellationToken)
) LocalPortForwarder {
    let pfs = SshSessionExtensions.GetPortForwardingService(session)
    return await pfs.ForwardToRemotePortAsync(localIPAddress, localPort, remoteHost, remotePort, cancellation)
        .ConfigureAwait(false)
}

/// Sends a request to the remote side to listen on a port and forward incoming connections
/// as SSH channels of type 'forwarded-tcpip', which will then be relayed as local streams.
/// @param remoteIPAddress IP address of the interface to bind to on the remote
/// side.
/// @param remotePort The remote port to listen on, or 0 to choose an
/// available port. (The chosen port can then be obtained via the
/// (cref:RemotePortConnector.RemotePort) property on the returned object.)
/// @param cancellation Cancellation token for the request; note this cannot
/// cancel forwarding once it has started; use the returned disposable do do that.
/// @returns A disposable object that when disposed will cancel forwarding the port, or
/// null if the request was rejected by the remote side, possibly because the remote port
/// was already in use.
/// @remarks Listen to the (cref:RemotePortStreamer.StreamOpened) event to receive streams.
@ExtensionOwner(typeof(SshSessionExtensions))
async func (session SshSession) StreamFromRemotePortAsync(
    remoteIPAddress IPAddress,
    remotePort int32,
    cancellation CancellationToken = default(CancellationToken)
) RemotePortStreamer? {
    let pfs = SshSessionExtensions.GetPortForwardingService(session)
    return await pfs.StreamFromRemotePortAsync(remoteIPAddress, remotePort, cancellation).ConfigureAwait(false)
}

/// Opens a stream for an SSH channel of type 'direct-tcpip' that is relayed to remote port,
/// regardless of whether the remote side has explicitly forwarded that port.
/// @param remoteHost The destination hostname or IP address for the forwarded
/// stream, to be resolved on the remote side. WARNING: Avoid using the hostname
/// `localhost` as the destination host; use `127.0.0.1` or `::1` instead. OpenSSH does not
/// recognize `localhost` as a valid destination host, and it can be slower anyway due to
/// a bug in .NET Core: https://github.com/dotnet/runtime/issues/31085
/// @param remotePort The destination port for the forwarded stream.
/// (Must not be 0.)
/// @param cancellation Cancellation token for the request; note this cannot
/// cancel streaming once it has started; dipose the returned stream for that.
/// @returns A stream that is relayed to the remote port.
/// @exception SshChannelException The streaming channel could not be opened,
/// either because it was rejected by the remote side, or the remote connection failed.
@ExtensionOwner(typeof(SshSessionExtensions))
async func (session SshSession) StreamToRemotePortAsync(
    remoteHost string,
    remotePort int32,
    cancellation CancellationToken = default(CancellationToken)
) SshStream {
    let pfs = SshSessionExtensions.GetPortForwardingService(session)
    return await pfs.StreamToRemotePortAsync(remoteHost, remotePort, cancellation).ConfigureAwait(false)
}

/// Opens a stream for an SSH channel of type 'forwarded-tcpip' that is relayed to a remote
/// port. The port must have been explicitly forwarded by the remote side.
/// @param forwardedPort Remote port number that was forwarded.
/// @param cancellation Cancellation token for the request; note this cannot
/// cancel streaming once it has started; dipose the returned stream for that.
/// @returns A stream that is relayed to the remote forwarded port.
/// @exception InvalidOperationException The requested port is not (yet)
/// forwarded.
/// @exception SshChannelException The streaming channel could not be opened,
/// either because it was rejected by the remote side, or the remote connection failed.
/// @remarks It may be necessary to call (cref:WaitForForwardedPortAsync) before this method
/// to ensure the port is ready for connections. Attempting to connect before the other side
/// has forwarded the port may result in an (cref:InvalidOperationException).
@ExtensionOwner(typeof(SshSessionExtensions))
async func (session SshSession) ConnectToForwardedPortAsync(
    forwardedPort int32,
    cancellation CancellationToken = default(CancellationToken)
) Stream {
    let pfs = SshSessionExtensions.GetPortForwardingService(session)
    return await pfs.ConnectToForwardedPortAsync(forwardedPort, cancellation).ConfigureAwait(false)
}

/// Waits asynchronously for the remote side to forward an expected port number.
/// @param forwardedPort Remote port number that is expected to be forwarded.
/// @param cancellation Token that can be used to cancel waiting.
/// @returns A task that completes when the expected port number has been forwarded.
/// @exception ObjectDisposedException The session was closed while waiting.
/// @remarks A common pattern for some applications may be to call this method just before
/// (cref:ConnectToForwardedPortAsync).
@ExtensionOwner(typeof(SshSessionExtensions))
async func (session SshSession) WaitForForwardedPortAsync(
    forwardedPort int32,
    cancellation CancellationToken = default(CancellationToken)
) {
    let pfs = SshSessionExtensions.GetPortForwardingService(session)
    await pfs.WaitForForwardedPortAsync(forwardedPort, cancellation).ConfigureAwait(false)
}
