package GeeSsh.Tcp

import GeeSsh
import GeeSsh.Services
import System
import System.Diagnostics
import System.IO
import System.Net
import System.Net.Sockets
import System.Threading
import System.Threading.Tasks

@file: DefineSymbol("TRACE")

/// Listens on a local port and forwards incoming connections as SSH channels.
open class LocalPortForwarder : SshService {
    private let pfs PortForwardingService
    private let channelType string
    private var listener TcpListener?
    private var listener2 TcpListener?
    private let disposeCancellationSource CancellationTokenSource

    internal init(
        pfs PortForwardingService,
        session SshSession,
        channelType string,
        localIPAddress IPAddress,
        localPort int32,
        remoteHost string? = nil,
        remotePort int32? = nil
    ) : base(session) {
        this.pfs = pfs ?? throw ArgumentNullException("pfs")
        this.channelType = channelType ?? throw ArgumentNullException("channelType")
        LocalIPAddress = localIPAddress
        LocalPort = localPort
        RemoteHost = remoteHost
        // The remote port defaults to the same as the local port, if the remote port
        // was unspecified and a specific (nonzero) local port was specified. Whether
        // or not a specific local port was specified, the local port may be changed
        // by the TCP listener factory. In that case the remote port does not change.
        RemotePort = remotePort ??
            (
            if localPort != 0 {
                localPort
            } else {
                nil
            }
        )
        this.disposeCancellationSource = CancellationTokenSource()
    }

    /// IP address of the local network interface the forwarder is listening on.
    prop LocalIPAddress IPAddress {
        get;
    }

    /// Local port that the forwarder is listening on.
    prop LocalPort int32 {
        get;
        private set;
    }

    /// Remote forwarding target host, or null if this forwarding was requested
    /// by the remote side (without specifying the remote target).
    prop RemoteHost string? {
        get;
    }

    /// Remote forwarding target port, or null if this forwarding was requested
    /// by the remote side (without specifying the remote target).
    prop RemotePort int32? {
        get;
    }

    internal async func StartForwardingAsync(cancellation CancellationToken) {
        cancellation.ThrowIfCancellationRequested()
        var listenAddress = LocalIPAddress
        try {
            let trace = this.pfs.Session.Trace
            this.listener = await this
                .pfs
                .TcpListenerFactory
                .CreateTcpListenerAsync(
                RemotePort,
                listenAddress,
                LocalPort,
                canChangeLocalPort: true,
                trace,
                cancellation
            )
                .ConfigureAwait(false)
            LocalPort = (cast[IPEndPoint](this.listener!!.LocalEndpoint)).Port
            // The SSH protocol specifies that "localhost" or "" (any) should be dual-mode.
            // So 2 TCP listener instances are required in those cases.
            if Socket.OSSupportsIPv6 &&
                (LocalIPAddress.Equals(IPAddress.Loopback) || LocalIPAddress.Equals(IPAddress.Any)) {
                // Call the factory again to create another listener, but this time with the
                // corresponding IPv6 local address, and not allowing a port change.
                listenAddress = if LocalIPAddress.Equals(IPAddress.Any) {
                    IPAddress.IPv6Any
                } else {
                    IPAddress.IPv6Loopback
                }
                try {
                    this.listener2 = await this
                        .pfs
                        .TcpListenerFactory
                        .CreateTcpListenerAsync(
                        RemotePort,
                        listenAddress,
                        LocalPort,
                        canChangeLocalPort: false,
                        trace,
                        cancellation
                    )
                        .ConfigureAwait(false)
                } catch (sockex SocketException) when sockex.SocketErrorCode == SocketError.AddressNotAvailable {
                    // The OS may support IPv6 while there actually no network interfaces
                    // with an IPv6 address. Treat this the same as if IPv6 is unsupported.
                    let message = sockex.Message
                    Session.Trace.TraceEvent(
                        TraceEventType.Warning,
                        SshTraceEventIds.PortForwardServerListening,
                        "${"PortForwardingService"} failed to listen on $listenAddress:$LocalPort: $message"
                    )
                    // Do not rethrow, just skip IPv6 in this case.

                }
            }
        } catch (sockex SocketException) {
            let message = sockex.Message
            Session.Trace.TraceEvent(
                TraceEventType.Error,
                SshTraceEventIds.PortForwardServerListenFailed,
                "${"PortForwardingService"} failed to listen on $listenAddress:$LocalPort: $message"
            )
            this.listener?.Stop()
            rethrow
        }
        AcceptConnections()
        Session.Trace.TraceEvent(
            TraceEventType.Information,
            SshTraceEventIds.PortForwardServerListening,
            "${"PortForwardingService"} listening on $LocalIPAddress:$LocalPort."
        )
        if this.listener2 != nil {
            Session.Trace.TraceEvent(
                TraceEventType.Information,
                SshTraceEventIds.PortForwardServerListening,
                "${"PortForwardingService"} also listening on $listenAddress:$LocalPort."
            )
        }
    }

    private async func AcceptConnections() void {
        try {
            let acceptTasks = [
                if this.listener2 == nil {
                    1
                } else {
                    2
                }
            ]Task[TcpClient?]
            acceptTasks[0] = this.AcceptConnectionAsync(this.listener)
            if this.listener2 != nil {
                acceptTasks[1] = this.AcceptConnectionAsync(this.listener2)
            }
            let cancellation = this.disposeCancellationSource.Token
            while true {
                let acceptedTask = await Task.WhenAny(acceptTasks).ConfigureAwait(false)
                let tcpClient TcpClient? = await acceptedTask.ConfigureAwait(false)
                if tcpClient == nil {
                    break
                }
                if (acceptedTask == acceptTasks[0]) {
                    acceptTasks[0] = this.AcceptConnectionAsync(this.listener)
                } else {
                    acceptTasks[1] = this.AcceptConnectionAsync(this.listener2)
                }
                var channel SshChannel?
                let originatorEndPoint = tcpClient.Client.RemoteEndPoint as IPEndPoint
                try {
                    channel = await this
                        .pfs
                        .OpenChannelAsync(
                        Session,
                        this.channelType,
                        originatorEndPoint,
                        RemoteHost ?? IPAddressConversions.ToString(LocalIPAddress),
                        RemotePort ?? LocalPort,
                        cancellation,
                        waitForForwardedPort: this.channelType == PortForwardingService.PortForwardChannelType
                    )
                        .ConfigureAwait(false)
                } catch (SshChannelException) {
                    // The channel could not be opened. (The exception was already traced.)
                    tcpClient.Client.Abort()
                    continue
                } catch (SshConnectionException) {
                    // The session was disconnected.
                    tcpClient.Client.Abort()
                    break
                } catch (ObjectDisposedException) {
                    // The session was disposed.
                    tcpClient.Client.Abort()
                    break
                } catch (OperationCanceledException) when this.disposeCancellationSource.IsCancellationRequested {
                    // The port-forwarder was disposed.
                    tcpClient.Client.Abort()
                    break
                }
                // The channel will be disposed when the connection ends.
                // The SshStream does not need to be disposed separately.
                // The event handler may return a transformed stream.
                let forwardedStream Stream? = await this
                    .pfs
                    .OnForwardedPortConnectingAsync(
                    RemotePort ?? LocalPort,
                    isIncoming: false,
                    SshStream(channel),
                    cancellation
                )
                    .ConfigureAwait(false)
                if forwardedStream == nil {
                    // The event handler rejected the connection.
                    tcpClient.Client.Abort()
                    continue
                }
                // The PortForwardingService takes ownership of the StreamForwarder.
                let streamForwarder = StreamForwarder(tcpClient.GetStream(), forwardedStream, channel.Trace)
                this.pfs.AddStreamForwarder(streamForwarder)
            }
        } catch (ex Exception) {
            // Catch all exceptions in this async void method.
            Session.Trace.TraceEvent(
                TraceEventType.Error,
                SshTraceEventIds.UnknownError,
                "${"PortForwardingService"} unexpected error accepting connections: $ex"
            )
        }
    }

    private async func AcceptConnectionAsync(listener TcpListener?) TcpClient? {
        if listener == nil {
            return nil
        }
        var tcpClient TcpClient
        try {
            tcpClient = await listener.AcceptTcpClientAsync().ConfigureAwait(false)
        } catch (SocketException) when this.disposeCancellationSource.IsCancellationRequested {
            // The listener was disposed.
            return nil
        } catch (ObjectDisposedException) when this.disposeCancellationSource.IsCancellationRequested {
            // The listener was disposed.
            return nil
        }
        tcpClient.Client.ConfigureSocketOptionsForSsh()
        let originatorEndPoint = tcpClient.Client.RemoteEndPoint as IPEndPoint
        let originatorAddress = originatorEndPoint?.Address?.ToString() ?? "<unknown>"
        let message = "${"PortForwardingService"} accepted connection " +
            "from $originatorAddress at ${listener.LocalEndpoint}."
        Session.Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.PortForwardConnectionAccepted, message)
        return tcpClient
    }

    protected open override func Dispose(disposing bool) {
        if disposing {
            try {
                this.disposeCancellationSource.Cancel()
            } catch (ObjectDisposedException) { }
            try {
                // Note stopping the listener does NOT disconnect any already-accepted sockets.
                this.listener?.Stop()
                this.listener2?.Stop()
            } catch (ObjectDisposedException) { }
            this.disposeCancellationSource.Dispose()
        }
        base.Dispose(disposing)
    }
}
