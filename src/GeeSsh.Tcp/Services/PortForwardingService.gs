package GeeSsh.Tcp

import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Linq
import System.Net
import System.Net.Sockets
import System.Threading
import System.Threading.Tasks
import GeeSsh.Events
import GeeSsh.Messages
import GeeSsh.Services
import GeeSsh.Tcp.Events
import GeeSsh

@file: DefineSymbol("TRACE")

/// Implements the standard SSH port-forwarding protocol.
@ServiceActivation(SessionRequest = "tcpip-forward")
@ServiceActivation(SessionRequest = "cancel-tcpip-forward")
@ServiceActivation(ChannelType = "forwarded-tcpip")
@ServiceActivation(ChannelType = "direct-tcpip")
open class PortForwardingService : SshService {
    private var disposed bool

    /// Maps from FORWARDED port number to the object that manages listening for incoming
    /// connections for that port and forwarding them through the session.
    /// @remarks Note the actual local source port number used may be different from the forwarded port
    /// number if the local TCP listener factory chose a different port. The forwarded port number
    /// is used to identify the port in any messages exchanged between client and server.
    private let localForwarders IDictionary[int32, LocalPortForwarder] = Dictionary[int32, LocalPortForwarder]()

    /// Maps from FORWARDED port numbers to the object that manages relaying forwarded connections
    /// from the session to a local port.
    /// @remarks Note the actual local destination port number used may be different from the forwarded port
    /// number. The forwarded port number is used to identify the port in any messages exchanged
    /// between client and server.
    private let remoteConnectors IDictionary[int32, RemotePortConnector] = Dictionary[int32, RemotePortConnector]()

    /// Collection of objects that manage forwarding traffic on individual channels.
    /// @remarks There may be 0 to multiple channel forawarders per forwarded port.
    private let streamForwarders ICollection[StreamForwarder] = List[StreamForwarder]()

    /// Object to lock on whenever accessing or disposing any of the disposable collections above.
    private prop DisposablesLock object -> this.streamForwarders

    init(session SshSession) : base(session) {
        LocalForwardedPorts = ForwardedPortsCollection()
        RemoteForwardedPorts = ForwardedPortsCollection()
    }

    /// Gets or sets a value that controls whether the port-forwarding service listens on
    /// local TCP sockets to accept connections for ports that are forwarded from the remote side.
    /// @remarks The default is true.
    ///
    ///
    /// This property is typically initialized before connecting a session (if not keeping the
    /// default). It may be changed at any time while the session is connected, and the new value
    /// will affect any newly forwarded ports after that, but not previously-forwarded ports.
    ///
    ///
    /// Regardless of whether this is enabled, connections to forwarded ports can be made using
    /// (cref:ConnectToForwardedPortAsync).
    private var _acceptLocalConnectionsForForwardedPorts bool = true

    prop AcceptLocalConnectionsForForwardedPorts bool {
        get {
            return _acceptLocalConnectionsForForwardedPorts
        }
        set {
            _acceptLocalConnectionsForForwardedPorts = value
        }
    }

    /// Gets or sets a value that controls whether the port-forwarding service forwards connections
    /// to local TCP sockets.
    /// @remarks The default is true.
    ///
    ///
    /// This property is typically initialized before connecting a session (if not keeping the
    /// default). It may be changed at any time while the session is connected, and the new value
    /// will affect any newly forwarded ports after that, but not previously-forwarded ports.
    private var _forwardConnectionsToLocalPorts bool = true

    prop ForwardConnectionsToLocalPorts bool {
        get {
            return _forwardConnectionsToLocalPorts
        }
        set {
            _forwardConnectionsToLocalPorts = value
        }
    }

    /// Gets or sets a value that controls whether the port-forwarding service accepts
    /// 'direct-tcpip' channel open requests and forwards the channel connections to the local port.
    /// @remarks The default is true.
    ///
    ///
    /// This property is typically initialized before connecting a session (if not keeping the
    /// default). It may be changed at any time while the session is connected, and the new value
    /// will affect any new connection requests after that, but not previously-forwarded ports.
    ///
    ///
    /// Regardless of whether this is enabled, the remote side can open 'forwarded-tcpip' channels
    /// to connect to ports that were explicitly forwarded by this side.
    private var _acceptRemoteConnectionsForNonForwardedPorts bool = true

    prop AcceptRemoteConnectionsForNonForwardedPorts bool {
        get {
            return _acceptRemoteConnectionsForNonForwardedPorts
        }
        set {
            _acceptRemoteConnectionsForNonForwardedPorts = value
        }
    }

    /// Gets the collection of ports that are currently being forwarded from the remote side
    /// to the local side.
    /// @remarks Ports are added to this collection when (cref:ForwardFromRemotePortAsync) or
    /// (cref:StreamFromRemotePortAsync) is called (and the other side accepts the
    /// 'tcpip-forward' request), and then are removed when the (cref:RemotePortForwarder)
    /// is disposed (which also sends a 'cancel-tcpip-forward' message).
    ///
    ///
    /// Each forwarded port may have 0 or more active connections (channels).
    ///
    ///
    /// The collection does not include direct connections initiated via
    /// (cref:ForwardToRemotePortAsync) or (cref:StreamToRemotePortAsync).
    ///
    ///
    /// Local forwarded ports may or may not have local TCP listeners automatically set up,
    /// depending on the value of (cref:AcceptLocalConnectionsForForwardedPorts).
    prop LocalForwardedPorts ForwardedPortsCollection {
        get;
    }

    /// Gets the collection of ports that are currently being forwarded from the local side
    /// to the remote side.
    /// @remarks Ports are added to this collection when the port-forwarding service handles a
    /// 'tcpip-forward' request message, and removed when it receives a 'cancel-tcpip-forward'
    /// request message.
    ///
    ///
    /// Each forwarded port may have 0 or more active connections (channels).
    ///
    ///
    /// The collection does not include direct connections initiated via
    /// (cref:ForwardToRemotePortAsync) or (cref:StreamToRemotePortAsync).
    prop RemoteForwardedPorts ForwardedPortsCollection {
        get;
    }

    /// Event raised when an incoming or outgoing connection to a forwarded port is
    /// about to be established.
    event ForwardedPortConnecting EventHandler[ForwardedPortConnectingEventArgs]

    internal async func OnForwardedPortConnectingAsync(
        port int32,
        isIncoming bool,
        stream SshStream,
        cancellation CancellationToken
    ) Stream? {
        if ForwardedPortConnecting != nil {
            try {
                let e = ForwardedPortConnectingEventArgs(port, isIncoming, stream, cancellation)
                ForwardedPortConnecting?(this, e)
                // The event-handler may optionally return a task that will provide a transformed stream.
                if e.TransformTask != nil {
                    return await e.TransformTask!!.ConfigureAwait(false)
                }
            } catch (ex Exception) {
                Trace.TraceEvent(
                    TraceEventType.Warning,
                    SshTraceEventIds.PortForwardConnectionFailed,
                    "Forwarded port connecting event-handler failed: ${ex.Message}"
                )
                // A null stream result will cause the caller to close the connection.
                return nil
            }
        }
        return stream
    }

    /// Gets or sets a factory for creating TCP listeners.
    /// @remarks Applications may override this factory to provide custom logic for selecting
    /// local port numbers to listen on for port-forwarding.
    ///
    ///
    /// This factory is not used when (cref:AcceptLocalConnectionsForForwardedPorts) is
    /// set to false.
    private var _tcpListenerFactory ITcpListenerFactory = DefaultTcpListenerFactory()

    prop TcpListenerFactory ITcpListenerFactory {
        get {
            return _tcpListenerFactory
        }
        set {
            _tcpListenerFactory = value
        }
    }

    /// Gets or sets a factory for creating port-forwarding messages.
    /// @remarks A message factory enables applications to extend port-forwarding by providing custom
    /// message subclasses that may include additional properties.
    private var _messageFactory IPortForwardMessageFactory = DefaultPortForwardMessageFactory()

    prop MessageFactory IPortForwardMessageFactory {
        get {
            return _messageFactory
        }
        set {
            _messageFactory = value
        }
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
    async func ForwardFromRemotePortAsync(
        remoteIPAddress IPAddress?,
        remotePort int32,
        localHost string,
        localPort int32,
        cancellation CancellationToken
    ) RemotePortForwarder? {
        var remotePort = remotePort
        if remoteIPAddress == nil {
            throw ArgumentNullException("remoteIPAddress")
        }
        if remotePort < 0 {
            throw ArgumentOutOfRangeException("remotePort")
        }
        if string.IsNullOrEmpty(localHost) {
            throw ArgumentNullException("localHost")
        }
        if localPort <= 0 {
            throw ArgumentOutOfRangeException("localPort")
        }
        if LocalForwardedPorts.Any((p ForwardedPort) -> p.LocalPort == localPort) {
            throw InvalidOperationException("Local port $localPort is already forwarded.")
        } else if remotePort > 0 && LocalForwardedPorts.Any((p ForwardedPort) -> p.RemotePort == remotePort) {
            throw InvalidOperationException("Remote port $remotePort is already forwarded.")
        }
        let forwarder = RemotePortForwarder(this, Session, remoteIPAddress, remotePort, localHost, localPort)
        let request = await MessageFactory.CreateRequestMessageAsync(remotePort).ConfigureAwait(false)
        if !(await forwarder.RequestAsync(request, cancellation).ConfigureAwait(false)) {
            // The remote side rejected the forwarding request, or it was a duplicate request.
            return nil
        }
        remotePort = forwarder.RemotePort
        let remoteEndPoint = IPEndPoint(remoteIPAddress, remotePort)
        lock DisposablesLock {
            // The remote port is the port sent in the message to the other side,
            // so the connector is indexed on that port number, rather than the local port.
            //
            // Do not track duplicate port forwarders. (The remote side may not have detected the
            // duplicate if not accepting local connections.)
            if this.remoteConnectors.ContainsKey(remotePort) {
                // Do not dispose the forwarder because that would send a message to cancel
                // forwarding of the port.
                return nil
            }
            this.remoteConnectors.Add(remotePort, forwarder)
        }
        let forwardedPort = ForwardedPort(localPort, remotePort, isRemote: false)
        LocalForwardedPorts.AddOrUpdatePort(forwardedPort)
        forwarder.AddDisposedHandler(
            (_ object?, _ EventArgs) -> {
                LocalForwardedPorts.RemovePort(forwardedPort)
                lock DisposablesLock {
                    this.remoteConnectors.Remove(remotePort)
                }
            }
        )
        return forwarder
    }

    /// Starts listening on a local port and forwards incoming connections as SSH channels
    /// of type 'direct-tcpip', which will then be relayed to a specified remote port,
    /// regardless of whether the remote side has explicitly forwarded that port.
    /// @param localIPAddress IP address of the interface to bind to on the local
    /// side.
    /// @param localPort The local port number to listen on, or 0 to choose an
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
    async func ForwardToRemotePortAsync(
        localIPAddress IPAddress?,
        localPort int32,
        remoteHost string,
        remotePort int32,
        cancellation CancellationToken
    ) LocalPortForwarder {
        if localIPAddress == nil {
            throw ArgumentNullException("localIPAddress")
        }
        if localPort < 0 {
            throw ArgumentOutOfRangeException("localPort")
        }
        if string.IsNullOrEmpty(remoteHost) {
            throw ArgumentNullException("remoteHost")
        }
        if remotePort <= 0 {
            throw ArgumentOutOfRangeException("remotePort")
        }
        lock DisposablesLock {
            if this.localForwarders.ContainsKey(remotePort) {
                throw InvalidOperationException("Port $remotePort is already forwarded.")
            }
        }
        let forwarder = LocalPortForwarder(
            this,
            Session,
            ReversePortForwardChannelType,
            localIPAddress,
            localPort,
            remoteHost,
            remotePort
        )
        await forwarder.StartForwardingAsync(cancellation).ConfigureAwait(false)
        // The remote port is the port sent in the message to the other side,
        // so the forwarder is indexed on that port number, rather than the local port.
        lock DisposablesLock {
            this.localForwarders.Add(remotePort, forwarder)
        }
        forwarder.AddDisposedHandler(
            (_ object?, _ EventArgs) -> {
                lock DisposablesLock {
                    this.localForwarders.Remove(remotePort)
                }
            }
        )
        return forwarder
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
    async func StreamFromRemotePortAsync(
        remoteIPAddress IPAddress?,
        remotePort int32,
        cancellation CancellationToken
    ) RemotePortStreamer? {
        var remotePort = remotePort
        if remoteIPAddress == nil {
            throw ArgumentNullException("remoteIPAddress")
        }
        if remotePort < 0 {
            throw ArgumentOutOfRangeException("remotePort")
        }
        let streamer = RemotePortStreamer(Session, remoteIPAddress, remotePort)
        let request = await MessageFactory.CreateRequestMessageAsync(remotePort).ConfigureAwait(false)
        if !(await streamer.RequestAsync(request, cancellation).ConfigureAwait(false)) {
            streamer.DisposeService()
            return nil
        }
        remotePort = streamer.RemotePort
        let remoteEndPoint = IPEndPoint(remoteIPAddress, remotePort)
        lock DisposablesLock {
            // The remote port is the port sent in the message to the other side,
            // so the connector is indexed on that port number. (There is no local port anyway.)
            this.remoteConnectors.Add(remotePort, streamer)
        }
        let forwardedPort = ForwardedPort(localPort: nil, remotePort, isRemote: false)
        LocalForwardedPorts.AddOrUpdatePort(forwardedPort)
        streamer.AddDisposedHandler(
            (_ object?, _ EventArgs) -> {
                LocalForwardedPorts.RemovePort(forwardedPort)
                lock DisposablesLock {
                    this.remoteConnectors.Remove(remotePort)
                }
            }
        )
        return streamer
    }

    /// Opens a stream for an SSH channel of type 'direct-tcpip' that is relayed to remote port,
    /// regardless of whether the remote side has explicitly forwarded that port.
    /// @param remoteHost The destination host for forwarded connections; typically
    /// "localhost" but may be a hostname to be resolved on the remote side.
    /// @param remotePort The destination port for forwarded connections.
    /// (Must not be 0.)
    /// @param cancellation Cancellation token for the request; note this cannot
    /// cancel streaming once it has started; dispose the returned stream for that.
    /// @returns A stream that is relayed to the remote port.
    /// @exception SshChannelException The streaming channel could not be opened,
    /// either because it was rejected by the remote side, or the remote connection failed.
    async func StreamToRemotePortAsync(remoteHost string, remotePort int32, cancellation CancellationToken) SshStream {
        if string.IsNullOrEmpty(remoteHost) {
            throw ArgumentNullException("remoteHost")
        }
        if remotePort <= 0 {
            throw ArgumentOutOfRangeException("remotePort")
        }
        let channel = await OpenChannelAsync(
            Session,
            ReversePortForwardChannelType,
            originatorEndPoint: nil,
            remoteHost,
            remotePort,
            cancellation
        ).ConfigureAwait(false)
        return SshStream(channel)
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
    async func ConnectToForwardedPortAsync(forwardedPort int32, cancellation CancellationToken) Stream {
        if forwardedPort <= 0 {
            throw ArgumentOutOfRangeException("forwardedPort")
        }
        let channel = await OpenChannelAsync(
            Session,
            PortForwardChannelType,
            originatorEndPoint: nil,
            host: IPAddress.Loopback.ToString(),
            forwardedPort,
            cancellation
        ).ConfigureAwait(false)
        // The channel will be disposed when the connection ends.
        // The SshStream does not need to be disposed separately.
        // The event handler may return a transformed stream.
        let forwardedStream Stream? = await OnForwardedPortConnectingAsync(
            forwardedPort,
            isIncoming: false,
            SshStream(channel),
            cancellation
        ).ConfigureAwait(false)
        if forwardedStream == nil {
            channel.Dispose()
            throw SshChannelException(
                "The connection to the forwarded port was rejected by the connecting event-handler."
            )
        }
        return forwardedStream
    }

    /// Waits asynchronously for the remote side to forward an expected port number.
    /// @param forwardedPort Remote port number that is expected to be forwarded.
    /// @param cancellation Token that can be used to cancel waiting.
    /// @returns A task that completes when the expected port number has been forwarded.
    /// @exception ObjectDisposedException The session was closed while waiting.
    /// @remarks A common pattern for some applications may be to call this method just before
    /// (cref:ConnectToForwardedPortAsync).
    async func WaitForForwardedPortAsync(forwardedPort int32, cancellation CancellationToken) {
        if RemoteForwardedPorts.Any((p ForwardedPort) -> p.RemotePort == forwardedPort) {
            // It's already forwarded, so there's no need to wait.
            return
        }
        let waitCompletion = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        let portForwardedHandler EventHandler[ForwardedPortEventArgs] = (_ object?, e ForwardedPortEventArgs) -> {
            if e.Port.RemotePort == forwardedPort {
                waitCompletion.TrySetResult(true)
            }
        }
        let sessionClosedHandler EventHandler[SshSessionClosedEventArgs] = (_ object?, _ SshSessionClosedEventArgs) -> {
            waitCompletion.TrySetException(ObjectDisposedException("The session was closed."))
            return
        }
        try {
            this.RemoteForwardedPorts.PortAdded += portForwardedHandler
            this.Session.Closed += sessionClosedHandler
            // Avoid a potential timing issue by checking again after setting up the event-handler.
            if RemoteForwardedPorts.Any((p ForwardedPort) -> p.RemotePort == forwardedPort) {
                waitCompletion.TrySetResult(true)
            }
            await waitCompletion.Task.WaitAsync(cancellation).ConfigureAwait(false)
        } finally {
            this.RemoteForwardedPorts.PortAdded -= portForwardedHandler
            this.Session.Closed -= sessionClosedHandler
        }
    }

    protected open override async func OnSessionRequestAsync(
        request SshRequestEventArgs[SessionRequestMessage]?,
        cancellation CancellationToken
    ) {
        if request == nil {
            throw ArgumentNullException("request")
        } else if request.RequestType != PortForwardRequestType && request.RequestType != CancelPortForwardRequestType {
            throw ArgumentException("Unexpected request type: " + request.RequestType)
        }
        let portForwardRequest = request.Request.ConvertTo[PortForwardRequestMessage]()
        var response SshMessage? = nil
        var localPort int32? = nil
        let localIPAddress IPAddress? = IPAddressConversions.FromString(portForwardRequest.AddressToBind)
        if localIPAddress == nil {
            let address = portForwardRequest.AddressToBind
            Session.Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.PortForwardRequestInvalid,
                "${"PortForwardingService"} failed to parse address: $address"
            )
        } else if request.RequestType == PortForwardRequestType &&
            portForwardRequest.Port != uint32(0) &&
            this.localForwarders.ContainsKey(int32(portForwardRequest.Port)) {
            // The port is already forwarded, so a failure response will be returned. This may happen
            // when re-connecting, to ensure the state of forwarded ports is consistent.
            //
            // Note duplicate ports are not detected here when AcceptLocalConnectionsForForwardedPorts
            // is false; in that case duplicate port requests may succeed (if authorized below), though
            // they don't really do anything.
            let message = "${"PortForwardingService"} port ${portForwardRequest.Port} " + "is already forwarded."
            Session.Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.PortForwardRequestInvalid, message)
        } else {
            let args = SshRequestEventArgs[SessionRequestMessage](
                request.RequestType,
                portForwardRequest,
                Session.Principal
            )
            await base.OnSessionRequestAsync(args, cancellation).ConfigureAwait(false)
            if args.IsAuthorized {
                if request.RequestType == PortForwardRequestType {
                    try {
                        localPort = await StartForwardingAsync(
                            localIPAddress,
                            int32(portForwardRequest.Port),
                            cancellation
                        ).ConfigureAwait(false)
                    } catch (SocketException) {
                        // The exception is already traced.

                    }
                    if localPort != nil {
                        // The chosen local port may be different from the requested port. Use the
                        // requested port in the response, unless the request was for a random port.
                        let forwardedPort = if portForwardRequest.Port == uint32(0) {
                            uint32(localPort)
                        } else {
                            portForwardRequest.Port
                        }
                        let portResponse = await this
                            .MessageFactory
                            .CreateSuccessMessageAsync(int32(forwardedPort))
                            .ConfigureAwait(false)
                        portResponse.Port = forwardedPort
                        response = portResponse
                    }
                } else if request.RequestType == CancelPortForwardRequestType {
                    if await CancelForwardingAsync(int32(portForwardRequest.Port), cancellation).ConfigureAwait(false) {
                        response = SessionRequestSuccessMessage()
                    }
                }
            }
        }
        request.ResponseTask = Task.FromResult(response ?? SessionRequestFailureMessage())
        if response is PortForwardSuccessMessage portForwardResponse {
            request.ResponseContinuation = (_ SshMessage) -> {
                // Add to the collection (and raise event) after sending the response,
                // to ensure event-handlers can immediately open a channel.
                let forwardedPort = ForwardedPort(
                    localPort: localPort ?? int32(portForwardResponse.Port),
                    remotePort: int32(portForwardResponse.Port),
                    isRemote: true
                )
                RemoteForwardedPorts.AddOrUpdatePort(forwardedPort)
                return Task.CompletedTask
            }
        }
    }

    private async func StartForwardingAsync(
        localIPAddress IPAddress,
        remotePort int32,
        cancellation CancellationToken
    ) int32? {
        var remotePort = remotePort
        cancellation.ThrowIfCancellationRequested()
        if AcceptLocalConnectionsForForwardedPorts {
            // The local port is initially set to the remote port, but it may change
            // when starting forwarding, if there was a conflict.
            var localPort = remotePort
            let forwarder = LocalPortForwarder(
                this,
                Session,
                PortForwardChannelType,
                localIPAddress,
                localPort,
                remoteHost: nil,
                if remotePort == 0 {
                    nil
                } else {
                    remotePort
                }
            )
            await forwarder.StartForwardingAsync(cancellation).ConfigureAwait(false)
            localPort = forwarder.LocalPort
            if remotePort == 0 {
                // The other side requested a random port. Reply with the chosen port number.
                remotePort = localPort
            }
            // The remote port is the port referenced in exchanged messages,
            // so the forwarder is indexed on that port number, rather than the local port.
            lock DisposablesLock {
                if localForwarders.ContainsKey(remotePort) {
                    // The forwarder (TCP listener factory) chose a port that is already forwarded.
                    // This can happen (though its' very unlikely) if a random port was requested.
                    // Returning null here causes the forward request to be rejected.
                    forwarder.DisposeService()
                    return nil
                }
                this.localForwarders.Add(remotePort, forwarder)
            }
            forwarder.AddDisposedHandler(
                (_ object?, _ EventArgs) -> {
                    let forwardedPort = ForwardedPort(localPort, remotePort, isRemote: true)
                    RemoteForwardedPorts.RemovePort(forwardedPort)
                    lock DisposablesLock {
                        this.localForwarders.Remove(remotePort)
                    }
                }
            )
            return forwarder.LocalPort
        } else if remotePort != 0 {
            return remotePort
        } else {
            return nil
        }
    }

    private func CancelForwardingAsync(forwardedPort int32, cancellation CancellationToken) Task[bool] {
        cancellation.ThrowIfCancellationRequested()
        lock DisposablesLock {
            var forwarder LocalPortForwarder?
            if this.localForwarders.TryGetValue(forwardedPort, out forwarder) {
                localForwarders.Remove(forwardedPort)
                forwarder!!.DisposeService()
                return Task.FromResult(true)
            }
        }
        let port = ForwardedPort(forwardedPort, forwardedPort, isRemote: true)
        if RemoteForwardedPorts.RemovePort(port) {
            return Task.FromResult(true)
        }
        return Task.FromResult(false)
    }

    protected open override async func OnChannelOpeningAsync(
        request SshChannelOpeningEventArgs?,
        cancellation CancellationToken
    ) {
        if request == nil {
            throw ArgumentNullException("request")
        }
        let channelType string? = request.Request.ChannelType
        if channelType != PortForwardChannelType && channelType != ReversePortForwardChannelType {
            request.FailureReason = SshChannelOpenFailureReason.UnknownChannelType
            return
        }
        var remoteConnector RemotePortConnector? = nil
        let portForwardMessage = request.Request as PortForwardChannelOpenMessage ??
            request.Request.ConvertTo[PortForwardChannelOpenMessage]()
        if request.IsRemoteRequest {
            if channelType == PortForwardChannelType {
                let remoteIPAddress = IPAddressConversions.FromString(portForwardMessage.Host)
                let remoteEndPoint = IPEndPoint(remoteIPAddress, int32(portForwardMessage.Port))
                // There's a potential race condition at this point if the other side tried to
                // open a channel immediately after forwarding started. Poll for a short time
                // to give a chance for the remote connector to be added to the collection by
                // ForwardFromRemotePortAsync() or StreamFromRemotePortAsync().
                for var i = 0; i < 20 && remoteConnector == nil; i++ {
                    lock DisposablesLock {
                        this.remoteConnectors.TryGetValue(int32(portForwardMessage.Port), out remoteConnector)
                    }
                    if remoteConnector == nil {
                        await Task.Delay(10, cancellation).ConfigureAwait(false)
                    }
                }
                if remoteConnector == nil {
                    let errorMessage = "${"PortForwardingService"} received forwarding " +
                        "channel for $remoteEndPoint that was not requested."
                    Session.Trace.TraceEvent(
                        TraceEventType.Warning,
                        SshTraceEventIds.PortForwardChannelInvalid,
                        errorMessage
                    )
                    request.FailureReason = SshChannelOpenFailureReason.ConnectFailed
                    request.FailureDescription = errorMessage
                    return
                }
            } else if !AcceptRemoteConnectionsForNonForwardedPorts {
                let errorMessage = "The session has disabled connections to non-forwarded ports."
                Session.Trace.TraceEvent(
                    TraceEventType.Warning,
                    SshTraceEventIds.PortForwardChannelOpenFailed,
                    errorMessage
                )
                request.FailureReason = SshChannelOpenFailureReason.AdministrativelyProhibited
                request.FailureDescription = errorMessage
                return
            }
        }
        let portForwardRequest = SshChannelOpeningEventArgs(
            portForwardMessage,
            request.Channel,
            request.IsRemoteRequest
        )
        await base.OnChannelOpeningAsync(portForwardRequest, cancellation).ConfigureAwait(false)
        request.FailureReason = portForwardRequest.FailureReason
        request.FailureDescription = portForwardRequest.FailureDescription
        request.OpeningTask = portForwardRequest.OpeningTask
        if request.FailureReason == SshChannelOpenFailureReason.None &&
            request.IsRemoteRequest &&
            ForwardConnectionsToLocalPorts {
            if remoteConnector != nil {
                // The forwarding was initiated by this session.
                await remoteConnector.OnForwardedChannelOpeningAsync(request, cancellation).ConfigureAwait(false)
                let remoteForwarder = remoteConnector as RemotePortForwarder
                let forwardedPort = ForwardedPort(
                    localPort: remoteForwarder?.LocalPort,
                    remotePort: remoteForwarder?.RemotePort ?? int32(portForwardMessage.Port),
                    isRemote: false
                )
                LocalForwardedPorts.AddChannel(forwardedPort, request.Channel)
            } else {
                // The forwarding was initiated by the remote session.
                await RemotePortForwarder.ForwardChannelAsync(
                    this,
                    request,
                    localHost: portForwardMessage.Host,
                    localPort: int32(portForwardMessage.Port),
                    remotePort: int32(portForwardMessage.Port),
                    Session.Trace,
                    cancellation
                )
                    .ConfigureAwait(false)
                // On failure, don't close the channel here: it is not yet open, so CloseAsync
                // would wait forever for sending to be enabled. The connection service sends
                // the open-failure message and disposes the channel.

            }
        }
    }

    internal async func OpenChannelAsync(
        session SshSession,
        channelType string,
        originatorEndPoint IPEndPoint?,
        host string,
        port int32,
        cancellation CancellationToken,
        waitForForwardedPort bool = false
    ) SshChannel {
        var forwardedPort ForwardedPort? = nil
        if channelType == PortForwardChannelType {
            forwardedPort = FindRemoteForwardedPort(port)
            if forwardedPort == nil && waitForForwardedPort {
                // The local forwarder starts listening before the port is published, which happens
                // only after the forward response is sent. Wait for it rather than failing a
                // connection that arrived in between.
                await WaitForForwardedPortAsync(port, cancellation).ConfigureAwait(false)
                forwardedPort = FindRemoteForwardedPort(port)
            }
            if forwardedPort == nil {
                throw InvalidOperationException("Port $port is not being forwarded.")
            }
        }
        let originatorAddress = originatorEndPoint?.Address?.ToString() ?? string.Empty
        let openMessage = await MessageFactory.CreateChannelOpenMessageAsync(port).ConfigureAwait(false)
        openMessage.ChannelType = channelType
        openMessage.OriginatorIPAddress = originatorAddress
        openMessage.OriginatorPort = uint32((originatorEndPoint?.Port ?? 0))
        openMessage.Host = host
        openMessage.Port = uint32(port)
        let trace = this.Session.Trace
        var channel SshChannel
        try {
            channel = await session.OpenChannelAsync(openMessage, nil, cancellation).ConfigureAwait(false)
            let traceMessage = "${"PortForwardingService"} opened $channelType channel " +
                "#${channel.ChannelId} for $host:$port."
            trace.TraceEvent(TraceEventType.Information, SshTraceEventIds.PortForwardChannelOpened, traceMessage)
        } catch (ex Exception) {
            let traceErrorMessage = "${"PortForwardingService"} failed to open " +
                "$channelType channel for $host:$port: ${ex.Message}"
            trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.PortForwardChannelOpenFailed, traceErrorMessage)
            rethrow
        }
        if channelType == PortForwardChannelType {
            RemoteForwardedPorts.AddChannel(forwardedPort!!, channel)
        }
        return channel
    }

    private func FindRemoteForwardedPort(port int32) ForwardedPort? {
        return RemoteForwardedPorts.FirstOrDefault(
            (p ForwardedPort) -> p.RemotePort == port || (p.RemotePort == nil && p.LocalPort == port)
        )
    }

    internal func AddStreamForwarder(streamForwarder StreamForwarder) {
        lock DisposablesLock {
            if this.disposed {
                streamForwarder.Dispose()
            } else {
                this.streamForwarders.Add(streamForwarder)
            }
        }
        streamForwarder.Closed += (_ object?, _ EventArgs) -> {
            lock DisposablesLock {
                this.streamForwarders.Remove(streamForwarder)
            }
        }
    }

    protected open override func Dispose(disposing bool) {
        if disposing && !this.disposed {
            let disposables = List[IDisposable]()
            lock DisposablesLock {
                if this.disposed {
                    return
                }
                this.disposed = true
                // Do not dispose StreamForwarder objects here, since they may be transferred to
                // other sessions when reconnecting. The StreamForwarders will self-dispose when
                // their underlying transport streams are closed.
                this.streamForwarders.Clear()
                disposables.AddRange(this.localForwarders.Values)
                this.localForwarders.Clear()
                disposables.AddRange(this.remoteConnectors.Values)
                this.remoteConnectors.Clear()
            }
            for disposable in disposables {
                disposable.Dispose()
            }
        }
        base.Dispose(disposing)
    }

    shared {
        internal const PortForwardRequestType string = "tcpip-forward"
        internal const CancelPortForwardRequestType string = "cancel-tcpip-forward"
        internal const PortForwardChannelType string = "forwarded-tcpip"
        internal const ReversePortForwardChannelType string = "direct-tcpip"
    }
}
