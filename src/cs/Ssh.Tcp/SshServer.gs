// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Events
import Microsoft.DevTunnels.Ssh.Messages
import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Net
import System.Net.Sockets
import System.Threading
import System.Threading.Tasks
import SystemObject = System.Object

@file: DefineSymbol("TRACE")

/// Enables accepting SSH sessions on a TCP socket.
/// @remarks It's possible to create an `SshServerSession` over any `Stream` instance;
/// this class is merely a convenient helper that manages creating sessions
/// over `Stream` instances obtained from a `TcpListener`.
open class SshServer : IDisposable {
    private let config SshSessionConfiguration
    private let disposeCancellationSource CancellationTokenSource
    private let sessionsLock object = SystemObject()
    private let sessions List[SshServerSession]
    private let reconnectableSessions List[SshServerSession]?
    private let trace TraceSource

    init(config SshSessionConfiguration?, trace TraceSource?) {
        if config == nil {
            throw ArgumentNullException("config")
        }
        if trace == nil {
            throw ArgumentNullException("trace")
        }
        this.config = config
        this.trace = trace
        this.disposeCancellationSource = CancellationTokenSource()
        this.sessions = List[SshServerSession]()
        if config.ProtocolExtensions.Contains(SshProtocolExtensionNames.SessionReconnect) {
            this.reconnectableSessions = List[SshServerSession]()
        }
    }

    prop Sessions IReadOnlyCollection[SshServerSession] -> this.sessions
    event SessionAuthenticating EventHandler[SshAuthenticatingEventArgs]
    event SessionOpened EventHandler[SshServerSession]
    event SessionRequest EventHandler[SshRequestEventArgs[SessionRequestMessage]]
    event ChannelOpening EventHandler[SshChannelOpeningEventArgs]
    event ChannelRequest EventHandler[SshRequestEventArgs[ChannelRequestMessage]]
    event ExceptionRaised EventHandler[Exception]
    private var _credentials SshServerCredentials = SshServerCredentials()

    prop Credentials SshServerCredentials {
        get {
            return _credentials
        }
        set {
            _credentials = value
        }
    }

    /// Gets or sets a factory for creating TCP listeners.
    /// @remarks Applications may override this factory to provide custom logic for selecting
    /// local port numbers to listen on for port-forwarding.
    private var _tcpListenerFactory ITcpListenerFactory = DefaultTcpListenerFactory()

    prop TcpListenerFactory ITcpListenerFactory {
        get {
            return _tcpListenerFactory
        }
        set {
            _tcpListenerFactory = value
        }
    }

    async func AcceptSessionsAsync(localPort int32, localAddress IPAddress? = nil) {
        var localPort = localPort
        var localAddress = localAddress
        localAddress ??= IPAddress.Any
        let portPrefix = if localAddress.Equals(IPAddress.Any) {
            "port "
        } else {
            localAddress.ToString() + ":"
        }
        var listener TcpListener
        try {
            listener = await TcpListenerFactory.CreateTcpListenerAsync(
                remotePort: nil,
                localAddress,
                localPort,
                canChangeLocalPort: false,
                this.trace,
                CancellationToken.None
            )
                .ConfigureAwait(false)
        } catch (sockex SocketException) {
            this.trace.TraceEvent(
                TraceEventType.Error,
                SshTraceEventIds.ServerListenFailed,
                "${"SshServer"} failed to listen on $portPrefix$localPort: ${sockex.Message}"
            )
            rethrow
        }
        localPort = (cast[IPEndPoint](listener.LocalEndpoint)).Port
        {
            using let _ = this.disposeCancellationSource.Token.Register(listener.Stop)
            this.trace.TraceEvent(
                TraceEventType.Information,
                SshTraceEventIds.ServerListening,
                "${"SshServer"} listening on $portPrefix$localPort."
            )
            try {
                while true {
                    let stream Stream? = await AcceptConnectionAsync(listener).ConfigureAwait(false)
                    if stream == nil {
                        // The server was disposed.
                        break
                    }
                    this.trace.TraceEvent(
                        TraceEventType.Information,
                        SshTraceEventIds.ServerClientConnected,
                        "${"SshServer"} client connected."
                    )
                    let session = SshServerSession(this.config, this.reconnectableSessions, this.trace)
                    session.Credentials = Credentials
                    lock this.sessionsLock {
                        this.sessions.Add(session)
                    }
                    session.Authenticating += (s object?, e SshAuthenticatingEventArgs) -> {
                        SessionAuthenticating?(s, e)
                    }
                    session.Request += (s object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
                        SessionRequest?(s, e)
                    }
                    session.ChannelOpening += (s object?, e SshChannelOpeningEventArgs) -> {
                        ChannelOpening?(this, e)
                        if e.FailureReason == SshChannelOpenFailureReason.None {
                            e.Channel.Request += (cs object?, ce SshRequestEventArgs[ChannelRequestMessage]) -> {
                                ChannelRequest?(cs, ce)
                            }
                        }
                    }
                    session.Closed += (s object?, e SshSessionClosedEventArgs) -> {
                        lock this.sessionsLock {
                            this.sessions.Remove(session)
                        }
                    }
                    SessionOpened?(this, session)
                    let task = Task.Run(
                        async () -> {
                            try {
                                await session.ConnectAsync(stream, CancellationToken.None).ConfigureAwait(false)
                            } catch (ex SshConnectionException) {
                                await session.CloseAsync(ex.DisconnectReason, ex).ConfigureAwait(false)
                                ExceptionRaised?(this, ex)
                            } catch (ex Exception) {
                                await session.CloseAsync(SshDisconnectReason.ProtocolError, ex).ConfigureAwait(false)
                                ExceptionRaised?(this, ex)
                            }
                        }
                    )
                }
            } catch (ex Exception) {
                ExceptionRaised?(this, ex)
            } finally {
                listener.Stop()
            }
        }
    }

    protected open async func AcceptConnectionAsync(listener TcpListener) Stream? {
        var tcpClient TcpClient
        try {
            tcpClient = await Task.Run(() -> listener.AcceptTcpClientAsync()).ConfigureAwait(false)
        } catch (SocketException) when this.disposeCancellationSource.IsCancellationRequested {
            // The server was disposed.
            return nil
        } catch (ObjectDisposedException) when this.disposeCancellationSource.IsCancellationRequested {
            // The server was disposed.
            return nil
        }
        tcpClient.Client.ConfigureSocketOptionsForSsh()
        let stream = tcpClient.GetStream()
        return stream
    }

    func Dispose() {
        this.Dispose(true)
        GC.SuppressFinalize(this)
    }

    protected open func Dispose(disposing bool) {
        if disposing {
            try {
                this.disposeCancellationSource.Cancel()
            } catch (ObjectDisposedException) {
                // The cancellation source was already disposed.

            }
            this.disposeCancellationSource.Dispose()
            for serverSession in this.sessions.ToArray() {
                serverSession.Dispose()
            }
            lock this.sessionsLock {
                this.sessions.Clear()
            }
        }
    }
}
