// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Events
import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Threading
import System.Threading.Tasks

@file: DefineSymbol("TRACE")

/// Establishes an end-to-end encrypted two-way authenticated data stream over an underlying
/// transport stream, using the SSH protocol but providing simplified interface that is limited to
/// a single duplex stream (channel).
/// @remarks This class is a complement to (cref:MultiChannelStream), which provides only the
/// channel-multiplexing functions of SSH.
///
/// To establish a secure connection, the two sides first establish an insecure transport stream
/// over a pipe, socket, or anything else. Then they encrypt and authenticate the connection
/// before beginning to send and receive data.
open class SecureStream : Stream {
    /// Creates a secure stream over an underlying transport stream, using client credentials
    /// to authenticate.
    /// @param transportStream Underlying (insecure) transport stream.
    /// @param clientCredentials Client authentication credentials.
    /// @param enableReconnect True to enable SSH reconnection; default is false.
    /// @param trace Optional trace source for SSH protocol tracing.
    init(
        transportStream Stream,
        clientCredentials SshClientCredentials,
        enableReconnect bool = false,
        trace TraceSource? = nil
    ) {
        ConnectCompletion = TaskCompletionSource[bool]()
        this.TransportStream = transportStream ?? throw ArgumentNullException("transportStream")
        this.Session = SshClientSession(
            if enableReconnect {
                SshSessionConfiguration.DefaultWithReconnect
            } else {
                SshSessionConfiguration.Default
            },
            trace ?? TraceSource("SecureStream")
        )
        this.Session.Authenticating += OnSessionAuthenticating
        this.Session.Disconnected += OnSessionDisconnected
        this.Session.Closed += OnSessionClosed
        this.ClientCredentials = clientCredentials ?? throw ArgumentNullException("clientCredentials")
    }

    /// Creates a secure stream over an underlying transport stream, using server credentials
    /// to authenticate.
    /// @param transportStream Underlying (insecure) transport stream.
    /// @param serverCredentials Server authentication credentials.
    /// @param reconnectableSessions Optional collection that tracks secure-stream
    /// server sessions available for reconnection; if null then reconnection is disabled.
    /// @param trace Optional trace source for SSH protocol tracing.
    init(
        transportStream Stream,
        serverCredentials SshServerCredentials,
        reconnectableSessions ICollection[SshServerSession]? = nil,
        trace TraceSource? = nil
    ) {
        ConnectCompletion = TaskCompletionSource[bool]()
        this.TransportStream = transportStream ?? throw ArgumentNullException("transportStream")
        this.Session = SshServerSession(
            if reconnectableSessions != nil {
                SshSessionConfiguration.DefaultWithReconnect
            } else {
                SshSessionConfiguration.Default
            },
            reconnectableSessions,
            trace ?? TraceSource("SecureStream")
        )
        this.Session.Authenticating += OnSessionAuthenticating
        this.Session.Disconnected += OnSessionDisconnected
        this.Session.Closed += OnSessionClosed
        this.ServerCredentials = serverCredentials ?? throw ArgumentNullException("serverCredentials")
    }

    /// Gets the underlying transport stream for the secure stream.
    protected prop TransportStream Stream {
        get;
        private set;
    }

    /// Gets the SSH session that implements the secure protocol.
    protected prop Session SshSession {
        get;
        private set;
    }

    /// Gets the client credentials, or null if this is the server side.
    protected prop ClientCredentials SshClientCredentials? {
        get;
    }

    /// Gets the server credentials, or null if this is the client side.
    protected prop ServerCredentials SshServerCredentials? {
        get;
    }

    /// Gets the secured stream established by this instance.
    protected prop Stream SshStream?

    /// Gets a completion source that completes when the stream is fully connected.
    /// @remarks Stream async read/write operations use this to wait for the connection.
    protected prop ConnectCompletion TaskCompletionSource[bool] {
        get;
    }

    /// Event raised when the secure stream is authenticating the client or server.
    event Authenticating EventHandler[SshAuthenticatingEventArgs]

    /// Event raised when the secure stream is disconnected while reconnection is enabled.
    /// @remarks After this is raised, a secure stream client application should call
    /// (cref:ReconnectAsync) with a new stream. (The secure stream server handles
    /// reconnections automatically during the session handshake.)
    event Disconnected EventHandler[EventArgs]

    /// Gets a value indicating whether the session is closed.
    prop IsClosed bool -> this.Session.IsClosed

    /// Event that is raised when underlying ssh session is closed.
    /// @remarks The event is raised before the session stream is closed.
    /// The stream will be closed after the event handler.
    event Closed EventHandler[SshSessionClosedEventArgs]

    /// Limits the amount of time that ConnectAsync() may wait for the initial
    /// session handshake (version exchange).
    prop ConnectTimeout TimeSpan? {
        get -> this.Session.ConnectTimeout
        set -> this.Session.ConnectTimeout = value
    }

    /// Initiates the SSH session over the transport stream by exchanging initial messages with the
    /// remote peer. Waits for the protocol version exchange, key exchange, authentication, and
    /// opened channel. Additional message processing is kicked off as a background task chain.
    /// @exception SshConnectionException The connection failed due to a protocol
    /// error.
    /// @exception TimeoutException The ConnectTimeout property is set and the initial
    /// version exchange could not be completed within the timeout.
    async func ConnectAsync(cancellation CancellationToken = default(CancellationToken)) {
        if Authenticating == nil {
            throw InvalidOperationException("An Authenticating event handler must be registered before connecting.")
        }
        try {
            if this.ServerCredentials != nil {
                let serverSession = cast[SshServerSession](this.Session)
                serverSession.Credentials = this.ServerCredentials!!
            }
            await this.Session.ConnectAsync(this.TransportStream, cancellation).ConfigureAwait(false)
            var channel SshChannel? = nil
            if this.ClientCredentials != nil {
                let clientSession = cast[SshClientSession](this.Session)
                if !(await clientSession.AuthenticateServerAsync(cancellation).ConfigureAwait(false)) {
                    throw SshConnectionException(
                        "Server authentication failed.",
                        SshDisconnectReason.HostKeyNotVerifiable
                    )
                }
                if !(
                    await clientSession.AuthenticateClientAsync(this.ClientCredentials!!, cancellation).ConfigureAwait(
                        false
                    )
                ) {
                    throw SshConnectionException(
                        "Client authentication failed.",
                        SshDisconnectReason.NoMoreAuthMethodsAvailable
                    )
                }
                channel = await this.Session.OpenChannelAsync(cancellation).ConfigureAwait(false)
            } else {
                channel = await this.Session.AcceptChannelAsync(cancellation).ConfigureAwait(false)
            }
            this.Stream = CreateStream(channel)
            channel.Closed += (_ object?, _ SshChannelClosedEventArgs) -> {
                cast[IDisposable](this).Dispose()
            }
        } catch (ObjectDisposedException) when this.Session.IsClosed {
            // The session was closed while waiting for the channel.
            // This can happen in reconnect scenarios.
            cast[IDisposable](this).Dispose()
            this.ConnectCompletion.TrySetResult(false)
        } catch (ex Exception) {
            let disconnectReason = (ex as SshConnectionException)?.DisconnectReason ?? SshDisconnectReason.ProtocolError
            await this.Session.CloseAsync(disconnectReason, ex).ConfigureAwait(false)
            this.ConnectCompletion.TrySetException(ex)
            rethrow
        }
        this.ConnectCompletion.TrySetResult(true)
    }

    /// Re-initiates the SSH session over a NEW transport stream by exchanging initial messages
    /// with the remote server. Waits for the secure reconnect handshake to complete. Additional
    /// message processing is kicked off as a background task chain.
    /// @exception SshConnectionException The connection failed due to a protocol
    /// error.
    /// @exception TimeoutException The ConnectTimeout property is set and the initial
    /// version exchange could not be completed within the timeout.
    /// @remarks Applies only to a secure stream client. (The secure stream server handles reconnections
    /// automatically during the session handshake.)
    async func ReconnectAsync(transportStream Stream, cancellation CancellationToken = default(CancellationToken)) {
        if !(this.Session is SshClientSession clientSession) {
            throw InvalidOperationException("Cannot reconnect SecureStream server.")
        }
        this.TransportStream = transportStream ?? throw ArgumentNullException("transportStream")
        await clientSession.ReconnectAsync(this.TransportStream, cancellation).ConfigureAwait(false)
    }

    /// Creates a stream instance for a channel. May be overridden to create a
    /// (cref:SshStream) subclass.
    protected open func CreateStream(channel SshChannel) SshStream {
        return SshStream(channel)
    }

    protected open override func Dispose(disposing bool) {
        if disposing {
            let sessionWasConnected = this.Session.IsConnected || this.Session.IsClosed
            if !this.Session.IsClosed {
                this
                    .Session
                    .Trace
                    .TraceEvent(
                    TraceEventType.Verbose,
                    SshTraceEventIds.ChannelClosed,
                    "${"SecureStream"} ${this.Session} closing."
                )
            }
            if let stream = this.Stream {
                cast[IDisposable](stream).Dispose()
            }
            this.Session.Dispose()
            if !sessionWasConnected {
                // If the session did not connect yet, it doesn't know about the stream and
                // won't dispose it. So dispose it here.
                this.TransportStream.Dispose()
            }
        }
        base.Dispose(disposing)
    }

    /// Close the SSH session with (cref:SshDisconnectReason.None) reason and dispose the underlying
    /// transport stream.
    async func CloseAsync() {
        // Disposing the session closes the channel, which causes this SecureStream to be disposed.
        await this
            .Session
            .CloseAsync(SshDisconnectReason.None, this.Session.GetType().Name + " disposed.")
            .ConfigureAwait(false)
        this.Session.Dispose()
        await this.TransportStream.DisposeAsync().ConfigureAwait(false)
    }

    /// The SSH software name and version of the remote client,
    /// parsed when a connection is made to the server
    prop RemoteVersion SshVersionInfo? -> this.Session.RemoteVersion

    private func OnSessionAuthenticating(sender object?, e SshAuthenticatingEventArgs) {
        Authenticating?(this, e)
    }

    private func OnSessionDisconnected(sender object?, e EventArgs) {
        Disconnected?(this, e)
    }

    private func OnSessionClosed(sender object?, e SshSessionClosedEventArgs) {
        this.Session.Closed -= OnSessionClosed
        Closed?(this, e)
    }

    open override prop CanRead bool -> true
    open override prop CanWrite bool -> true

    open override func Flush() {
        this.Stream?.Flush()
    }

    private prop ConnectedStream SshStream -> this.Stream ?? throw InvalidOperationException("Stream is not connected.")

    open override func Read(buffer[]uint8, offset int32, count int32) int32 {
        return ConnectedStream.Read(buffer, offset, count)
    }

    open override func Write(buffer[]uint8, offset int32, count int32) {
        ConnectedStream.Write(buffer, offset, count)
    }

    open override async func ReadAsync(buffer[]uint8, offset int32, count int32, cancellation CancellationToken) int32 {
        if !(await this.ConnectCompletion.Task.ConfigureAwait(false)) {
            return 0
        }
        return await ConnectedStream.ReadAsync(buffer, offset, count, cancellation).ConfigureAwait(false)
    }

    open override async func WriteAsync(buffer[]uint8, offset int32, count int32, cancellation CancellationToken) {
        if !(await this.ConnectCompletion.Task.ConfigureAwait(false)) {
            throw ObjectDisposedException("SecureStream")
        }
        await ConnectedStream.WriteAsync(buffer, offset, count, cancellation).ConfigureAwait(false)
    }

    open override prop CanSeek bool -> false

    open override prop Length int64 {
        get {
            throw NotSupportedException()
        }
    }

    open override prop Position int64 {
        get {
            throw NotSupportedException()
        }
        set {
            throw NotSupportedException()
        }
    }

    open override func Seek(offset int64, origin SeekOrigin) int64 {
        throw NotSupportedException()
    }

    open override func SetLength(value int64) {
        throw NotSupportedException()
    }
}
