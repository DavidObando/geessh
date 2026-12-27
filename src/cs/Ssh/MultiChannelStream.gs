// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Events
import Microsoft.DevTunnels.Ssh.Messages
import Microsoft.DevTunnels.Ssh.Services
import System
import System.Diagnostics
import System.IO
import System.Threading
import System.Threading.Tasks

/// Multiplexes multiple virtual streams (channels) over a single transport stream, using the
/// SSH protocol while providing a simplified interface without any encryption or authentication.
/// @remarks This class is a complement to (cref:SecureStream), which provides only the
/// encryption and authentication functions of SSH.
///
/// To communicate over multiple channels, two sides first establish a transport stream
/// over a pipe, socket, or anything else. Then one side accepts a channel while the
/// other side opens a channel. Either side can both open and accept channels over the
/// same transport stream, as long as the other side does the complementary action.
/// ```xmldoc
/// <example>
///
/// // On side A, where `transportStreamA` is already connected to B
/// var muxA = new MultiChannelStream(transportStreamA);
/// Stream channelA1 = await muxA.AcceptChannelAsync();
/// Stream channelA2 = await muxA.OpenChannelAsync();
///
/// // On side B, where `transportStreamB` is already connected to A
/// var muxB = new MultiChannelStream(transportStreamB);
/// Stream channelB1 = await muxA.OpenChannelAsync();
/// Stream channelB2 = await muxA.AcceptChannelAsync();
///
/// </example>
/// ```
open class MultiChannelStream : IDisposable {
    /// Creates a new multi-channel stream over an underlying transport stream.
    /// @param transportStream Stream that is used to multiplex all the channels.
    /// @param trace Optional trace source for SSH protocol tracing.
    init(transportStream Stream, trace TraceSource? = nil) {
        this.TransportStream = transportStream ?? throw ArgumentNullException("transportStream")
        this.Session = SshSession(SshSessionConfiguration.NoSecurity, trace ?? TraceSource("MultiChannelStream"))
        this.Session.Closed += OnSessionClosed
        this.Session.ChannelOpening += OnChannelOpening
    }

    /// Gets the underlying transport stream for the multi-channel stream.
    protected prop TransportStream Stream {
        get;
    }

    /// Gets the SSH session that implements the multi-channel protocol.
    protected prop Session SshSession {
        get;
    }

    /// Gets a value indicating whether the session is closed.
    prop IsClosed bool -> this.Session.IsClosed

    /// Gets or sets the maximum window size for channels within the multi-channel stream.
    /// @seealso SshChannel.MaxWindowSize
    private var _channelMaxWindowSize uint32 = SshChannel.DefaultMaxWindowSize

    prop ChannelMaxWindowSize uint32 {
        get {
            return _channelMaxWindowSize
        }
        set {
            _channelMaxWindowSize = value
        }
    }

    /// Event that is raised when a channel is requested.
    /// Check (cref:SshChannelOpeningEventArgs.IsRemoteRequest) to determine if the channel open request was
    /// initiated by the other party.
    /// The handler may set (cref:SshChannelOpeningEventArgs.FailureReason) to abort channel opening,
    /// or call (cref:AcceptChannelAsync(string?, CancellationToken)) or (cref:AcceptStreamAsync(string?,
    /// CancellationToken)) to accept the channel.
    /// @remarks Adding an event handler will activate the connection service on the session.
    /// @exception ObjectDisposedException If a handler is added when the underlying ssh session is closed.
    event ChannelOpening EventHandler[SshChannelOpeningEventArgs]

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
    /// remote peer. Waits for the protocol version exchange and key exchange. Additional message
    /// processing is kicked off as a background task chain.
    /// @exception SshConnectionException The connection failed due to a protocol
    /// error.
    /// @exception TimeoutException The ConnectTimeout property is set and the initial
    /// version exchange could not be completed within the timeout.
    open func ConnectAsync(cancellation CancellationToken = default(CancellationToken)) Task {
        // Activate the connection service (support for opening channels) before connecting.
        // This ensures that a channel request immediately after connection can be handled.
        // In a normal session this would be activated after key-exchange and authentication.
        this.Session.ActivateService[ConnectionService]()
        return this.Session.ConnectAsync(this.TransportStream, cancellation)
    }

    /// Connects, waits until the session closes or [`cancellation`](paramref) is cancelled, and then
    /// disposes the session and the transport stream.
    /// @param cancellation Cancellation token.
    /// @exception ObjectDisposedException If the session is already closed.
    /// @exception OperationCanceledException If [`cancellation`](paramref) is cancelled before the session
    /// ended.
    /// @exception SshConnectionException If the connection failed due to a protocol error.
    /// @exception TimeoutException If the ConnectTimeout property is set and the initial
    /// version exchange could not be completed within the timeout.
    async func ConnectAndRunUntilClosedAsync(cancellation CancellationToken = default(CancellationToken)) {
        let tcs = TaskCompletionSource[SshDisconnectReason](TaskCreationOptions.RunContinuationsAsynchronously)
        let onSessionClosedUntilRun EventHandler[SshSessionClosedEventArgs] = (
            sender object?,
            e SshSessionClosedEventArgs
        ) -> {
            tcs.TrySetResult(e.Reason)
            return
        }
        this.Session.Closed += onSessionClosedUntilRun
        try {
            await ConnectAsync(cancellation).ConfigureAwait(false)
            let disconnectReason = await tcs.Task.WaitAsync(cancellation).ConfigureAwait(false)
            if disconnectReason != SshDisconnectReason.ByApplication && disconnectReason != SshDisconnectReason.None {
                throw SshConnectionException("SSH connection failed", disconnectReason)
            }
        } catch (OperationCanceledException) when cancellation.IsCancellationRequested {
            // Expected.
            rethrow
        } catch (exception Exception) {
            let reason = if exception is SshConnectionException connectionException {
                connectionException.DisconnectReason
            } else {
                SshDisconnectReason.ConnectionLost
            }
            await this.Session.CloseAsync(reason, exception).ConfigureAwait(false)
            rethrow
        } finally {
            this.Session.Closed -= onSessionClosedUntilRun
            await CloseAsync().ConfigureAwait(false)
        }
    }

    /// Asynchronously waits for the other side to open a channel.
    /// @returns The accepted channel.
    /// @exception SshConnectionException There was a protocol error while establishing
    /// the session.
    /// @exception IOException There was a problem reading from or writing to the
    /// transport stream.
    func AcceptStreamAsync(cancellation CancellationToken = default(CancellationToken)) Task[SshStream] {
        return AcceptStreamAsync(nil, cancellation)
    }

    /// Asynchronously waits for the other side to open a channel.
    /// @param channelType Optional channel type to accept. Only a channel with the given type
    /// will be accepted by this call.
    /// @param cancellation Optional cancellation token.
    /// @returns The accepted channel.
    /// @exception SshConnectionException There was a protocol error while establishing
    /// the session.
    /// @exception IOException There was a problem reading from or writing to the
    /// transport stream.
    async func AcceptStreamAsync(
        channelType string?,
        cancellation CancellationToken = default(CancellationToken)
    ) SshStream {
        return CreateStream(await AcceptChannelAsync(channelType, cancellation).ConfigureAwait(false))
    }

    /// Asynchronously waits for the other side to open a channel.
    /// @param channelType Optional channel type to accept. Only a channel with the given type
    /// will be accepted by this call.
    /// @param cancellation Optional cancellation token.
    /// @returns The ssh channel being opened.
    async func AcceptChannelAsync(
        channelType string?,
        cancellation CancellationToken = default(CancellationToken)
    ) SshChannel {
        await ConnectAsync(cancellation).ConfigureAwait(false)
        let channel = await this.Session.AcceptChannelAsync(channelType, cancellation).ConfigureAwait(false)
        return channel
    }

    /// Opens a channel and asynchronously waits for the other side to accept it.
    /// @returns The opened channel.
    /// @exception SshChannelException The other side blocked the channel
    /// from opening.
    /// @exception SshConnectionException There was a protocol error while establishing
    /// the session or opening the channel.
    /// @exception IOException There was a problem reading from or writing to the
    /// transport stream.
    func OpenStreamAsync(cancellation CancellationToken = default(CancellationToken)) Task[SshStream] {
        return OpenStreamAsync(nil, cancellation)
    }

    /// Opens a channel and asynchronously waits for the other side to accept it.
    /// @param channelType Optional channel type to open. The other side must accept a
    /// channel with the given type.
    /// @param cancellation Optional cancellation token.
    /// @returns The opened channel.
    /// @exception SshChannelException The other side blocked the channel
    /// from opening.
    /// @exception SshConnectionException There was a protocol error while establishing
    /// the session or opening the channel.
    /// @exception IOException There was a problem reading from or writing to the
    /// transport stream.
    async func OpenStreamAsync(
        channelType string?,
        cancellation CancellationToken = default(CancellationToken)
    ) SshStream {
        return CreateStream(await OpenChannelAsync(channelType, cancellation).ConfigureAwait(false))
    }

    /// Opens a channel and asynchronously waits for the other side to accept it.
    /// @param channelType Optional channel type to open. The other side must accept a
    /// channel with the given type.
    /// @param cancellation Optional cancellation token.
    /// @returns The opened channel.
    open async func OpenChannelAsync(
        channelType string?,
        cancellation CancellationToken = default(CancellationToken)
    ) SshChannel {
        await this.Session.ConnectAsync(this.TransportStream, cancellation).ConfigureAwait(false)
        let openMessage = ChannelOpenMessage{ChannelType: channelType, MaxWindowSize: ChannelMaxWindowSize}
        let channel = await this.Session.OpenChannelAsync(openMessage, nil, cancellation).ConfigureAwait(false)
        return channel
    }

    /// Creates a stream instance for a channel. May be overridden to create a
    /// (cref:SshStream) subclass.
    protected open func CreateStream(channel SshChannel) SshStream {
        return SshStream(channel)
    }

    /// Disposes the SSH session and the underlying transport stream.
    func Dispose() {
        this.Dispose(true)
        GC.SuppressFinalize(this)
    }

    protected open func Dispose(disposing bool) {
        if disposing {
            this.Session.Dispose()
            // If the session has not connected yet, it doesn't know about the stream and won't dispose it.
            // So we dispose it explicitly here.
            this.TransportStream.Dispose()
        }
    }

    /// Close the SSH session with (cref:SshDisconnectReason.None) reason and dispose the underlying
    /// transport stream.
    open async func CloseAsync() {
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

    private func OnChannelOpening(sender object?, e SshChannelOpeningEventArgs) {
        if e.IsRemoteRequest {
            e.Channel.MaxWindowSize = ChannelMaxWindowSize
        }
        ChannelOpening?(this, e)
    }

    private func OnSessionClosed(sender object?, e SshSessionClosedEventArgs) {
        this.Session.Closed -= OnSessionClosed
        this.Session.ChannelOpening -= OnChannelOpening
        Closed?(this, e)
    }
}
