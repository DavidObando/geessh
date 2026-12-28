// Copyright (c) Microsoft. All rights reserved.

package GeeSsh

import GeeSsh.Events
import GeeSsh.Messages
import GeeSsh.Metrics
import GeeSsh.Services
import System
import System.Collections.Concurrent
import System.Diagnostics
import System.Threading
import System.Threading.Tasks
import SystemObject = System.Object

@file: DefineSymbol("TRACE")

/// Represents a channel on an SSH session. A sesssion may include multiple channels, which
/// are multiplexed over the connection. Each channel within a session has a unique integer ID.
@DebuggerDisplay("{ToString(),nq}")
open class SshChannel : IDisposable {
    private let connectionService ConnectionService
    private let sendSemaphore SemaphoreSlim = SemaphoreSlim(0)
    private let sendingWindowSemaphore SemaphoreSlim = SemaphoreSlim(1)
    private let channelRequestSemaphore SemaphoreSlim = SemaphoreSlim(1)
    private let requestCompletionSources ConcurrentQueue[TaskCompletionSource[bool]] = ConcurrentQueue[
        TaskCompletionSource[bool]
    ]()
    private let taskChain TaskChain

    // The send task decrements remoteWindowSize while the session's receive loop increments it
    // (on window-adjust messages), so both updates take this lock.
    private let remoteWindowSizeLock object = SystemObject()

    private var remoteWindowSize uint32
    private var maxWindowSize uint32
    private var windowSize uint32
    private var remoteClosed bool
    private var localClosed bool
    private var disposed bool
    private var sentEof bool
    private var exitStatus uint32?
    private var exitSignal string?
    private var exitErrorMessage string?

    internal init(
        connectionService ConnectionService?,
        channelType string?,
        channelId uint32,
        remoteChannelId uint32,
        remoteMaxWindowSize uint32,
        remoteMaxPacketSize uint32,
        openMessage ChannelOpenMessage,
        openConfirmationMessage ChannelOpenConfirmationMessage
    ) {
        Metrics = ChannelMetrics()
        if connectionService == nil {
            throw ArgumentNullException("connectionService")
        }
        if channelType == nil {
            throw ArgumentNullException(channelType)
        }
        this.connectionService = connectionService
        Trace = connectionService.Session.Trace
        taskChain = TaskChain(Trace)
        ChannelType = channelType
        ChannelId = channelId
        RemoteChannelId = remoteChannelId
        this.remoteWindowSize = remoteMaxWindowSize
        this.maxWindowSize = DefaultMaxWindowSize
        this.windowSize = this.maxWindowSize
        MaxPacketSize = Math.Min(remoteMaxPacketSize, DefaultMaxPacketSize)
        OpenMessage = openMessage
        OpenConfirmationMessage = openConfirmationMessage
    }

    /// The session that carries this channel.
    prop Session SshSession -> this.connectionService.Session

    prop Trace TraceSource {
        get;
    }

    /// Gets an object that reports measurements about the channel.
    prop Metrics ChannelMetrics {
        get;
    }

    /// Type of the channel, often (cref:SessionChannelType) but may be another
    /// value for a nonstandard channel type. (A session may carry multiple channels of the
    /// same type.)
    prop ChannelType string {
        get;
    }

    prop ChannelId uint32 {
        get;
    }

    prop RemoteChannelId uint32 {
        get;
        private set;
    }

    prop IsClosed bool -> this.localClosed || this.remoteClosed

    /// Gets the message that requested opening the channel.
    prop OpenMessage ChannelOpenMessage {
        get;
    }

    /// Gets the message that confirmed opening the channel.
    prop OpenConfirmationMessage ChannelOpenConfirmationMessage {
        get;
        internal set;
    }

    /// Event raised when a request message is received on the channel.
    event Request EventHandler[SshRequestEventArgs[ChannelRequestMessage]]

    /// Event raised when a data message is received on the channel.
    /// @remarks Users of a channel MUST add a `DataReceived` event handler immediately after a
    /// channel is opened/accepted, or else all sesssion communication will be blocked.
    /// (The `SshStream` class does this automatically.)
    ///
    ///
    /// The event handler must call (cref:AdjustWindow) when the data has been
    /// consumed, to notify the remote side that it may send more data.
    event DataReceived EventHandler[Buffer]

    /// Event raised when the channel is closed (from either side).
    event Closed EventHandler[SshChannelClosedEventArgs] {
        add {
            if value == nil {
                throw ArgumentNullException("value")
            }
            ClosedEventHandler += value
            if this.localClosed {
                value(this, SshChannelClosedEventArgs.Empty)
            }
        }
        remove {
            ClosedEventHandler -= value
        }
    }

    private event ClosedEventHandler EventHandler[SshChannelClosedEventArgs]

    /// Gets or sets the maximum window size for received data. The other side will not send more
    /// data than the window size until it receives an acknowledgement that some of the data was
    /// received and processed by this side.
    /// @remarks The default value is (cref:DefaultMaxWindowSize). The value may be configured for
    /// a channel opened by this side by setting (cref:ChannelOpenMessage.MaxWindowSize)
    /// in the message object passed to
    /// (cref:SshSession.OpenChannelAsync(ChannelOpenMessage, ChannelRequestMessage?, CancellationToken)),
    /// or for a channel opened by the other side by assigning to this property while handling the
    /// (cref:SshSession.ChannelOpening) event. Changing the maximum window size at any
    /// other time is not valid because the other side would not be aware of the change.
    prop MaxWindowSize uint32 {
        get {
            return this.maxWindowSize
        }
        set {
            if IsMaxWindowSizeLocked {
                throw InvalidOperationException("Cannot change the max window size after opening the channel.")
            }
            if value < MaxPacketSize {
                throw ArgumentException("Maximum window size cannot be less than maximum packet size.", "value")
            }
            this.maxWindowSize = value
            this.windowSize = value
        }
    }

    /// Gets or sets a value indicating whether (cref:MaxWindowSize) is locked, so that it
    /// cannot be changed after the channel is opened.
    internal prop IsMaxWindowSizeLocked bool

    /// Gets the maximum packet size. Channel data payloads larger than the max packet size will
    /// be broken into chunks before sending.
    /// @remarks The actual max packet size may be smaller (but never larger) than
    /// (cref:DefaultMaxPacketSize) if requested by the other side.
    prop MaxPacketSize uint32 {
        get;
    }

    /// Sends a channel request and waits for a response.
    /// @param request Request details
    /// @param cancellation Optional cancellation token.
    /// @returns The authorization status of the response; if false, the other side denied the
    /// request.
    /// @exception ObjectDisposedException The channel was closed before sending the
    /// request.
    /// @exception SshChannelException The channel was closed while waiting for a
    /// reply to the request.
    /// @remarks Note if (cref:ChannelRequestMessage.WantReply) is false, this method returns
    /// true immediately after sending the request, without waiting for a reply.
    async func RequestAsync(
        request ChannelRequestMessage?,
        cancellation CancellationToken = default(CancellationToken)
    ) bool {
        if request == nil {
            throw ArgumentNullException("request")
        }
        if this.disposed {
            throw ObjectDisposedException("SshChannel")
        }
        request.RecipientChannel = RemoteChannelId
        if !request.WantReply {
            // If a reply is not requested, there's no need to set up a completion source.
            await Session.SendMessageAsync(request, cancellation).ConfigureAwait(false)
            return true
        }
        // Capture as a local variable because the member may change.
        let requestCompletionSource = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        await channelRequestSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            this.requestCompletionSources.Enqueue(requestCompletionSource)
            await Session.SendMessageAsync(request, cancellation).ConfigureAwait(false)
        } finally {
            channelRequestSemaphore.Release()
        }
        return await requestCompletionSource.Task.WaitAsync(cancellation).ConfigureAwait(false)
    }

    /// Sends data over the channel. Does not wait for any response.
    /// @remarks If the data length is zero, this sends an EOF message, and the channel should be
    /// closed immediately afterward.
    async func SendAsync(data Buffer, cancellation CancellationToken) {
        var data = data
        if this.disposed {
            throw ObjectDisposedException("SshChannel")
        }
        if data.Count == 0 {
            await SendEofAsync(cancellation).ConfigureAwait(false)
            return
        } else if this.sentEof {
            throw InvalidOperationException("Cannot send more data after EOF.")
        }
        // Unfortunately the data must be copied to a new buffer at this point in case
        // the caller does not await while large data is sent in multiple chunks. This also
        // ensures the data is still available to be re-sent later in case of disconnect.
        // (The caller may re-use the data buffer that was passed in.)
        data = data.Copy()
        // Prevent out-of-order message chunks even if the caller does not await.
        // Also don't send until the channel is fully opened.
        await this.sendSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            if this.disposed {
                throw ObjectDisposedException("SshChannel")
            }
            var offset = 0
            var count = data.Count
            while count > 0 {
                let packetSize = Math.Min(int32(Math.Min(this.remoteWindowSize, MaxPacketSize)), count)
                if packetSize == 0 {
                    // Closing or disposing the channel releases the window semaphore, so a sender
                    // blocked on window credit wakes up and ends here instead of waiting forever.
                    if this.remoteClosed || this.localClosed || this.disposed {
                        throw ObjectDisposedException("SshChannel")
                    }
                    Trace.TraceEvent(
                        TraceEventType.Warning,
                        SshTraceEventIds.ChannelWaitForWindowAdjust,
                        "${this} send window is full. Waiting for window adjustment before sending."
                    )
                    await this.sendingWindowSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
                    continue
                }
                let msg = ChannelDataMessage{RecipientChannel: RemoteChannelId, Data: data.Slice(offset, packetSize)}
                await Session.SendMessageAsync(msg, cancellation).ConfigureAwait(false)
                lock this.remoteWindowSizeLock {
                    this.remoteWindowSize -= uint32(packetSize)
                }
                count -= packetSize
                offset += packetSize
                Metrics.AddBytesSent(packetSize)
            }
        } finally {
            this.sendSemaphore.TryRelease()
        }
    }

    internal func EnableSending() {
        this.sendSemaphore.TryRelease()
    }

    private async func SendEofAsync(cancellation CancellationToken) {
        if this.sentEof {
            return
        }
        await this.sendSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            if this.disposed {
                throw ObjectDisposedException("SshChannel")
            }
            this.sentEof = true
            let msg = ChannelEofMessage{RecipientChannel: RemoteChannelId}
            await Session.SendMessageAsync(msg, cancellation).ConfigureAwait(false)
        } finally {
            this.sendSemaphore.TryRelease()
        }
    }

    internal func HandleRequestAsync(request ChannelRequestMessage, cancellation CancellationToken) Task[bool] ->
    HandleRequestAsync(request, nil, cancellation)

    /// Handles a channel request. The returned task completes once the request has been
    /// dispatched, possibly before an async response task completes; the optional
    /// [`authorizationCompletion`](paramref) receives the final authorization result after the
    /// response has been processed.
    internal async func HandleRequestAsync(
        request ChannelRequestMessage,
        authorizationCompletion TaskCompletionSource[bool]?,
        cancellation CancellationToken
    ) bool {
        var request = request
        if string.IsNullOrEmpty(request.RequestType) {
            throw SshConnectionException("Channel request type not specified.", SshDisconnectReason.ProtocolError)
        }
        if request.RequestType == ChannelRequestTypes.ExitStatus {
            let signal = request.ConvertTo[ChannelSignalMessage]()
            this.exitStatus = signal.ExitStatus
            authorizationCompletion?.TrySetResult(true)
            return true
        } else if request.RequestType == ChannelRequestTypes.ExitSignal {
            let signal = request.ConvertTo[ChannelSignalMessage]()
            this.exitSignal = signal.ExitSignal
            this.exitErrorMessage = signal.ErrorMessage
            authorizationCompletion?.TrySetResult(true)
            return true
        } else if request.RequestType == ChannelRequestTypes.Signal {
            request = request.ConvertTo[ChannelSignalMessage]()
        }
        let args = SshRequestEventArgs[ChannelRequestMessage](
            request.RequestType!!,
            request,
            this.Session.Principal,
            cancellation
        )
        let (serviceType, serviceConfig) = ServiceActivationAttribute.FindService(
            Session.Config.Services,
            (a ServiceActivationAttribute) -> (a.ChannelType == nil || a.ChannelType == ChannelType) &&
                a.ChannelRequest == request.RequestType
        )
        let requestTask = async (serviceType Type?, serviceConfig object?) -> {
            if serviceType != cast[Type?](nil) {
                // A service was configured for activation via this session request type.
                let service = Session.ActivateService(serviceType!!, serviceConfig)
                await service.InvokeChannelRequestAsync(this, args, cancellation).ConfigureAwait(false)
            } else {
                try {
                    Request?(this, args)
                } catch (ex Exception) {
                    Trace.TraceEvent(
                        TraceEventType.Error,
                        SshTraceEventIds.ChannelRequestFailed,
                        "Channel request failed with exception $ex."
                    )
                    // Send a failure response on exception
                    args.ResponseTask = nil
                    args.IsAuthorized = false
                }
            }
        }
        let sendResponseMessageTask = async (sshRequestArgs SshRequestEventArgs[ChannelRequestMessage]) -> {
            var response SshMessage? = nil
            if sshRequestArgs.ResponseTask != nil {
                try {
                    response = await sshRequestArgs.ResponseTask!!.ConfigureAwait(false)
                    sshRequestArgs.IsAuthorized = (response is ChannelSuccessMessage)
                } catch (ex Exception) {
                    Trace.TraceEvent(
                        TraceEventType.Error,
                        SshTraceEventIds.ChannelRequestFailed,
                        "Channel request response task failed with exception $ex."
                    )
                    response = ChannelFailureMessage()
                    sshRequestArgs.IsAuthorized = false
                }
            }
            if sshRequestArgs.IsAuthorized {
                response ??= ChannelSuccessMessage()
                (cast[ChannelSuccessMessage](response)).RecipientChannel = RemoteChannelId
            } else {
                if !(response is ChannelFailureMessage) {
                    response = ChannelFailureMessage()
                }
                (cast[ChannelFailureMessage](response)).RecipientChannel = RemoteChannelId
            }
            if sshRequestArgs.Request.WantReply {
                await Session.SendMessageAsync(response, cancellation).ConfigureAwait(false)
            }
            let continuation(async (SshMessage) -> void)? = args.ResponseContinuation
            if continuation != nil {
                await continuation(response).ConfigureAwait(false)
            }
            authorizationCompletion?.TrySetResult(sshRequestArgs.IsAuthorized)
        }
        await taskChain.RunInSequence(
            () -> sendResponseMessageTask(args),
            (ex Exception) -> {
                Trace.TraceEvent(
                    TraceEventType.Error,
                    SshTraceEventIds.ChannelRequestFailed,
                    "Channel request run in sequence failed with exception $ex."
                )
                authorizationCompletion?.TrySetResult(false)
            },
            () -> requestTask(serviceType, serviceConfig),
            cancellation
        )
            .ConfigureAwait(false)
        return args.IsAuthorized
    }

    internal func HandleResponse(result bool) {
        if this.requestCompletionSources.TryDequeue(out var completion) {
            completion.TrySetResult(result)
        }
    }

    internal async func HandleDataReceivedAsync(data Buffer, cancellation CancellationToken) {
        Metrics.AddBytesReceived(data.Count)
        var delayMilliseconds = 1
        while DataReceived == nil {
            cancellation.ThrowIfCancellationRequested()
            // A data message was received before a DataReceived event handler was added!
            // This should normally only happen in artificial tests that use an in-proc stream.
            await Task.Delay(delayMilliseconds, cancellation).ConfigureAwait(false)
            if delayMilliseconds < 1000 {
                delayMilliseconds *= 2
            }
        }
        // DataRecieved handler is to adjust the window when it's done with the data.
        DataReceived(this, data)
    }

    internal func OnEof() {
        Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.ChannelEofReceived, "${this} EOF received")
        DataReceived?(this, Buffer.Empty)
    }

    internal func AdjustRemoteWindow(bytesToAdd uint32) {
        lock this.remoteWindowSizeLock {
            this.remoteWindowSize += bytesToAdd
        }
        ReleaseSendingWindow()
    }

    private func ReleaseSendingWindow() {
        // If the semaphore count is 0, a sender is waiting for the window to open.
        if this.sendingWindowSemaphore.CurrentCount == 0 {
            this.sendingWindowSemaphore.Release()
        }
    }

    /// Adjusts the local receiving window size by the specified amount, notifying
    /// the remote side that it is free to send more data.
    /// @remarks This method MUST be called either immediately or eventually by the
    /// (cref:DataReceived) event handler as incoming data is processed.
    func AdjustWindow(messageLength uint32) {
        if this.disposed {
            return
        }
        if messageLength > this.windowSize {
            throw ArgumentOutOfRangeException(
                "messageLength",
                "Window adjustment cannot be larger than current window size."
            )
        }
        this.windowSize -= messageLength
        // If at least half of the receive window is consumed, then send a message to the other side
        // acknowledging the received data and indicating it's OK for it to send more data.
        if this.windowSize <= this.maxWindowSize / uint32(2) {
            let bytesToAdd = this.maxWindowSize - this.windowSize
            this.windowSize = this.maxWindowSize
            this.TrySendAdjustWindowMessage(bytesToAdd)
        }
    }

    /// Tries to send a message informing the other end of the channel that more bytes
    /// may be sent.
    /// @remarks This method is `async void` because callers should not be expected to wait for it.
    private async func TrySendAdjustWindowMessage(bytesToAdd uint32) void {
        try {
            await Session.SendMessageAsync(
                ChannelWindowAdjustMessage{RecipientChannel: RemoteChannelId, BytesToAdd: bytesToAdd},
                CancellationToken.None
            )
                .ConfigureAwait(false)
        } catch (ex Exception) {
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.ChannelWindowAdjustFailed,
                "${this} ${"AdjustWindow"} failed: ${ex.Message}"
            )
        }
    }

    /// Sends a close message over the channel and then closes the channel.
    async func CloseAsync(cancellation CancellationToken = default(CancellationToken)) {
        await CloseWithSignalAsync(nil, cancellation).ConfigureAwait(false)
    }

    /// Sends an exit status message over the channel and then closes the channel.
    async func CloseAsync(exitStatus uint32, cancellation CancellationToken = default(CancellationToken)) {
        if !this.remoteClosed && !this.localClosed {
            this.exitStatus = exitStatus
        }
        await CloseWithSignalAsync(ChannelSignalMessage{ExitStatus: exitStatus}, cancellation).ConfigureAwait(false)
    }

    /// Sends an exit signal message over the channel and then closes the channel.
    async func CloseAsync(
        exitSignal string,
        errorMessage string?,
        cancellation CancellationToken = default(CancellationToken)
    ) {
        if !this.remoteClosed && !this.localClosed {
            this.exitSignal = exitSignal
            this.exitErrorMessage = errorMessage
        }
        await CloseWithSignalAsync(
            ChannelSignalMessage{ExitSignal: exitSignal, ErrorMessage: errorMessage},
            cancellation
        ).ConfigureAwait(false)
    }

    /// Sends an optional exit status or signal message and then a close message over the
    /// channel, and closes the channel.
    private async func CloseWithSignalAsync(signal ChannelSignalMessage?, cancellation CancellationToken) {
        if this.disposed {
            return
        }
        if !this.remoteClosed && !this.localClosed {
            this.remoteClosed = true
            // Wake a sender blocked on window credit so it releases the send semaphore.
            ReleaseSendingWindow()
            var acquiredSemaphore = false
            try {
                // Wait for any messages to complete, and for the channel to finish opening,
                // before sending the exit signal and close messages.
                await this.sendSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
                acquiredSemaphore = true
                if !this.disposed {
                    if signal != nil {
                        signal.RecipientChannel = RemoteChannelId
                        await Session.SendMessageAsync(signal, cancellation).ConfigureAwait(false)
                    }
                    await Session.SendMessageAsync(ChannelCloseMessage{RecipientChannel: RemoteChannelId}, cancellation)
                        .ConfigureAwait(false)
                }
            } catch (ObjectDisposedException) {
                // The session was already closed.

            } finally {
                if acquiredSemaphore {
                    this.sendSemaphore.TryRelease()
                }
            }
        }
        if !this.localClosed {
            this.localClosed = true
            RaiseClosedEvent()
            CancelPendingRequests()
        }
        DisposeInternal()
    }

    /// Called by the ConnectionService when a ChannelCloseMessage was received.
    internal func Close() {
        // RFC 4254 §5.3: answer the peer's close with our own, unless we already sent one.
        // This is called from the session receive loop, so don't await the send (or the
        // send semaphore, which may be held by a sender waiting for window credit).
        if !this.remoteClosed && !this.disposed {
            this.remoteClosed = true
            if !Session.IsClosed {
                let _ = SendCloseReplyAsync()
            }
        }
        if !this.localClosed {
            this.localClosed = true
            RaiseClosedEvent(closedByRemote: true)
            CancelPendingRequests()
        }
        DisposeInternal()
    }

    private async func SendCloseReplyAsync() {
        try {
            await Session.SendMessageAsync(
                ChannelCloseMessage{RecipientChannel: RemoteChannelId},
                CancellationToken.None
            )
                .ConfigureAwait(false)
        } catch (Exception) {
            // The session was closed or disconnected; failures have already been traced.

        }
    }

    private func RaiseClosedEvent(closedByRemote bool = false) {
        let metricsMessage = " (S: ${Metrics.BytesSent}, R: ${Metrics.BytesReceived})"
        let originMessage = if closedByRemote {
            "remotely"
        } else {
            "locally"
        }
        var closedMessage string
        var args SshChannelClosedEventArgs
        if (this.exitStatus != nil) {
            closedMessage = "$Session ${this} closed $originMessage: status=${this.exitStatus}."
            args = SshChannelClosedEventArgs(this.exitStatus!!)
        } else if !string.IsNullOrEmpty(this.exitSignal) {
            closedMessage = "$Session ${this} closed $originMessage: signal=${this.exitSignal} ${this.exitErrorMessage}."
            args = SshChannelClosedEventArgs(this.exitSignal!!, this.exitErrorMessage)
        } else {
            closedMessage = "$Session ${this} closed $originMessage."
            args = SshChannelClosedEventArgs.Empty
        }
        Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.ChannelClosed, closedMessage + metricsMessage)
        ClosedEventHandler?(this, args)
    }

    internal func Close(ex Exception) {
        if !this.localClosed {
            this.localClosed = true
            Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.ChannelClosed, "${this} closed: ${ex.Message}")
            ClosedEventHandler?(this, SshChannelClosedEventArgs(ex))
        }
        DisposeInternal()
    }

    func Dispose() {
        this.Dispose(true)
        GC.SuppressFinalize(this)
    }

    protected open func Dispose(disposing bool) {
        if disposing && !this.disposed {
            if !this.localClosed {
                if !this.remoteClosed {
                    this.remoteClosed = true
                    if !Session.IsClosed {
                        try {
                            // TODO: Implement IAsyncDisposable (requires .NET Standard 2.1).
                            let _ = Session.SendMessageAsync(
                                ChannelCloseMessage{RecipientChannel: RemoteChannelId},
                                CancellationToken.None
                            )
                        } catch (Exception) {
                            // Don't throw from Dispose().
                            // Exception details have already been traced.

                        }
                    }
                }
                this.localClosed = true
                let message = if Session.IsClosed {
                    "$Session closed."
                } else {
                    "${this} disposed."
                }
                Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.ChannelClosed, message)
                ClosedEventHandler?(this, SshChannelClosedEventArgs("SIGABRT", message))
            }
            DisposeInternal()
        }
    }

    private func DisposeInternal() {
        if this.disposed {
            return
        }
        this.disposed = true
        ReleaseSendingWindow()
        // Wake anything waiting for the channel to open; waiters see `disposed` and re-release.
        this.sendSemaphore.TryRelease()
        CancelPendingRequests()
        this.connectionService.RemoveChannel(this)
        // SemaphoreSlim.Dispose() is not thread-safe and may cause WaitAsync(CancellationToken) not being cancelled
        // when SemaphoreSlim.Dispose is invoked immediately after CancellationTokenSource.Cancel.
        // See https://github.com/dotnet/runtime/issues/59639
        // SemaphoreSlim.Dispose() only disposes it's wait handle, which is not initialized unless its AvailableWaitHandle
        // property is read, which we don't use.
        // this.sendSemaphore.Dispose();
        // this.sendingWindowSemaphore.Dispose();
        // this.channelRequestSemaphore.Dispose();
        this.taskChain.Dispose()
    }

    private func CancelPendingRequests() {
        for completion in this.requestCompletionSources {
            completion.TrySetResult(false)
        }
    }

    open override func ToString() string {
        return "${GetType().Name}(Type: $ChannelType, " + "Id: $ChannelId, RemoteId: $RemoteChannelId)"
    }

    shared {
        /// Default channel type.
        const SessionChannelType string = "session"

        /// Default maximum packet size. Channel data payloads larger than the max packet size will
        /// be broken into chunks before sending.
        /// @remarks The actual (cref:MaxPacketSize) may be smaller (but never larger) than the default
        /// if requested by the other side.
        const DefaultMaxPacketSize uint32 = uint32(32 * 1024)

        /// Default maximum window size for received data. The other side will not send more data than
        /// the window size until it receives an acknowledgement that some of the data was received and
        /// processed by this side.
        /// @remarks A non-default (cref:MaxWindowSize) may be configured at the time of opening the
        /// channel.
        const DefaultMaxWindowSize uint32 = DefaultMaxPacketSize * uint32(32)
    }
}
