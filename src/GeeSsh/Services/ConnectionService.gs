package GeeSsh.Services

import GeeSsh
import GeeSsh.Events
import GeeSsh.Messages
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Threading
import System.Threading.Tasks
import SystemObject = System.Object

@file: DefineSymbol("TRACE")

/// Handles SSH protocol messages related to opening channels.
@ServiceActivation(ServiceRequest = "ssh-connection")
internal open class ConnectionService : SshService {
    /// Tracks a channel open request that has been sent and not yet acknowledged.
    /// Used as a value in the 'pendingChannels' dictionary; the channel ID is the key.
    private class PendingChannel {
        init(openMessage ChannelOpenMessage, completionSource TaskCompletionSource[SshChannel]) {
            OpenMessage = openMessage
            CompletionSource = completionSource
        }

        prop OpenMessage ChannelOpenMessage {
            get;
        }

        prop CompletionSource TaskCompletionSource[SshChannel] {
            get;
        }

        prop CancellationRegistration CancellationTokenRegistration
    }

    private let lockObject object = SystemObject()
    private let channels IDictionary[uint32, SshChannel]
    private let nonAcceptedChannels IDictionary[uint32, SshChannel]
    private let pendingChannels IDictionary[uint32, PendingChannel]
    /// IDs of channel opens that were cancelled by the opener after the open request may have
    /// been sent. They are kept until the peer responds, so that a late confirmation is answered
    /// by closing the channel rather than being treated as an unsolicited (protocol-error) response.
    private let cancelledChannels HashSet[uint32]
    private let pendingAcceptChannels IDictionary[string, IList[TaskCompletionSource[SshChannel]]]
    private var disposed bool
    private var channelCounter int64 = -1
    private var closedException Exception? = nil

    /// Test-only hook invoked while holding (cref:lockObject) in the channel-open
    /// confirmation handler, right before the pending channel's cancellation registration is
    /// captured. Tests use this to deterministically reproduce the channel-open cancellation
    /// race. Always null (a no-op) in production.
    internal prop TestHook_ChannelOpenResponseLocked(() -> void)?

    init(session SshSession) : base(session) {
        this.channels = Dictionary[uint32, SshChannel]()
        this.nonAcceptedChannels = Dictionary[uint32, SshChannel]()
        this.pendingChannels = Dictionary[uint32, PendingChannel]()
        this.cancelledChannels = HashSet[uint32]()
        this.pendingAcceptChannels = Dictionary[string, IList[TaskCompletionSource[SshChannel]]]()
    }

    prop Channels ICollection[SshChannel] -> this.channels.Values

    func Close(ex Exception) {
        this.closedException = ex
        var channels []SshChannel
        var channelCompletions []TaskCompletionSource[SshChannel]
        lock this.lockObject {
            channels = Channels.ToArray()
            channelCompletions = this
                .pendingChannels
                .Select((c KeyValuePair[uint32, PendingChannel]) -> c.Value.CompletionSource)
                .Concat(
                    this.pendingAcceptChannels.SelectMany(
                        func(pac KeyValuePair[string, IList[TaskCompletionSource[SshChannel]]]) IEnumerable[
                            TaskCompletionSource[SshChannel]
                        ] {
                            return pac.Value
                        }
                    )
                )
                .ToArray()
        }
        for channel in channels {
            channel.Close(ex)
        }
        for channelCompletion in channelCompletions {
            channelCompletion.TrySetException(ex)
        }
    }

    protected open override func Dispose(disposing bool) {
        if disposing {
            var channels []SshChannel
            var channelCompletions []TaskCompletionSource[SshChannel]
            lock this.lockObject {
                channels = Channels.ToArray()
                channelCompletions = this
                    .pendingChannels
                    .Select((c KeyValuePair[uint32, PendingChannel]) -> c.Value.CompletionSource)
                    .Concat(
                        this.pendingAcceptChannels.SelectMany(
                            func(pac KeyValuePair[string, IList[TaskCompletionSource[SshChannel]]]) IEnumerable[
                                TaskCompletionSource[SshChannel]
                            ] {
                                return pac.Value
                            }
                        )
                    )
                    .ToArray()
                this.disposed = true
            }
            for channel in channels {
                channel.Dispose()
            }
            for channelCompletion in channelCompletions {
                channelCompletion.TrySetException(ObjectDisposedException(Session.ToString(), "Session closed."))
            }
        }
        base.Dispose(disposing)
    }

    internal async func OpenChannelAsync(
        openMessage ChannelOpenMessage,
        completionSource TaskCompletionSource[SshChannel],
        cancellation CancellationToken
    ) uint32 {
        let channelId = uint32(Interlocked.Increment(&this.channelCounter))
        if channelId > uint32(int32.MaxValue) {
            this.channelCounter = int32.MaxValue
            throw InvalidOperationException("Maximum number of channels reached.")
        }
        openMessage.SenderChannel = channelId
        let pendingChannel = PendingChannel(openMessage, completionSource)
        lock this.lockObject {
            if this.disposed {
                throw this.closedException ?? ObjectDisposedException(Session.ToString(), "Session closed.")
            }
            // Add pending channel before registering cancellation because the delegate may fire immediately
            // if the cancellation is already cancelled, and that will remove the channelId from the pendingChannels.
            this.pendingChannels.Add(channelId, pendingChannel)
            pendingChannel.CancellationRegistration = cancellation.Register(
                () -> {
                    var cancelled = false
                    lock this.lockObject {
                        if this.pendingChannels.Remove(channelId) {
                            // The open request may already have been sent; remember the ID so a
                            // late response from the peer can be handled gracefully.
                            this.cancelledChannels.Add(channelId)
                            cancelled = true
                        }
                    }
                    if cancelled {
                        completionSource.TrySetCanceled(cancellation)
                    }
                }
            )
        }
        try {
            await Session.SendMessageAsync(openMessage, cancellation).ConfigureAwait(false)
        } catch (Exception) {
            // The open request was not sent, so no response will arrive for it. Dispose the
            // registration first (outside the lock, since it waits for an in-flight callback that
            // acquires the lock) so the callback cannot re-add the ID after it is removed here.
            pendingChannel.CancellationRegistration.Dispose()
            lock this.lockObject {
                this.pendingChannels.Remove(channelId)
                this.cancelledChannels.Remove(channelId)
            }
            rethrow
        }
        return channelId
    }

    internal async func AcceptChannelAsync(channelType string, cancellation CancellationToken) SshChannel {
        let completionSource = TaskCompletionSource[SshChannel](TaskCreationOptions.RunContinuationsAsynchronously)
        var cancellationRegistration CancellationTokenRegistration
        var channel SshChannel? = nil
        lock this.lockObject {
            if this.disposed {
                throw this.closedException ?? ObjectDisposedException(Session.ToString(), "Session closed.")
            }
            channel = this.nonAcceptedChannels.Values.FirstOrDefault((c SshChannel) -> c.ChannelType == channelType)
            if channel != nil {
                // Found a channel that was already opened but not accepted.
                this.nonAcceptedChannels.Remove(channel.ChannelId)
                return channel
            }
            // Set up the completion source to wait for a channel of the requested type.
            if !this.pendingAcceptChannels.TryGetValue(channelType, out var list) {
                list = List[TaskCompletionSource[SshChannel]]()
                this.pendingAcceptChannels.Add(channelType, list)
            }
            list.Add(completionSource)
            // Register cancellation delegate after adding to pendingAcceptChannels because if it is already cancelled,
            // the delegate will fire immediately and that will remove the completion source from pendingAcceptChannels.
            cancellationRegistration = cancellation.Register(
                () -> {
                    lock this.lockObject {
                        if this.pendingAcceptChannels.TryGetValue(channelType, out var list) {
                            list.Remove(completionSource)
                            if list.Count == 0 {
                                this.pendingAcceptChannels.Remove(channelType)
                            }
                        }
                    }
                    completionSource.TrySetCanceled(cancellation)
                    return
                }
            )
        }
        try {
            return await completionSource.Task.ConfigureAwait(false)
        } finally {
            cancellationRegistration.Dispose()
        }
    }

    internal func HandleMessageAsync(message ConnectionMessage?, cancellation CancellationToken) Task {
        if message == nil {
            throw ArgumentNullException("message")
        }
        return switch message {
            case m is ChannelDataMessage: HandleMessageAsync(m, cancellation)
            case m is ChannelWindowAdjustMessage: HandleMessageAsync(m, cancellation)
            case m is ChannelOpenMessage: HandleMessageAsync(m, cancellation)
            case m is ChannelOpenConfirmationMessage: HandleMessageAsync(m, cancellation)
            case m is ChannelOpenFailureMessage: HandleMessageAsync(m, cancellation)
            case m is ChannelRequestMessage: HandleMessageAsync(m, cancellation)
            case m is ChannelSuccessMessage: HandleMessageAsync(m, cancellation)
            case m is ChannelFailureMessage: HandleMessageAsync(m, cancellation)
            case m is ChannelEofMessage: HandleMessageAsync(m, cancellation)
            case m is ChannelCloseMessage: HandleMessageAsync(m, cancellation)
            default: Task.CompletedTask
        }
    }

    private async func HandleMessageAsync(message ChannelOpenMessage, cancellation CancellationToken) {
        var message = message
        let senderChannel = message.SenderChannel
        if !Session.CanAcceptRequests {
            Session.Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.ChannelOpenFailed,
                "Channel open request blocked because the session is not yet authenticated."
            )
            await Session
                .SendMessageAsync(
                    ChannelOpenFailureMessage{
                        RecipientChannel: senderChannel,
                        ReasonCode: SshChannelOpenFailureReason.AdministrativelyProhibited,
                        Description: "Authenticate before opening channels."
                    },
                    cancellation
                )
                .ConfigureAwait(false)
            return
        }
        let channelId = uint32(Interlocked.Increment(&this.channelCounter))
        if channelId > uint32(int32.MaxValue) {
            this.channelCounter = int32.MaxValue
            await Session
                .SendMessageAsync(
                    ChannelOpenFailureMessage{
                        RecipientChannel: senderChannel,
                        ReasonCode: SshChannelOpenFailureReason.ResourceShortage,
                        Description: "Maximum number of channels reached."
                    },
                    cancellation
                )
                .ConfigureAwait(false)
            return
        }
        if message.ChannelType == nil {
            await Session
                .SendMessageAsync(
                    ChannelOpenFailureMessage{
                        RecipientChannel: senderChannel,
                        ReasonCode: SshChannelOpenFailureReason.UnknownChannelType,
                        Description: "Channel type not specified."
                    },
                    cancellation
                )
                .ConfigureAwait(false)
            return
        }
        // Save a copy of the message because its buffer will be overwritten by the next receive.
        message = message.ConvertTo[ChannelOpenMessage](copy: true)
        // The confirmation message may be reassigned if the opening task returns a custom message.
        var confirmationMessage = ChannelOpenConfirmationMessage()
        let channel = SshChannel(
            this,
            message.ChannelType!!,
            channelId: channelId,
            remoteChannelId: senderChannel,
            remoteMaxWindowSize: message.MaxWindowSize,
            remoteMaxPacketSize: message.MaxPacketSize,
            message,
            confirmationMessage
        )
        var responseMessage ChannelMessage
        let e = SshChannelOpeningEventArgs(message, channel, isRemoteRequest: true)
        try {
            await Session.OnChannelOpeningAsync(e, cancellation).ConfigureAwait(false)
            if e.OpeningTask != nil {
                responseMessage = await e.OpeningTask!!.ConfigureAwait(false)
            } else if e.FailureReason != SshChannelOpenFailureReason.None {
                responseMessage = ChannelOpenFailureMessage{
                    ReasonCode: e.FailureReason,
                    Description: e.FailureDescription
                }
            } else {
                responseMessage = confirmationMessage
            }
        } catch (aex ArgumentException) {
            responseMessage = ChannelOpenFailureMessage{
                ReasonCode: SshChannelOpenFailureReason.ConnectFailed,
                Description: aex.Message
            }
        } catch (Exception) {
            channel.Dispose()
            rethrow
        }
        if responseMessage is ChannelOpenFailureMessage {
            responseMessage.RecipientChannel = senderChannel
            try {
                await Session.SendMessageAsync(responseMessage, cancellation).ConfigureAwait(false)
                return
            } finally {
                channel.Dispose()
            }
        }
        // Prevent any changes to the channel max window size after sending the value in the
        // open confirmation message.
        channel.IsMaxWindowSizeLocked = true
        lock this.lockObject {
            this.channels.Add(channel.ChannelId, channel)
        }
        if this.disposed {
            // A lot can happen while opening a channel (as when channels route to other services).
            // Ensure the channel gets cleaned up if this object was already disposed.
            channel.Dispose()
            return
        }
        confirmationMessage = cast[ChannelOpenConfirmationMessage](responseMessage)
        confirmationMessage.RecipientChannel = channel.RemoteChannelId
        confirmationMessage.SenderChannel = channel.ChannelId
        confirmationMessage.MaxWindowSize = channel.MaxWindowSize
        confirmationMessage.MaxPacketSize = channel.MaxPacketSize
        confirmationMessage.Rewrite()
        channel.OpenConfirmationMessage = confirmationMessage
        await Session.SendMessageAsync(confirmationMessage, cancellation).ConfigureAwait(false)
        lock this.lockObject {
            // Check if there are any accept operations waiting on this channel type.
            var accepted = false
            if this.pendingAcceptChannels.TryGetValue(channel.ChannelType, out var list) {
                while list.Count > 0 {
                    let acceptCompletionSource = list[0]
                    list.RemoveAt(0)
                    if acceptCompletionSource.TrySetResult(channel) {
                        accepted = true
                        break
                    }
                }
                if list.Count == 0 {
                    this.pendingAcceptChannels.Remove(channel.ChannelType)
                }
            }
            if !accepted {
                this.nonAcceptedChannels.Add(channel.ChannelId, channel)
            }
        }
        OnChannelOpenCompleted(channel.ChannelId, channel)
        channel.EnableSending()
    }

    private async func HandleMessageAsync(message ChannelRequestMessage, cancellation CancellationToken) {
        let channel SshChannel? = TryGetChannelForMessage(message)
        if channel != nil {
            await channel.HandleRequestAsync(message, cancellation).ConfigureAwait(false)
        }
    }

    private func HandleMessageAsync(message ChannelSuccessMessage, cancellation CancellationToken) Task {
        cancellation.ThrowIfCancellationRequested()
        let channel = TryGetChannelForMessage(message)
        channel?.HandleResponse(true)
        return Task.CompletedTask
    }

    private func HandleMessageAsync(message ChannelFailureMessage, cancellation CancellationToken) Task {
        cancellation.ThrowIfCancellationRequested()
        let channel = TryGetChannelForMessage(message)
        channel?.HandleResponse(false)
        return Task.CompletedTask
    }

    private async func HandleMessageAsync(message ChannelDataMessage, cancellation CancellationToken) {
        let channel SshChannel? = TryGetChannelForMessage(message)
        if channel != nil {
            await channel.HandleDataReceivedAsync(message.Data, cancellation).ConfigureAwait(false)
        }
    }

    private func HandleMessageAsync(message ChannelWindowAdjustMessage, cancellation CancellationToken) Task {
        cancellation.ThrowIfCancellationRequested()
        let channel = TryGetChannelForMessage(message)
        channel?.AdjustRemoteWindow(message.BytesToAdd)
        return Task.CompletedTask
    }

    private func HandleMessageAsync(message ChannelEofMessage, cancellation CancellationToken) Task {
        cancellation.ThrowIfCancellationRequested()
        let channel = TryFindChannelById(message.RecipientChannel)
        channel?.OnEof()
        return Task.CompletedTask
    }

    private func HandleMessageAsync(message ChannelCloseMessage, cancellation CancellationToken) Task {
        cancellation.ThrowIfCancellationRequested()
        let channel = TryFindChannelById(message.RecipientChannel)
        channel?.Close()
        return Task.CompletedTask
    }

    private async func HandleMessageAsync(message ChannelOpenConfirmationMessage, cancellation CancellationToken) {
        var message = message
        var channel SshChannel
        cancellation.ThrowIfCancellationRequested()
        var completionSource TaskCompletionSource[SshChannel]? = nil
        var openMessage ChannelOpenMessage
        var cancellationRegistration = default(CancellationTokenRegistration)
        var cancelledChannel = false
        lock this.lockObject {
            if this.pendingChannels.TryGetValue(message.RecipientChannel, out var pendingChannel) {
                openMessage = pendingChannel.OpenMessage
                completionSource = pendingChannel.CompletionSource
                this.TestHook_ChannelOpenResponseLocked?()
                // Capture the registration and dispose it AFTER releasing the lock.
                // Disposing here would deadlock: the callback registered in
                // OpenChannelAsync also acquires this.lockObject, and
                // CancellationTokenRegistration.Dispose() blocks until an in-flight
                // callback completes. Removing the pending channel under the lock
                // makes the callback a no-op, so deferring the dispose is safe.
                cancellationRegistration = pendingChannel.CancellationRegistration
                this.pendingChannels.Remove(message.RecipientChannel)
            } else if this.cancelledChannels.Remove(message.RecipientChannel) {
                cancelledChannel = true
            } else if this.channels.ContainsKey(message.RecipientChannel) {
                throw SshConnectionException("Duplicate channel confirmation.", SshDisconnectReason.ProtocolError)
            } else {
                throw SshConnectionException(
                    "Channel confirmation was not requested.",
                    SshDisconnectReason.ProtocolError
                )
            }
            if !cancelledChannel {
                // Save a copy of the message because its buffer will be overwritten by the next receive.
                message = message.ConvertTo[ChannelOpenConfirmationMessage](copy: true)
                channel = SshChannel(
                    this,
                    openMessage.ChannelType ?? SshChannel.SessionChannelType,
                    channelId: message.RecipientChannel,
                    remoteChannelId: message.SenderChannel,
                    remoteMaxWindowSize: message.MaxWindowSize,
                    remoteMaxPacketSize: message.MaxPacketSize,
                    openMessage,
                    message
                )
                // Set the channel max window size property to match the value sent in the open message,
                // and lock it to prevent any further changes.
                channel.MaxWindowSize = openMessage.MaxWindowSize
                channel.IsMaxWindowSizeLocked = true
                this.channels.Add(channel.ChannelId, channel)
            }
        }
        if cancelledChannel {
            // The opener cancelled this channel open after the request was sent. Close the
            // channel the peer just opened instead of failing the whole session.
            Session.Trace.TraceEvent(
                TraceEventType.Verbose,
                SshTraceEventIds.ChannelOpenFailed,
                "$Session closing channel ${message.RecipientChannel} confirmed after its open was cancelled."
            )
            await Session
                .SendMessageAsync(ChannelCloseMessage{RecipientChannel: message.SenderChannel}, cancellation)
                .ConfigureAwait(false)
            return
        }
        cancellationRegistration.Dispose()
        let args = SshChannelOpeningEventArgs(openMessage, channel, isRemoteRequest: false)
        await Session.OnChannelOpeningAsync(args, cancellation).ConfigureAwait(false)
        if completionSource != nil {
            if args.FailureReason == SshChannelOpenFailureReason.None {
                completionSource.TrySetResult(channel)
            } else {
                // The channel was already confirmed by the remote side and registered locally,
                // so close it (notifying the remote side) and unregister it before failing the open.
                try {
                    channel.EnableSending()
                    await channel.CloseAsync(cancellation).ConfigureAwait(false)
                } finally {
                    completionSource.TrySetException(
                        SshChannelException(
                            args.FailureDescription ?? "Channel open failure: " + args.FailureReason.ToString(),
                            args.FailureReason
                        )
                    )
                }
                return
            }
        } else if args.FailureReason == SshChannelOpenFailureReason.None {
            OnChannelOpenCompleted(channel.ChannelId, channel)
        }
        channel.EnableSending()
    }

    private func HandleMessageAsync(message ChannelOpenFailureMessage, cancellation CancellationToken) Task {
        cancellation.ThrowIfCancellationRequested()
        var completionSource TaskCompletionSource[SshChannel]? = nil
        var cancellationRegistration = default(CancellationTokenRegistration)
        lock this.lockObject {
            if this.pendingChannels.TryGetValue(message.RecipientChannel, out var pendingChannel) {
                completionSource = pendingChannel.CompletionSource
                // Capture the registration and dispose it after releasing the lock;
                // disposing under the lock can deadlock with the cancellation callback
                // (which also acquires this.lockObject). See HandleMessageAsync above.
                cancellationRegistration = pendingChannel.CancellationRegistration
                this.pendingChannels.Remove(message.RecipientChannel)
            } else {
                // A failure response to an open that was already cancelled needs no further action.
                this.cancelledChannels.Remove(message.RecipientChannel)
            }
        }
        cancellationRegistration.Dispose()
        if completionSource != nil {
            completionSource.TrySetException(
                SshChannelException(
                    message.Description ?? "Channel open failure: " + message.ReasonCode.ToString(),
                    message.ReasonCode
                )
            )
        } else {
            OnChannelOpenCompleted(message.RecipientChannel, nil)
        }
        return Task.CompletedTask
    }

    private func OnChannelOpenCompleted(channelId uint32, channel SshChannel?) {
        if channel != nil {
            Session.Trace.TraceEvent(
                TraceEventType.Verbose,
                SshTraceEventIds.ChannelOpened,
                "$Session ${"OnChannelOpenCompleted"}($channel)"
            )
        } else {
            Session.Trace.TraceEvent(
                TraceEventType.Verbose,
                SshTraceEventIds.ChannelOpenFailed,
                "$Session ${"OnChannelOpenCompleted"}($channelId failed)"
            )
        }
    }

    /// Gets the channel object based on the message (cref:ChannelMessage.RecipientChannel)
    /// property. Logs a warning if the channel was not found.
    private func TryGetChannelForMessage(channelMessage ChannelMessage) SshChannel? {
        let channel SshChannel? = TryFindChannelById(channelMessage.RecipientChannel)
        if channel == nil {
            let messageString = if (channelMessage is ChannelDataMessage) {
                "ChannelDataMessage"
            } else {
                channelMessage.ToString()
            }
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.ChannelRequestFailed,
                "$Session: Invalid channel ID ${channelMessage.RecipientChannel} in $messageString"
            )
        }
        return channel
    }

    private func TryFindChannelById(id uint32) SshChannel? {
        lock this.lockObject {
            if !this.channels.TryGetValue(id, out var channel) {
                return nil
            }
            return channel
        }
    }

    internal func RemoveChannel(channel SshChannel) {
        lock this.lockObject {
            this.channels.Remove(channel.ChannelId)
            this.nonAcceptedChannels.Remove(channel.ChannelId)
        }
    }

    shared {
        const Name string = "ssh-connection"
    }
}
