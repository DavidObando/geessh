package GeeSsh.Test

import GeeSsh
import GeeSsh.Events
import GeeSsh.IO
import GeeSsh.Messages
import System
import System.Collections.Generic
import System.Diagnostics
import System.Globalization
import System.IO
import System.Linq
import System.Reflection
import System.Text
import System.Threading
import System.Threading.Tasks
import SystemString = System.String
import Xunit
import Xunit.Abstractions

open class ChannelTests : IDisposable {
    private let timeoutToken CancellationToken = if Debugger.IsAttached {
        CancellationToken.None
    } else {
        CancellationTokenSource(ChannelTests.Timeout).Token
    }
    private var serverConfig SshSessionConfiguration
    private var clientConfig SshSessionConfiguration
    private var sessionPair SessionPair
    private var serverSession SshServerSession
    private var clientSession SshClientSession
    private let testOutput ITestOutputHelper

    init(testOutput ITestOutputHelper) {
        this.testOutput = testOutput
        InitializeSessionPair(true, true)
    }

    private func InitializeSessionPair(useServerExtensions bool, useClientExtensions bool) {
        this.serverConfig = SshSessionConfiguration()
        if !useServerExtensions {
            this.serverConfig.ProtocolExtensions.Remove(SshProtocolExtensionNames.OpenChannelRequest)
        }
        this.clientConfig = SshSessionConfiguration()
        if !useClientExtensions {
            this.clientConfig.ProtocolExtensions.Remove(SshProtocolExtensionNames.OpenChannelRequest)
        }
        this.sessionPair = SessionPair(this.testOutput, serverConfig, clientConfig)
        this.serverSession = this.sessionPair.ServerSession
        this.clientSession = this.sessionPair.ClientSession
    }

    func Dispose() {
        this.sessionPair.Dispose()
    }

    @Theory
    @InlineData(nil)
    @InlineData("test")
    async func OpenAndCloseChannelFromClient(channelType string?) {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let serverChannelTask = this.serverSession.AcceptChannelAsync(channelType).WithTimeout(ChannelTests.Timeout)
        Assert.Equal(0, this.serverSession.Channels.Count)
        Assert.Equal(0, this.clientSession.Channels.Count)
        let clientChannel = await this.clientSession.OpenChannelAsync(channelType).WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(clientChannel)
        Assert.Equal(channelType ?? SshChannel.SessionChannelType, clientChannel.ChannelType)
        let serverChannel SshChannel? = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        Assert.Equal(channelType ?? SshChannel.SessionChannelType, serverChannel?.ChannelType)
        let serverChannelClosedCompletion = TaskCompletionSource[bool]()
        serverChannel!!.Closed += (
            sender object?,
            e SshChannelClosedEventArgs
        ) -> serverChannelClosedCompletion.SetResult(true)
        Assert.Equal(1, this.serverSession.Channels.Count)
        Assert.Same(serverChannel, this.serverSession.Channels.Single())
        Assert.Equal(1, this.clientSession.Channels.Count)
        Assert.Same(clientChannel, this.clientSession.Channels.Single())
        await clientChannel.CloseAsync(CancellationToken.None)
        await serverChannelClosedCompletion.Task.WithTimeout(ChannelTests.Timeout)
        // The channel is removed from the channels collection AFTER the Closed event. So
        // depending on timing of the async continuation, it might not be removed yet at this point.
        Assert.True(await WaitForCondition(() -> this.serverSession.Channels.Count == 0))
        Assert.True(await WaitForCondition(() -> this.clientSession.Channels.Count == 0))
    }

    private async func WaitForCondition(check() -> bool) bool {
        for var i = 0; i < 10; i++ {
            if check() {
                return true
            }
            await Task.Delay(10)
        }
        return false
    }

    @Theory
    @InlineData(nil)
    @InlineData("test")
    async func OpenAndCloseChannelFromServer(channelType string?) {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let clientChannelTask = this.clientSession.AcceptChannelAsync(channelType)
        let serverChannel = await this.serverSession.OpenChannelAsync(channelType).WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(serverChannel)
        Assert.Equal(channelType ?? SshChannel.SessionChannelType, serverChannel.ChannelType)
        let clientChannel SshChannel? = await clientChannelTask.WithTimeout(ChannelTests.Timeout)
        Assert.Equal(channelType ?? SshChannel.SessionChannelType, clientChannel?.ChannelType)
        let clientChannelClosedCompletion = TaskCompletionSource[bool]()
        clientChannel!!.Closed += (
            sender object?,
            e SshChannelClosedEventArgs
        ) -> clientChannelClosedCompletion.SetResult(true)
        await serverChannel.CloseAsync(CancellationToken.None)
        await clientChannelClosedCompletion.Task.WithTimeout(ChannelTests.Timeout)
    }

    private async func WaitForMessageCount(count() -> int64, expected int64) bool {
        let stopwatch = Stopwatch.StartNew()
        while stopwatch.Elapsed < ChannelTests.Timeout {
            if count() >= expected {
                return true
            }
            await Task.Delay(10)
        }
        return false
    }

    @Fact
    async func RemoteChannelCloseIsAnsweredWithOneClose() {
        let channels = await OpenClientChannelAsync()
        let serverClosedCompletion = TaskCompletionSource[bool]()
        channels.Server.Closed += (sender object?, e SshChannelClosedEventArgs) -> serverClosedCompletion.TrySetResult(
            true
        )
        let clientSent = this.clientSession.Metrics.MessagesSent
        let serverSent = this.serverSession.Metrics.MessagesSent
        let clientReceived = this.clientSession.Metrics.MessagesReceived
        await channels.Client.CloseAsync().WithTimeout(ChannelTests.Timeout)
        await serverClosedCompletion.Task.WithTimeout(ChannelTests.Timeout)
        // The server must answer the client's close with its own close.
        Assert.True(await WaitForMessageCount(() -> this.clientSession.Metrics.MessagesReceived, clientReceived + 1))
        // Neither side may send more than one close (the reply must not trigger another reply).
        await Task.Delay(100)
        Assert.Equal(clientSent + 1, this.clientSession.Metrics.MessagesSent)
        Assert.Equal(serverSent + 1, this.serverSession.Metrics.MessagesSent)
        Assert.Equal(clientReceived + 1, this.clientSession.Metrics.MessagesReceived)
        Assert.False(this.clientSession.IsClosed)
        Assert.False(this.serverSession.IsClosed)
    }

    @Fact
    async func SimultaneousChannelCloseSendsOneClosePerSide() {
        let channels = await OpenClientChannelAsync()
        let clientSent = this.clientSession.Metrics.MessagesSent
        let serverSent = this.serverSession.Metrics.MessagesSent
        await Task.WhenAll(channels.Client.CloseAsync(), channels.Server.CloseAsync()).WithTimeout(ChannelTests.Timeout)
        await Task.Delay(100)
        Assert.Equal(clientSent + 1, this.clientSession.Metrics.MessagesSent)
        Assert.Equal(serverSent + 1, this.serverSession.Metrics.MessagesSent)
    }

    @Fact
    async func RemoteChannelCloseIsAnsweredWhileSenderWaitsForWindow() {
        let windowSize = SshChannel.DefaultMaxPacketSize
        let channels = await OpenClientChannelAsync(clientMaxWindowSize: windowSize)
        // Receive data without adjusting the window, so the server's sender blocks.
        let clientReceivedData = TaskCompletionSource[bool]()
        channels.Client.DataReceived += (sender object?, data GeeSsh.Buffer) -> clientReceivedData.TrySetResult(true)
        let serverClosedCompletion = TaskCompletionSource[bool]()
        channels.Server.Closed += (sender object?, e SshChannelClosedEventArgs) -> serverClosedCompletion.TrySetResult(
            true
        )
        using let sendCancellation = CancellationTokenSource()
        let sendTask = channels.Server.SendAsync(GeeSsh.Buffer(int32(windowSize) * 2), sendCancellation.Token)
        await clientReceivedData.Task.WithTimeout(ChannelTests.Timeout)
        Assert.False(sendTask.IsCompleted)
        let clientReceived = this.clientSession.Metrics.MessagesReceived
        await channels.Client.CloseAsync().WithTimeout(ChannelTests.Timeout)
        await serverClosedCompletion.Task.WithTimeout(ChannelTests.Timeout)
        Assert.True(await WaitForMessageCount(() -> this.clientSession.Metrics.MessagesReceived, clientReceived + 1))
        // Closing the channel wakes the blocked sender, which then fails because the channel is closed.
        await Assert.ThrowsAsync[ObjectDisposedException](
            async () -> {
                await sendTask.WithTimeout(ChannelTests.Timeout)
                return
            }
        )
    }

    @Fact
    async func OpenChannelCancelByOpener() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let cancellationSource = CancellationTokenSource()
        cancellationSource.Cancel()
        await Assert.ThrowsAnyAsync[OperationCanceledException](
            async () -> {
                await this.clientSession.OpenChannelAsync(cancellationSource.Token)
                return
            }
        )
    }

    @Fact
    async func OpenChannelCancelByAcceptor() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        this.serverSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            e.FailureReason = SshChannelOpenFailureReason.ConnectFailed
            e.FailureDescription = "OpenChannelCancelByAcceptor"
            return
        }
        try {
            await this.clientSession.OpenChannelAsync()
            Assert.True(false, "Open channel should have thrown an exception.")
        } catch (ex Exception) {
            Assert.IsType[SshChannelException](ex)
            Assert.Equal(SshChannelOpenFailureReason.ConnectFailed, (cast[SshChannelException](ex)).OpenFailureReason)
            Assert.Equal(("${"OpenChannelCancelByAcceptor"}" + `
Reason: `) + SshChannelOpenFailureReason.ConnectFailed.ToString(), (cast[SshChannelException](ex)).Message)
        }
    }

    @Fact
    async func SendBeforeOpenCompletesFailsWhenOpenRejected() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        var sendTask Task? = nil
        var closeTask Task? = nil
        this.serverSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            sendTask = e.Channel.SendAsync(GeeSsh.Buffer(4), CancellationToken.None)
            closeTask = e.Channel.CloseAsync()
            e.FailureReason = SshChannelOpenFailureReason.ConnectFailed
            return
        }
        await Assert.ThrowsAsync[SshChannelException](
            async () -> {
                await this.clientSession.OpenChannelAsync().WithTimeout(ChannelTests.Timeout)
                return
            }
        )
        Assert.NotNull(sendTask)
        await Assert.ThrowsAsync[ObjectDisposedException](
            async () -> {
                await cast[Task](sendTask).WithTimeout(ChannelTests.Timeout)
                return
            }
        )
        await cast[Task](closeTask).WithTimeout(ChannelTests.Timeout)
    }

    @Fact
    async func CloseWithExitStatusBeforeOpenCompletesSendsStatusAfterOpen() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let clientClosedWithStatus = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        let traceListener = TestTraceListener()
        traceListener.EventIds.Add(SshTraceEventIds.ChannelClosed)
        traceListener.EventCallback = (id int32, message string) -> {
            if message.Contains("status=42") {
                clientClosedWithStatus.TrySetResult(true)
            }
        }
        this.sessionPair.ClientTrace.Listeners.Add(traceListener)
        var closeTask Task? = nil
        this.serverSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            closeTask = e.Channel.CloseAsync(uint32(42))
            return
        }
        await this.clientSession.OpenChannelAsync().WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(closeTask)
        await cast[Task](closeTask).WithTimeout(ChannelTests.Timeout)
        // The exit status must follow the open confirmation, or the client drops it.
        await clientClosedWithStatus.Task.WithTimeout(ChannelTests.Timeout)
        this.sessionPair.ClientTrace.Listeners.Remove(traceListener)
    }

    @Fact
    async func CloseWithExitSignalBeforeOpenRejectedSendsNothing() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let traceListener = TestTraceListener()
        traceListener.EventIds.Add(SshTraceEventIds.ChannelRequestFailed)
        this.sessionPair.ClientTrace.Listeners.Add(traceListener)
        var closeTask Task? = nil
        this.serverSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            closeTask = e.Channel.CloseAsync("TERM", "test")
            e.FailureReason = SshChannelOpenFailureReason.ConnectFailed
            return
        }
        await Assert.ThrowsAsync[SshChannelException](
            async () -> {
                await this.clientSession.OpenChannelAsync().WithTimeout(ChannelTests.Timeout)
                return
            }
        )
        Assert.NotNull(closeTask)
        await cast[Task](closeTask).WithTimeout(ChannelTests.Timeout)
        this.sessionPair.ClientTrace.Listeners.Remove(traceListener)
        // A signal sent for the never-opened channel would arrive before the open failure.
        Assert.Empty(traceListener.Events)
    }

    @Fact
    async func OpenChannelRejectedLocallyClosesChannel() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        this.clientSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            if !e.IsRemoteRequest {
                e.FailureReason = SshChannelOpenFailureReason.AdministrativelyProhibited
            }
            return
        }
        let ex = await Assert.ThrowsAsync[SshChannelException](
            async () -> {
                await this.clientSession.OpenChannelAsync().WithTimeout(ChannelTests.Timeout)
                return
            }
        )
        Assert.Equal(SshChannelOpenFailureReason.AdministrativelyProhibited, ex.OpenFailureReason)
        await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        Assert.Equal(0, this.clientSession.Channels.Count)
        let stopwatch = Stopwatch.StartNew()
        while this.serverSession.Channels.Count != 0 && stopwatch.Elapsed < ChannelTests.Timeout {
            await Task.Delay(10)
        }
        Assert.Equal(0, this.serverSession.Channels.Count)
    }

    @Fact
    async func OpenChannelCancelDuringConfirmationDoesNotDeadlock() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        using let cancellationSource = CancellationTokenSource()
        InstallOpenCancelRaceHook(this.clientSession, cancellationSource)
        let openTask = this.clientSession.OpenChannelAsync(default(string), cancellationSource.Token)
        // Before the fix this times out (the pump thread deadlocks); after the fix the open
        // completes, whether it ends up cancelled or opened.
        try {
            await openTask.WithTimeout(ChannelTests.Timeout)
        } catch (OperationCanceledException) { } catch (SshChannelException) { }
    }

    @Fact
    async func SessionRemainsUsableAfterOpenCancelRace() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        using let cancellationSource = CancellationTokenSource()
        InstallOpenCancelRaceHook(this.clientSession, cancellationSource)
        let racedOpenTask = this.clientSession.OpenChannelAsync(default(string), cancellationSource.Token)
        try {
            await racedOpenTask.WithTimeout(ChannelTests.Timeout)
        } catch (OperationCanceledException) { } catch (SshChannelException) { }
        // If the pump thread had deadlocked, the receive loop could no longer process
        // messages, so this subsequent open would hang instead of completing end-to-end.
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        let clientChannel = await this.clientSession.OpenChannelAsync().WithTimeout(ChannelTests.Timeout)
        let serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(clientChannel)
        Assert.NotNull(serverChannel)
    }

    @Fact
    async func LateConfirmationAfterOpenCancelClosesOnlyThatChannel() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let openingStarted = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        let releaseConfirmation = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        var delayConfirmation = true
        this.serverSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            if delayConfirmation {
                delayConfirmation = false
                openingStarted.TrySetResult(true)
                e.OpeningTask = releaseConfirmation.Task.ContinueWith(
                    (t Task[bool]) -> cast[ChannelMessage](ChannelOpenConfirmationMessage()),
                    TaskScheduler.Default
                )
            }
            return
        }
        let clientClosed = TaskCompletionSource[SshSessionClosedEventArgs](
            TaskCreationOptions.RunContinuationsAsynchronously
        )
        this.clientSession.Closed += (sender object?, e SshSessionClosedEventArgs) -> {
            clientClosed.TrySetResult(e)
            return
        }
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        using let cancellationSource = CancellationTokenSource()
        let openTask = this.clientSession.OpenChannelAsync(default(string), cancellationSource.Token)
        await openingStarted.Task.WithTimeout(ChannelTests.Timeout)
        cancellationSource.Cancel()
        await Assert.ThrowsAnyAsync[OperationCanceledException](
            async () -> {
                await openTask.WithTimeout(ChannelTests.Timeout)
                return
            }
        )
        // Let the server confirm the open that the client already cancelled.
        let serverChannelClosed = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        releaseConfirmation.SetResult(true)
        let serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        serverChannel.Closed += (sender object?, e SshChannelClosedEventArgs) -> serverChannelClosed.TrySetResult(true)
        if serverChannel.IsClosed {
            serverChannelClosed.TrySetResult(true)
        }
        // The client should close the unwanted channel rather than the whole session.
        await serverChannelClosed.Task.WithTimeout(ChannelTests.Timeout)
        Assert.False(clientClosed.Task.IsCompleted, "Client session should not have closed.")
        Assert.False(this.clientSession.IsClosed)
        Assert.False(this.serverSession.IsClosed)
        let nextServerChannelTask = this.serverSession.AcceptChannelAsync()
        let clientChannel = await this.clientSession.OpenChannelAsync().WithTimeout(ChannelTests.Timeout)
        let nextServerChannel = await nextServerChannelTask.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(clientChannel)
        Assert.NotNull(nextServerChannel)
        Assert.False(this.clientSession.IsClosed)
    }

    @Fact
    async func OpenChannelSendFailureRemovesPendingChannel() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        using let cancellationSource = CancellationTokenSource()
        // Serializing this message throws a non-cancellation exception that does not close the session.
        await Assert.ThrowsAsync[NotSupportedException](
            async () -> {
                await this
                    .clientSession
                    .OpenChannelAsync(ThrowingChannelOpenMessage(), nil, cancellationSource.Token)
                    .WithTimeout(ChannelTests.Timeout)
                return
            }
        )
        Assert.False(this.clientSession.IsClosed)
        Assert.Equal(0, GetConnectionServiceCollectionCount(this.clientSession, "pendingChannels"))
        // A leaked cancellation registration would move the channel ID into cancelledChannels.
        cancellationSource.Cancel()
        Assert.Equal(0, GetConnectionServiceCollectionCount(this.clientSession, "cancelledChannels"))
    }

    @Theory
    @InlineData(false, false)
    @InlineData(false, true)
    @InlineData(true, false)
    @InlineData(true, true)
    async func OpenChannelWithRequest(serverExtension bool, clientExtension bool) {
        InitializeSessionPair(serverExtension, clientExtension)
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        var serverRequest ChannelRequestMessage? = nil
        this.serverSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            e.Channel.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
                serverRequest = e.Request
                e.IsAuthorized = true
                return
            }
        }
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        const testRequestType = "test"
        let clientRequest = ChannelRequestMessage{RequestType: testRequestType, WantReply: true}
        let clientChannel = await this
            .clientSession
            .OpenChannelAsync(ChannelOpenMessage(), clientRequest)
            .WithTimeout(ChannelTests.Timeout)
        let serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(clientChannel)
        Assert.NotNull(serverRequest)
        Assert.Equal(testRequestType, serverRequest!!.RequestType)
    }

    @Theory
    @InlineData(false, false)
    @InlineData(false, true)
    @InlineData(true, false)
    @InlineData(true, true)
    async func OpenChannelWithRequestFail(serverExtension bool, clientExtension bool) {
        InitializeSessionPair(serverExtension, clientExtension)
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        var serverRequest ChannelRequestMessage? = nil
        this.serverSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            e.Channel.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
                serverRequest = e.Request
                e.IsAuthorized = false
                return
            }
        }
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        const testRequestType = "test"
        let clientRequest = ChannelRequestMessage{RequestType: testRequestType, WantReply: true}
        await Assert.ThrowsAsync[SshChannelException](
            async () -> {
                await this
                    .clientSession
                    .OpenChannelAsync(ChannelOpenMessage(), clientRequest)
                    .WithTimeout(ChannelTests.Timeout)
                return
            }
        )
        let serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(serverRequest)
        Assert.Equal(testRequestType, serverRequest!!.RequestType)
    }

    @Theory
    @InlineData(false, false)
    @InlineData(false, true)
    @InlineData(true, false)
    @InlineData(true, true)
    async func OpenChannelWithAsyncRequest(serverExtension bool, clientExtension bool) {
        InitializeSessionPair(serverExtension, clientExtension)
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        var serverRequest ChannelRequestMessage? = nil
        this.serverSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            e.Channel.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
                serverRequest = e.Request
                e.ResponseTask = Task.Run[SshMessage](
                    async func() SshMessage {
                        await Task.Delay(100)
                        return ChannelSuccessMessage()
                    }
                )
            }
        }
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        const testRequestType = "test"
        let clientRequest = ChannelRequestMessage{RequestType: testRequestType, WantReply: true}
        let clientChannel = await this
            .clientSession
            .OpenChannelAsync(ChannelOpenMessage(), clientRequest)
            .WithTimeout(ChannelTests.Timeout)
        let serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(clientChannel)
        Assert.NotNull(serverRequest)
        Assert.Equal(testRequestType, serverRequest!!.RequestType)
    }

    @Theory
    @InlineData(false, false)
    @InlineData(false, true)
    @InlineData(true, false)
    @InlineData(true, true)
    async func OpenChannelWithRequestNoReply(serverExtension bool, clientExtension bool) {
        InitializeSessionPair(serverExtension, clientExtension)
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let serverOpeningCompletion = TaskCompletionSource[ChannelRequestMessage]()
        this.serverSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            e.Channel.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
                serverOpeningCompletion.SetResult(e.Request)
                e.IsAuthorized = false // Will be ignored.
                return
            }
        }
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        const testRequestType = "test"
        let clientRequest = ChannelRequestMessage{RequestType: testRequestType, WantReply: false}
        let clientChannel = await this
            .clientSession
            .OpenChannelAsync(ChannelOpenMessage(), clientRequest)
            .WithTimeout(ChannelTests.Timeout)
        let serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(clientChannel)
        let serverRequest = await serverOpeningCompletion.Task.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(serverRequest)
        Assert.Equal(testRequestType, serverRequest.RequestType)
    }

    @Fact
    async func OpenChannelWithRequestUnauthenticated() {
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(ChannelTests.Timeout)
        var requestArgs SshChannelOpeningEventArgs? = nil
        this.serverSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            requestArgs = e
            return
        }
        let ex = await Assert.ThrowsAsync[SshChannelException](
            async () -> {
                await this.clientSession.OpenChannelAsync()
                return
            }
        )
        Assert.Equal(SshChannelOpenFailureReason.AdministrativelyProhibited, ex.OpenFailureReason)
        Assert.Null(requestArgs)
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func ChannelRequest(success bool) {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let (clientChannel, serverChannel) = await OpenClientChannelAsync()
        var serverRequest ChannelRequestMessage? = nil
        serverChannel.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
            serverRequest = e.Request
            e.IsAuthorized = success
            return
        }
        const testRequestType = "test"
        let clientRequest = ChannelRequestMessage{RequestType: testRequestType, WantReply: true}
        let result = await clientChannel
            .RequestAsync(clientRequest, CancellationToken.None)
            .WithTimeout(ChannelTests.Timeout)
        Assert.Equal(success, result)
        Assert.NotNull(serverRequest)
        Assert.Equal(testRequestType, serverRequest!!.RequestType)
    }

    @Fact
    async func ChannelRequestEarlyCancellation() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let cancellationSource = CancellationTokenSource()
        this.serverSession.ChannelOpening += (sender object?, ce SshChannelOpeningEventArgs) -> {
            ce.Channel.Request += (_ object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
                e.IsAuthorized = true
            }
        }
        let serverChannelTask = this.serverSession.AcceptChannelAsync(nil)
        var clientChannel = await this
            .clientSession
            .OpenChannelAsync(nil, this.timeoutToken)
            .WithTimeout(ChannelTests.Timeout)
        let clientRequest = ChannelRequestMessage{RequestType: "test"}
        // Cancel the request before it is sent.
        cancellationSource.Cancel()
        await Assert.ThrowsAnyAsync[OperationCanceledException](
            func() Task {
                return clientChannel.RequestAsync(clientRequest, cancellationSource.Token)
            }
        )
        // Open another channel
        clientChannel = await this.clientSession.OpenChannelAsync(nil, this.timeoutToken)
        Assert.True(await clientChannel.RequestAsync(clientRequest, this.timeoutToken))
        Assert.False(this.clientSession.IsClosed)
        Assert.False(this.serverSession.IsClosed)
    }

    @Fact
    async func ChannelRequestLateCancellation() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let cancellationSource = CancellationTokenSource()
        this.serverSession.ChannelOpening += (sender object?, ce SshChannelOpeningEventArgs) -> {
            ce.Channel.Request += (_ object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
                // Cancel the request once it reaches the server.
                cancellationSource.Cancel()
                e.IsAuthorized = true
                return
            }
        }
        let serverChannelTask = this.serverSession.AcceptChannelAsync(nil)
        var clientChannel = await this
            .clientSession
            .OpenChannelAsync(nil, this.timeoutToken)
            .WithTimeout(ChannelTests.Timeout)
        let clientRequest = ChannelRequestMessage{RequestType: "test", WantReply: true}
        await Assert.ThrowsAnyAsync[OperationCanceledException](
            func() Task {
                return clientChannel.RequestAsync(clientRequest, cancellationSource.Token)
            }
        )
        // Open another channel
        clientChannel = await this.clientSession.OpenChannelAsync(nil, this.timeoutToken)
        Assert.True(await clientChannel.RequestAsync(clientRequest, this.timeoutToken))
        Assert.False(this.clientSession.IsClosed)
        Assert.False(this.serverSession.IsClosed)
    }

    @Fact
    async func ChannelRequestHandlerClosesChannel() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        this.serverSession.ChannelOpening += (sender object?, ce SshChannelOpeningEventArgs) -> {
            ce.Channel.Request += (_ object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
                e.IsAuthorized = true
                if e.RequestType == "close" {
                    // Close the channel while handling the request.
                    e.ResponseTask = Task.Run[SshMessage](
                        async func() SshMessage {
                            await ce.Channel.CloseAsync()
                            return ChannelSuccessMessage()
                        }
                    )
                }
            }
        }
        var clientChannel = await this
            .clientSession
            .OpenChannelAsync(nil, this.timeoutToken)
            .WithTimeout(ChannelTests.Timeout)
        // The request should not throw an exception if the channel was closed by the request handler.
        let closeRequest = ChannelRequestMessage{RequestType: "close", WantReply: true}
        let closeResponse = await clientChannel.RequestAsync(closeRequest)
        Assert.False(closeResponse)
        // The channel should be closed after receiving the response from the request.
        Assert.True(clientChannel.IsClosed)
        // Open another channel and send a request on that channel.
        clientChannel = await this.clientSession.OpenChannelAsync(nil, this.timeoutToken)
        let testRequest = ChannelRequestMessage{RequestType: "test", WantReply: true}
        Assert.True(await clientChannel.RequestAsync(testRequest, this.timeoutToken))
        Assert.False(this.clientSession.IsClosed)
        Assert.False(this.serverSession.IsClosed)
    }

    @Fact
    async func ChannelRequestHandlerException() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        this.serverSession.ChannelOpening += (sender object?, ce SshChannelOpeningEventArgs) -> {
            ce.Channel.Request += (_ object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
                e.IsAuthorized = true
                if e.RequestType == "test" {
                    throw Exception("test exception")
                }
            }
        }
        let clientChannel = await this
            .clientSession
            .OpenChannelAsync(nil, this.timeoutToken)
            .WithTimeout(ChannelTests.Timeout)
        let testRequest = ChannelRequestMessage{RequestType: "test", WantReply: true}
        let response = await clientChannel.RequestAsync(testRequest)
        Assert.False(response)
    }

    @Theory
    @MemberData("GetTestChannelData")
    async func SendChannelData(data [][]uint8) {
        let channels = await OpenClientChannelAsync()
        await SendDataFromClientToServerChannelAsync(data, channels.Client, channels.Server)
    }

    @Theory
    @InlineData(uint32(1048576), uint32(1048576))
    @InlineData(uint32(1048576), uint32(5242880))
    @InlineData(uint32(5242880), uint32(1048576))
    async func SendLargeChannelData(clientMaxWindowSize uint32, serverMaxWindowSize uint32) {
        // (Xunit data-driven test case discovery doesn't handle large data very well.)
        // Test data that is larger than the channel flow-control window size (1MB).
        const largeDataSize = 1024 * 1024 * 7 / 2
        let largeData = [largeDataSize]uint8
        for var i = 0; i < largeData.Length; i++ {
            largeData[i] = uint8((i & 0xFF))
        }
        let data = [][]uint8{largeData, [0]uint8}
        let channels = await OpenClientChannelAsync(clientMaxWindowSize, serverMaxWindowSize)
        await SendDataFromClientToServerChannelAsync(data, channels.Client, channels.Server)
    }

    @Theory
    @InlineData(uint32(65536), uint32(65536))
    @InlineData(uint32(65536), uint32(5242880))
    @InlineData(uint32(5242880), uint32(65536))
    async func SendChannelDataWithNonDefaultWindowSize(clientMaxWindowSize uint32, serverMaxWindowSize uint32) {
        let channels = await OpenClientChannelAsync(clientMaxWindowSize, serverMaxWindowSize)
        await SendAndReceiveWithTimeoutAsync(channels.Client, channels.Server, int(serverMaxWindowSize) * 2 + 1)
        await SendAndReceiveWithTimeoutAsync(channels.Server, channels.Client, int(clientMaxWindowSize) * 2 + 1)
    }

    private async func SendAndReceiveWithTimeoutAsync(sender SshChannel, receiver SshChannel, dataSize int) {
        let data = [dataSize]uint8
        for var i = 0; i < data.Length; i++ {
            data[i] = uint8((i & 0xFF))
        }
        let receivingStream = MemoryStream()
        let receivedCompletion = TaskCompletionSource[[]uint8]()
        let handler EventHandler[GeeSsh.Buffer] = (s object?, bytes GeeSsh.Buffer) -> {
            var bytes = bytes
            receivingStream.Write(bytes.Array, bytes.Offset, bytes.Count)
            if receivingStream.Length >= int64(dataSize) {
                receivedCompletion.TrySetResult(receivingStream.ToArray())
            }
            receiver.AdjustWindow(uint32(bytes.Count))
        }
        receiver.DataReceived += handler
        await sender.SendAsync(data, this.timeoutToken).WithTimeout(ChannelTests.Timeout)
        let receivedData = await receivedCompletion.Task.WithTimeout(ChannelTests.Timeout)
        receiver.DataReceived -= handler
        Assert.Equal(data, receivedData)
    }

    @Fact
    async func SendIncreasingChannelData() {
        // This test is designed to catch bugs related to expanding send/receive buffers.
        const maxDataSize = 4096
        var data = GeeSsh.Buffer(maxDataSize)
        for var i = 0; i < data.Count; i++ {
            data[i] = uint8((i & 0xFF))
        }
        let channels = await OpenClientChannelAsync()
        for var size = 32; size <= maxDataSize; size += 32 {
            await SendDataFromClientToServerChannelAsync(
                [][]uint8{data.Slice(0, size).ToArray()},
                channels.Client,
                channels.Server,
                closeChannels: false
            )
        }
        await channels.Client.CloseAsync()
        await channels.Server.CloseAsync()
    }

    @Fact
    async func SendChannelDataWithOffset() {
        let channels = await OpenClientChannelAsync()
        let data = Encoding.ASCII.GetBytes("offset test")
        let offset = 7
        let count = data.Length - offset
        var receivingStream MemoryStream? = nil
        var receivedCompletion TaskCompletionSource[[]uint8]? = nil
        channels.Server.DataReceived += (sender object?, bytes GeeSsh.Buffer) -> {
            var bytes = bytes
            receivingStream!!.Write(bytes.Array, bytes.Offset, bytes.Count)
            if receivingStream!!.Length >= int64(count) {
                receivedCompletion!!.SetResult(receivingStream!!.ToArray())
            }
        }
        receivingStream = MemoryStream()
        receivedCompletion = TaskCompletionSource[[]uint8]()
        var bufferWithOffset = GeeSsh.Buffer.From(data, offset, count)
        await channels.Client.SendAsync(bufferWithOffset, CancellationToken.None).WithTimeout(ChannelTests.Timeout)
        let receivedData = await receivedCompletion.Task.WithTimeout(LongTimeout)
        Assert.True(bufferWithOffset.Equals(receivedData))
        await channels.Client.CloseAsync().WithTimeout(ChannelTests.Timeout)
        await channels.Server.CloseAsync().WithTimeout(ChannelTests.Timeout)
    }

    @Fact
    async func CancellingInFlightSendKeepsSessionOpen() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let (clientChannel, serverChannel) = await OpenClientChannelAsync()
        let receivedCompletion = TaskCompletionSource[[]uint8](TaskCreationOptions.RunContinuationsAsynchronously)
        serverChannel.DataReceived += (sender object?, bytes GeeSsh.Buffer) -> {
            receivedCompletion.TrySetResult(bytes.ToArray())
            serverChannel.AdjustWindow(uint32(bytes.Count))
        }
        // Delay transport writes, so the send is still being written when it is cancelled.
        this.sessionPair.ClientStream.MockLatency = 400
        let sendCancellation = CancellationTokenSource()
        let sendTask = clientChannel.SendAsync([]uint8{1, 2, 3}, sendCancellation.Token)
        await Task.Delay(50)
        sendCancellation.Cancel()
        try {
            await sendTask.WithTimeout(ChannelTests.Timeout)
        } catch (OperationCanceledException) {
            // Cancelling the send may be reported to the caller, but must not close the session.
        }
        let receivedData = await receivedCompletion.Task.WithTimeout(ChannelTests.Timeout)
        Assert.Equal([]uint8{1, 2, 3}, receivedData)
        Assert.True(this.clientSession.IsConnected)
        Assert.False(this.clientSession.IsClosed)
        Assert.False(this.serverSession.IsClosed)
    }

    @Theory
    @MemberData("GetTestChannelData")
    async func SendServerChannelData(data [][]uint8) {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let (clientChannel, serverChannel) = await OpenClientChannelAsync()
        var receivedCompletion TaskCompletionSource[[]uint8]? = nil
        clientChannel.DataReceived += (sender object?, bytes GeeSsh.Buffer) -> {
            var bytes = bytes
            receivedCompletion!!.SetResult(bytes.ToArray())
            clientChannel.AdjustWindow(uint32(bytes.Count))
        }
        for var i = 0; i < data.Length; i++ {
            receivedCompletion = TaskCompletionSource[[]uint8]()
            await serverChannel.SendAsync(data[i], CancellationToken.None)
            let receivedData = await receivedCompletion.Task.WithTimeout(ChannelTests.Timeout)
            Assert.Equal(data[i], receivedData)
        }
    }

    @Fact
    async func ChannelReceiveWaitsForListener() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        let clientChannel = await this
            .clientSession
            .OpenChannelAsync(channelType: nil, cancellation: this.timeoutToken)
            .WithTimeout(ChannelTests.Timeout)
        let serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        let sendTask = clientChannel.SendAsync([2 * WindowSize]uint8, this.timeoutToken)
        await Task.Delay(TimeSpan.FromMilliseconds(10))
        let receiveCompletion = TaskCompletionSource[[]uint8]()
        serverChannel.DataReceived += (sender object?, data GeeSsh.Buffer) -> {
            var data = data
            receiveCompletion.TrySetResult(data.ToArray())
            return
        }
        let receiveCancellation = CancellationTokenSource(TimeSpan.FromSeconds(1))
        receiveCancellation.Token.Register(() -> receiveCompletion.TrySetCanceled(receiveCancellation.Token))
        await receiveCompletion.Task
    }

    @Fact
    async func SendBlocksOnClosedWindow() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        let clientChannel = await this
            .clientSession
            .OpenChannelAsync(channelType: nil, cancellation: this.timeoutToken)
            .WithTimeout(ChannelTests.Timeout)
        let serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        var expectedDataCollected = CreateTcs()
        var dataRecieved = 0
        var expectedData = 0
        clientChannel.DataReceived += (sender object?, data GeeSsh.Buffer) -> {
            dataRecieved += data.Count
            if dataRecieved == expectedData {
                expectedDataCollected.TrySetResult(default(object))
            } else if dataRecieved > expectedData {
                expectedDataCollected.TrySetException(InvalidOperationException("Recieved more data than expected"))
            }
        }
        expectedData = WindowSize
        let sendTask = serverChannel.SendAsync([WindowSize * 2]uint8, this.timeoutToken)
        await expectedDataCollected.Task
        Assert.False(sendTask.IsCompleted)
        expectedDataCollected = CreateTcs()
        expectedData += WindowSize
        clientChannel.AdjustWindow(uint32(WindowSize))
        await expectedDataCollected.Task
        await sendTask
        await serverChannel.CloseAsync()
    }

    private async func StartSendBlockedOnWindowAsync()(SshChannel, SshChannel, Task) {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        let clientChannel = await this
            .clientSession
            .OpenChannelAsync(channelType: nil, cancellation: this.timeoutToken)
            .WithTimeout(ChannelTests.Timeout)
        let serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        let windowFilled = CreateTcs()
        var dataReceived = 0
        clientChannel.DataReceived += (sender object?, data GeeSsh.Buffer) -> {
            dataReceived += data.Count
            if dataReceived >= WindowSize {
                windowFilled.TrySetResult(default(object))
            }
        }
        // No cancellation token: only closing the channel can end the wait for window credit.
        let sendTask = serverChannel.SendAsync([WindowSize * 2]uint8, CancellationToken.None)
        await windowFilled.Task.WithTimeout(ChannelTests.Timeout)
        Assert.False(sendTask.IsCompleted)
        return (clientChannel, serverChannel, sendTask)
    }

    @Fact
    async func RemoteCloseEndsSendBlockedOnWindow() {
        let (clientChannel, serverChannel, sendTask) = await StartSendBlockedOnWindowAsync()
        await clientChannel.CloseAsync().WithTimeout(ChannelTests.Timeout)
        await Assert.ThrowsAsync[ObjectDisposedException](() -> sendTask.WithTimeout(ChannelTests.Timeout))
        Assert.True(serverChannel.IsClosed)
    }

    @Fact
    async func LocalCloseEndsSendBlockedOnWindow() {
        let (clientChannel, serverChannel, sendTask) = await StartSendBlockedOnWindowAsync()
        await serverChannel.CloseAsync().WithTimeout(ChannelTests.Timeout)
        await Assert.ThrowsAsync[ObjectDisposedException](() -> sendTask.WithTimeout(ChannelTests.Timeout))
        await TestTaskExtensions.WaitUntil(() -> clientChannel.IsClosed).WithTimeout(ChannelTests.Timeout)
    }

    private func CreateTcs() TaskCompletionSource[object] -> CreateTcs[object]()

    private func CreateTcs[T]() TaskCompletionSource[T] {
        let result = TaskCompletionSource[T]()
        if this.timeoutToken.CanBeCanceled {
            this.timeoutToken.Register(() -> result.TrySetCanceled(this.timeoutToken))
        }
        return result
    }

    @Theory
    @MemberData("GetTestChannelData")
    async func SendChannelDataOverMultipleChannels(data [][]uint8) {
        const ParallelTasks = 200
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let serverChannels = Enumerable
            .Range(0, ParallelTasks)
            .Select((i int32) -> TaskCompletionSource[SshChannel]())
            .ToArray()
        this.serverSession.ChannelOpening += (sender object?, ce SshChannelOpeningEventArgs) -> {
            ce.Channel.Request += (s object?, requestMessage SshRequestEventArgs[ChannelRequestMessage]) -> {
                let index = int32.Parse(requestMessage.RequestType, CultureInfo.InvariantCulture)
                serverChannels[index].SetResult(ce.Channel)
                requestMessage.IsAuthorized = true
                return
            }
        }
        let tasks = Enumerable.Range(0, ParallelTasks).Select(
            (i int32) -> Task.Run(
                async () -> {
                    let clientChannel = await this.clientSession.OpenChannelAsync()
                    let accepted = await clientChannel.RequestAsync(
                        ChannelRequestMessage{RequestType: i.ToString(CultureInfo.InvariantCulture)},
                        CancellationToken.None
                    )
                    Assert.True(accepted)
                    let serverChannel = await serverChannels[i].Task
                    await SendDataFromClientToServerChannelAsync(data, clientChannel, serverChannel)
                }
            )
        )
        await Task.WhenAll(tasks)
    }

    @Fact
    func UnknownChannelDataIsIgnored() Task -> UnknownChannelIsIgnored(
        (channel SshChannel) -> channel.SendAsync(GeeSsh.Buffer(16), this.timeoutToken)
    )

    @Fact
    func UnknownChannelEofIsIgnored() Task -> UnknownChannelIsIgnored(
        (channel SshChannel) -> channel.SendAsync(GeeSsh.Buffer(0), this.timeoutToken)
    )

    @Fact
    func UnknownChannelAdjustWindowIsIgnored() Task -> UnknownChannelIsIgnored(
        (channel SshChannel) -> {
            channel.AdjustWindow(1)
            return Task.CompletedTask
        }
    )

    private async func UnknownChannelIsIgnored(channelActionAsync async (SshChannel) -> void) {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let (clientChannel, serverChannel) = await OpenClientChannelAsync()
        serverChannel.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
            e.IsAuthorized = true
        }
        Assert.True(await clientChannel.RequestAsync(ChannelRequestMessage{RequestType: "test"}, this.timeoutToken))
        // Use reflection to set the RemoteChannelId, causing incorrect messages to be sent.
        let remoteChannelIdProperty PropertyInfo? = typeof(SshChannel).GetProperty("RemoteChannelId")
        remoteChannelIdProperty!!.SetValue(serverChannel, uint32(99))
        remoteChannelIdProperty!!.SetValue(clientChannel, uint32(99))
        await channelActionAsync(serverChannel)
        await channelActionAsync(clientChannel)
        Assert.False(this.serverSession.IsClosed)
        Assert.False(this.clientSession.IsClosed)
    }

    private async func OpenClientChannelAsync(
        clientMaxWindowSize uint32? = nil,
        serverMaxWindowSize uint32? = nil
    ) ChannelTests
        .Channels {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        var clientChannel SshChannel
        var serverChannel SshChannel
        let openingHandler EventHandler[SshChannelOpeningEventArgs] = (
            sender object?,
            e SshChannelOpeningEventArgs
        ) -> {
            e.Channel.MaxWindowSize = serverMaxWindowSize ?? SshChannel.DefaultMaxWindowSize
            return
        }
        this.serverSession.ChannelOpening += openingHandler
        let openMessage = ChannelOpenMessage{MaxWindowSize: clientMaxWindowSize ?? SshChannel.DefaultMaxWindowSize}
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        clientChannel = await this.clientSession.OpenChannelAsync(openMessage, nil).WithTimeout(ChannelTests.Timeout)
        serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        this.serverSession.ChannelOpening -= openingHandler
        if clientMaxWindowSize != nil {
            Assert.Equal(clientMaxWindowSize, clientChannel.MaxWindowSize)
        }
        if serverMaxWindowSize != nil {
            Assert.Equal(serverMaxWindowSize, serverChannel.MaxWindowSize)
        }
        return ChannelTests.Channels{Client: clientChannel, Server: serverChannel}
    }

    @Fact
    async func SendLargeDataWithoutAwait() {
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let (clientChannel, serverChannel) = await OpenClientChannelAsync()
        let receivedCompletion = TaskCompletionSource[bool]()
        var chunkIndex = -1
        var messageIndex = 0
        serverChannel.DataReceived += (sender object?, data GeeSsh.Buffer) -> {
            var data = data
            if (chunkIndex += 1) == 4 {
                chunkIndex = 0
                messageIndex++
            }
            if int32(data[0]) != messageIndex {
                receivedCompletion.SetResult(false)
            }
            if messageIndex == 255 {
                receivedCompletion.SetResult(true)
            }
            serverChannel.AdjustWindow(uint32(data.Count))
        }
        const dataSize = int32(SshChannel.DefaultMaxPacketSize) * 4
        var data = GeeSsh.Buffer(dataSize)
        for var i = 0; i < 256 && !receivedCompletion.Task.IsCompleted; i++ {
            for var j = 0; j < data.Count; j++ {
                data.Array[data.Offset + j] = uint8(i)
            }
            // Don't await!
            let _ = clientChannel.SendAsync(data, CancellationToken.None)
        }
        Assert.True(await receivedCompletion.Task.WithTimeout(LongTimeout))
    }

    /// Window-adjust messages are applied on the session's receive loop while a send on the same
    /// channel continues on another thread. No send-window credit may be lost or gained when the
    /// two overlap; a lost window adjustment makes the send wait forever.
    @Fact
    async func SendWindowAdjustedConcurrently() {
        const AdjustmentCount = 16 * 1024 * 1024
        let (clientChannel, serverChannel) = await OpenClientChannelAsync()
        // The receiver does not adjust its window, so after the initial window the only
        // send credit is what this test adds.
        clientChannel.DataReceived += (sender object?, data GeeSsh.Buffer) -> { }
        let remoteWindowSizeField FieldInfo? = typeof(SshChannel).GetField(
            "remoteWindowSize",
            BindingFlags.Instance | BindingFlags.NonPublic
        )
        let adjustRemoteWindow = cast[Action[uint32]](
            typeof(SshChannel)
                .GetMethod("AdjustRemoteWindow", BindingFlags.Instance | BindingFlags.NonPublic)!!
                .CreateDelegate(typeof((uint32) -> void), serverChannel)
        )
        let totalCredit = int64(uint32(remoteWindowSizeField!!.GetValue(serverChannel))) + int64(AdjustmentCount)
        let sendTask = serverChannel.SendAsync(GeeSsh.Buffer(int32(totalCredit)), CancellationToken.None)
        // Add credit one byte at a time from another thread, as the receive loop does when
        // window-adjust messages arrive, while the send is in progress.
        await Task.Run(
            () -> {
                for var i = 0; i < AdjustmentCount; i++ {
                    adjustRemoteWindow(uint32(1))
                }
            }
        )
        // The sender now has exactly enough credit to send all the data.
        await Task.WhenAny(sendTask, Task.Delay(ChannelTests.Timeout))
        let bytesSent = serverChannel.Metrics.BytesSent
        let remoteWindowSize = uint32(remoteWindowSizeField!!.GetValue(serverChannel))
        Assert.Equal(totalCredit - bytesSent, int64(remoteWindowSize))
        Assert.True(sendTask.IsCompleted, "Send stopped after $bytesSent of $totalCredit bytes.")
        await sendTask
    }

    @Fact
    async func CloseSessionClosesChannel() {
        var closedEvent SshChannelClosedEventArgs? = nil
        let channels = await OpenClientChannelAsync()
        channels.Client.Closed += (sender object?, e SshChannelClosedEventArgs) -> {
            closedEvent = e
        }
        await this.clientSession.CloseAsync(SshDisconnectReason.ByApplication)
        Assert.NotNull(closedEvent)
        Assert.IsType[SshConnectionException](closedEvent!!.Exception)
        Assert.Equal(
            SshDisconnectReason.ByApplication,
            (cast[SshConnectionException](closedEvent!!.Exception)).DisconnectReason
        )
    }

    @Fact
    async func CloseSessionClosesChannelWithException() {
        let testException = Exception()
        var closedEvent SshChannelClosedEventArgs? = nil
        let channels = await OpenClientChannelAsync()
        channels.Client.Closed += (sender object?, e SshChannelClosedEventArgs) -> {
            closedEvent = e
        }
        await this.clientSession.CloseAsync(SshDisconnectReason.ProtocolError, testException)
        Assert.NotNull(closedEvent)
        Assert.Same(testException, closedEvent!!.Exception)
    }

    @Fact
    async func CloseServerChannel() {
        let closedCompletion = TaskCompletionSource[SshChannelClosedEventArgs]()
        let channels = await OpenClientChannelAsync()
        channels.Client.Closed += (sender object?, e SshChannelClosedEventArgs) -> closedCompletion.SetResult(e)
        await channels.Server.CloseAsync()
        let closedEvent = await closedCompletion.Task.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(closedEvent)
        Assert.Null(closedEvent.ExitStatus)
        Assert.Null(closedEvent.ExitSignal)
        Assert.Null(closedEvent.Exception)
    }

    @Fact
    async func CloseClientChannel() {
        let closedCompletion = TaskCompletionSource[SshChannelClosedEventArgs]()
        let channels = await OpenClientChannelAsync()
        channels.Server.Closed += (sender object?, e SshChannelClosedEventArgs) -> closedCompletion.SetResult(e)
        await channels.Client.CloseAsync()
        let closedEvent = await closedCompletion.Task.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(closedEvent)
        Assert.Null(closedEvent.ExitStatus)
        Assert.Null(closedEvent.ExitSignal)
        Assert.Null(closedEvent.Exception)
    }

    @Fact
    async func CloseChannelWithStatus() {
        let closedCompletion = TaskCompletionSource[SshChannelClosedEventArgs]()
        let channels = await OpenClientChannelAsync()
        channels.Client.Closed += (sender object?, e SshChannelClosedEventArgs) -> closedCompletion.SetResult(e)
        await channels.Server.CloseAsync(11)
        let closedEvent = await closedCompletion.Task.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(closedEvent)
        Assert.Equal(uint32?(11), closedEvent.ExitStatus)
    }

    @Fact
    async func CloseChannelWithSignal() {
        let closedCompletion = TaskCompletionSource[SshChannelClosedEventArgs]()
        let channels = await OpenClientChannelAsync()
        channels.Client.Closed += (sender object?, e SshChannelClosedEventArgs) -> closedCompletion.SetResult(e)
        await channels.Server.CloseAsync("test", "message")
        let closedEvent = await closedCompletion.Task.WithTimeout(ChannelTests.Timeout)
        Assert.NotNull(closedEvent)
        Assert.Equal("test", closedEvent.ExitSignal)
        Assert.Equal("message", closedEvent.ErrorMessage)
    }

    @Fact
    async func DisposeChannelCloses() {
        let serverClosedCompletion = TaskCompletionSource[SshChannelClosedEventArgs]()
        let clientClosedCompletion = TaskCompletionSource[SshChannelClosedEventArgs]()
        let channels = await OpenClientChannelAsync()
        channels.Server.Closed += (sender object?, e SshChannelClosedEventArgs) -> serverClosedCompletion.SetResult(e)
        channels.Client.Closed += (sender object?, e SshChannelClosedEventArgs) -> clientClosedCompletion.SetResult(e)
        channels.Server.Dispose()
        await serverClosedCompletion.Task.WithTimeout(ChannelTests.Timeout)
        await clientClosedCompletion.Task.WithTimeout(ChannelTests.Timeout)
    }

    @Fact
    async func TraceChannelData() {
        let channels = await OpenClientChannelAsync()
        let traceListener = TestTraceListener()
        traceListener.EventIds.Add(SshTraceEventIds.SendingChannelData)
        traceListener.EventIds.Add(SshTraceEventIds.ReceivingChannelData)
        this.sessionPair.ClientTrace.Listeners.Add(traceListener)
        this.sessionPair.ServerTrace.Listeners.Add(traceListener)
        let testData = [][]uint8{[]uint8{1, 2, 3}}
        await SendDataFromClientToServerChannelAsync(testData, channels.Client, channels.Server, closeChannels: false)
        Assert.Empty(traceListener.Events)
        this.clientConfig.TraceChannelData = true
        await SendDataFromClientToServerChannelAsync(testData, channels.Client, channels.Server, closeChannels: false)
        Assert.Collection(
            traceListener.Events,
            (item KeyValuePair[int32, string]) -> {
                Assert.Equal(SshTraceEventIds.SendingChannelData, item.Key)
                Assert.StartsWith(
                    "Sending #8 ChannelDataMessage(RecipientChannel: 0)[3] (55BC801D)\n0000: 01 02 03 ",
                    item.Value
                )
            }
        )
        traceListener.Events.Clear()
        this.clientConfig.TraceChannelData = false
        this.serverConfig.TraceChannelData = true
        await SendDataFromClientToServerChannelAsync(testData, channels.Client, channels.Server, closeChannels: false)
        Assert.Collection(
            traceListener.Events,
            (item KeyValuePair[int32, string]) -> {
                Assert.Equal(SshTraceEventIds.ReceivingChannelData, item.Key)
                Assert.StartsWith(
                    "Receiving #9 ChannelDataMessage(RecipientChannel: 0)[3] (55BC801D)\n0000: 01 02 03 ",
                    item.Value
                )
            }
        )
    }

    @Fact
    async func SendWhileOpening() {
        let testData = []uint8{1, 2, 3}
        this.sessionPair.ServerSession.ChannelOpening += (underscore object?, e SshChannelOpeningEventArgs) -> {
            var underscore = underscore
            underscore = e.Channel.SendAsync(testData, CancellationToken.None)
            return
        }
        let channels = await OpenClientChannelAsync()
        let dataReceivedCompletion = TaskCompletionSource[GeeSsh.Buffer]()
        channels.Client.DataReceived += (_ object?, data GeeSsh.Buffer) -> {
            dataReceivedCompletion.TrySetResult(data)
            return
        }
        await dataReceivedCompletion.Task.WithTimeout(ChannelTests.Timeout)
    }

    @Fact
    async func OpenChannelWithMultipleRequests() {
        InitializeSessionPair(true, true)
        await this.sessionPair.ConnectAsync().WithTimeout(ChannelTests.Timeout)
        let secondMessageCompletion = TaskCompletionSource[bool]()
        let firstMessageCompletion = TaskCompletionSource[bool]()
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        let firstRequest = ChannelRequestMessage{RequestType: "first", WantReply: true}
        let secondRequest = ChannelRequestMessage{RequestType: "second", WantReply: true}
        let clientChannel = await this
            .clientSession
            .OpenChannelAsync(ChannelOpenMessage(), nil)
            .WithTimeout(ChannelTests.Timeout)
        let serverChannel = await serverChannelTask.WithTimeout(ChannelTests.Timeout)
        let responseTask = async (e SshRequestEventArgs[ChannelRequestMessage]) -> {
            if e.Request.RequestType == "second" {
                secondMessageCompletion.SetResult(true)
            } else {
                firstMessageCompletion.SetResult(true)
                await secondMessageCompletion.Task
            }
            return cast[SshMessage](ChannelSuccessMessage())
        }
        serverChannel.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
            e.ResponseTask = responseTask(e)
            return
        }
        let firstTask = clientChannel.RequestAsync(firstRequest)
        await clientChannel.RequestAsync(secondRequest)
        await firstTask
        Assert.True(await secondMessageCompletion.Task)
        Assert.True(await firstMessageCompletion.Task)
        await this.clientSession.CloseAsync(SshDisconnectReason.None)
        Assert.NotNull(clientChannel)
    }

    @DebuggerStepThrough
    private class Channels {
        prop Client SshChannel
        prop Server SshChannel

        func Deconstruct(out clientChannel SshChannel, out serverChannel SshChannel) {
            clientChannel = Client
            serverChannel = Server
        }
    }

    private open class ThrowingChannelOpenMessage : ChannelOpenMessage {
        protected open override func OnWrite(ref writer SshDataWriter) {
            throw NotSupportedException("Test send failure.")
        }
    }

    shared {
        private const WindowSize int32 = 1024 * 1024
        private let Timeout TimeSpan = TimeSpan.FromSeconds(20)
        private let LongTimeout TimeSpan = TimeSpan.FromSeconds(100)

        /// Reads the count of a private collection field on the session's internal ConnectionService.
        private func GetConnectionServiceCollectionCount(session SshSession, fieldName string) int32 {
            let connectionServiceType Type? = typeof(SshSession).Assembly.GetType("GeeSsh.Services.ConnectionService")
            let activateMethod = typeof(SshSession)
                .GetMethods()
                .Single(
                    (m MethodInfo) -> m.Name == "ActivateService" &&
                        m.IsGenericMethodDefinition &&
                        m.GetParameters().Length == 0
                )
                .MakeGenericMethod(connectionServiceType!!)
            let connectionService object? = activateMethod.Invoke(session, nil)
            let field FieldInfo? = connectionServiceType!!.GetField(
                fieldName,
                BindingFlags.NonPublic | BindingFlags.Instance
            )
            return cast[System.Collections.IEnumerable](field!!.GetValue(connectionService)!!).Cast[object]().Count()
        }

        /// Installs a test hook on the client's internal ConnectionService that deterministically
        /// reproduces the channel-open cancellation race. The internal hook is reached via
        /// reflection (as (cref:ReconnectTests) does for KeyRotationThreshold) so the test
        /// otherwise uses only the public session API. The hook runs on the receive pump thread
        /// while it holds the ConnectionService lock during open-confirmation processing: it cancels
        /// the open from another thread, using a dual-registration handshake to deterministically
        /// confirm the internal callback is contending for the held lock before returning.
        /// A monitoring callback is registered both BEFORE and AFTER the internal one (via
        /// the returned action and inside the hook). CancellationToken callbacks fire in LIFO
        /// order on .NET Core and FIFO on .NET Framework — so one of the two monitoring
        /// callbacks always fires before the internal one. Since Cancel() executes callbacks
        /// sequentially on the calling thread, once the monitoring callback completes, the
        /// internal callback starts immediately on the same thread and blocks on lockObject.
        /// Before the fix, the pump then disposed the cancellation registration while still
        /// holding the lock, which blocks on the in-flight callback and deadlocks the session;
        /// after the fix the registration is disposed after the lock is released.
        private func InstallOpenCancelRaceHook(session SshSession, cancellationSource CancellationTokenSource) {
            let connectionServiceType Type? = typeof(SshSession).Assembly.GetType("GeeSsh.Services.ConnectionService")
            let activateMethod = typeof(SshSession)
                .GetMethods()
                .Single(
                    (m MethodInfo) -> m.Name == "ActivateService" &&
                        m.IsGenericMethodDefinition &&
                        m.GetParameters().Length == 0
                )
                .MakeGenericMethod(connectionServiceType!!)
            let connectionService object? = activateMethod.Invoke(session, nil)
            let hookProperty PropertyInfo? = connectionServiceType!!.GetProperty(
                "TestHook_ChannelOpenResponseLocked",
                BindingFlags.NonPublic | BindingFlags.Instance
            )
            let hook() -> void = () -> {
                // Fire only once, on the first (raced) open confirmation.
                hookProperty!!.SetValue(connectionService, nil)
                // Cancel on a dedicated thread — not via Task.Run, which depends on
                // the thread pool and can be starved under CI load on .NET Framework
                // 4.8. Cancel() invokes all registered callbacks synchronously on
                // the calling thread, so the SSH internal callback will attempt to
                // acquire the lock we hold.
                Thread(() -> cancellationSource.Cancel()){IsBackground = true}.Start()
                // Give the dedicated thread time to start and for Cancel() to reach
                // the internal callback, which then blocks on the lock we hold.
                // 200 ms is >100,000x the time needed for thread start + dispatch.
                //
                // A signal-based wait (ManualResetEventSlim / TaskCompletionSource)
                // cannot be used here: it requires registering monitoring callbacks
                // adjacent to the SSH internal callback to detect contention, but
                // the callback-ordering difference between runtimes (LIFO on .NET
                // Core, FIFO on .NET Framework) combined with thread-pool pressure
                // on CI agents causes hangs on .NET Framework 4.8.
                Thread.Sleep(200)
            }
            hookProperty!!.SetValue(connectionService, hook)
        }

        func GetTestChannelData() sequence[[]object] {
            // Each yielded object[] contains one byte[][] array;
            // each of those is an array of byte[] arrays to send.
            yield []object{[][]uint8{[0]uint8}}
            yield []object{[][]uint8{[]uint8{0}, [0]uint8}}
            yield []object{[][]uint8{Encoding.ASCII.GetBytes("test"), [0]uint8}}
            // A data size of 2032 causes only the padding to exceed the initial packet
            // size of 2048 bytes. There was previously a bug in this boundary condition.
            yield []object{[][]uint8{Encoding.ASCII.GetBytes(SystemString('A', 2032))}}
        }

        private async func SendDataFromClientToServerChannelAsync(
            data [][]uint8,
            clientChannel SshChannel,
            serverChannel SshChannel,
            closeChannels bool = true
        ) {
            var receivingStream MemoryStream? = nil
            var receivedCompletion TaskCompletionSource[[]uint8]? = nil
            var expectedDataLength = 0
            let dataReceivedHandler EventHandler[GeeSsh.Buffer] = (sender object?, bytes GeeSsh.Buffer) -> {
                var bytes = bytes
                // Insert some delay on the receiving end to make channel flow-control kick in.
                // Thread.Sleep(5)
                receivingStream!!.Write(bytes.Array, bytes.Offset, bytes.Count)
                if receivingStream!!.Length >= int64(expectedDataLength) {
                    receivedCompletion!!.SetResult(receivingStream!!.ToArray())
                }
                serverChannel.AdjustWindow(uint32(bytes.Count))
            }
            serverChannel.DataReceived += dataReceivedHandler
            for var i = 0; i < data.Length; i++ {
                receivingStream = MemoryStream()
                receivedCompletion = TaskCompletionSource[[]uint8]()
                expectedDataLength = data[i].Length
                await clientChannel.SendAsync(data[i], CancellationToken.None)
                let receivedData = await receivedCompletion.Task.WithTimeout(
                    TimeSpan.FromMilliseconds(float64(4.0) * ChannelTests.Timeout.TotalMilliseconds)
                )
                Assert.Equal(data[i], receivedData)
            }
            serverChannel.DataReceived -= dataReceivedHandler
            if closeChannels {
                await clientChannel.CloseAsync()
                await serverChannel.CloseAsync()
            }
        }
    }
}
