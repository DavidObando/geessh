package GeeSsh.Test

import GeeSsh
import GeeSsh.Algorithms
import GeeSsh.Events
import GeeSsh.Messages
import Nerdbank.Streams
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Reflection
import System.Threading
import System.Threading.Tasks
import Xunit
import Xunit.Abstractions

@file: DefineSymbol("TRACE")

open class ReconnectTests : IDisposable {
    private let cancellation CancellationToken
    private var sessionPair SessionPair
    private var serverSession SshServerSession
    private var clientSession SshClientSession
    private var reconnectableSessions ICollection[SshServerSession]
    private var clientDisconnectedCompletion TaskCompletionSource[EventArgs] = TaskCompletionSource[EventArgs]()
    private var serverDisconnectedCompletion TaskCompletionSource[EventArgs] = TaskCompletionSource[EventArgs]()
    private var serverReconnectedCompletion TaskCompletionSource[EventArgs] = TaskCompletionSource[EventArgs]()
    private var serverReceivedCompletion TaskCompletionSource[[]uint8]
    private var clientReceivedCompletion TaskCompletionSource[[]uint8]

    init(testOutput ITestOutputHelper) {
        InitializeSessionPair(testOutput)
        this.cancellation = CancellationTokenSource(LongTimeout).Token
    }

    func Dispose() {
        this.sessionPair.Dispose()
    }

    private func InitializeSessionPair(testOutput ITestOutputHelper) {
        let serverConfig = SshSessionConfiguration.DefaultWithReconnect
        let clientConfig = SshSessionConfiguration.DefaultWithReconnect
        this.reconnectableSessions = List[SshServerSession]()
        this.sessionPair = SessionPair(testOutput, serverConfig, clientConfig, this.reconnectableSessions)
        this.serverSession = this.sessionPair.ServerSession
        this.clientSession = this.sessionPair.ClientSession
        this
            .clientSession
            .Disconnected += (sender object?, e EventArgs) -> this
            .clientDisconnectedCompletion
            .TrySetResult(e)
        this
            .serverSession
            .Disconnected += (sender object?, e EventArgs) -> this
            .serverDisconnectedCompletion
            .TrySetResult(e)
        this
            .serverSession
            .Reconnected += (sender object?, e EventArgs) -> this
            .serverReconnectedCompletion
            .TrySetResult(e)
        this
            .clientSession
            .Closed += (sender object?, e SshSessionClosedEventArgs) -> this
            .clientDisconnectedCompletion
            .TrySetException(e.Exception ?? Exception("Session closed."))
        this
            .serverSession
            .Closed += (sender object?, e SshSessionClosedEventArgs) -> this
            .serverDisconnectedCompletion
            .TrySetException(e.Exception ?? Exception("Session closed."))
    }

    private async func InitializeChannelPairAsync(withCompletions bool = true)(SshChannel, SshChannel) {
        let serverChannelTask = this.serverSession.AcceptChannelAsync().WithTimeout(ReconnectTests.Timeout)
        let clientChannel = await this.clientSession.OpenChannelAsync().WithTimeout(ReconnectTests.Timeout)
        let serverChannel = await serverChannelTask
        if withCompletions {
            this.serverReceivedCompletion = TaskCompletionSource[[]uint8]()
            this.clientReceivedCompletion = TaskCompletionSource[[]uint8]()
        }
        serverChannel.DataReceived += (sender object?, data GeeSsh.Buffer) -> {
            var data = data
            serverChannel.AdjustWindow(uint32(data.Count))
            if withCompletions {
                this.serverReceivedCompletion.SetResult(data.Copy().Array)
            }
        }
        clientChannel.DataReceived += (sender object?, data GeeSsh.Buffer) -> {
            var data = data
            clientChannel.AdjustWindow(uint32(data.Count))
            if withCompletions {
                this.clientReceivedCompletion.SetResult(data.Copy().Array)
            }
        }
        return (serverChannel, clientChannel)
    }

    private async func ReconnectAsync(waitUntilDisconnected bool = true, mockLatency int32 = 0) {
        if waitUntilDisconnected {
            // Avoid test timing problems by waiting until the sessions are fully disconnected.
            await TestTaskExtensions
                .WaitUntil(() -> !this.clientSession.IsConnected && !this.serverSession.IsConnected)
                .WithTimeout(ReconnectTests.Timeout)
        }
        Assert.False(this.serverSession.IsClosed, "Server session should not be closed before reconnecting.")
        Assert.Collection(this.reconnectableSessions, (s SshServerSession) -> Assert.Equal(this.serverSession, s))
        this.serverReconnectedCompletion = TaskCompletionSource[EventArgs]()
        let newServerSession = SshServerSession(
            SshSessionConfiguration.DefaultWithReconnect,
            this.reconnectableSessions,
            this.sessionPair.ServerTrace
        )
        newServerSession.Credentials = []IKeyPair{this.sessionPair.ServerKey}
        var serverDisconnected = false
        var serverRequest = false
        newServerSession.Disconnected += (sender object?, e EventArgs) -> {
            serverDisconnected = true
        }
        newServerSession.Request += (sender object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            serverRequest = true
        }
        // Reconnect the session using a new pair of streams (and a temporary server session).
        let (newServerStream, newClientStream) = FullDuplexStream.CreatePair()
        this.sessionPair.ServerStream = MockNetworkStream(newServerStream)
        this.sessionPair.ClientStream = MockNetworkStream(newClientStream)
        this.sessionPair.ServerStream.MockLatency = mockLatency
        this.sessionPair.ClientStream.MockLatency = mockLatency
        let serverConnectTask = newServerSession.ConnectAsync(this.sessionPair.ServerStream)
        let reconnectTask = this.clientSession.ReconnectAsync(this.sessionPair.ClientStream)
        await reconnectTask.WithTimeout(ReconnectTests.Timeout)
        await serverConnectTask.WithTimeout(ReconnectTests.Timeout)
        await this.serverReconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.True(newServerSession.IsClosed, "New server session should be closed.")
        Assert.False(this.clientSession.IsClosed, "Client session should not be closed.")
        Assert.False(this.serverSession.IsClosed, "Server session should not be closed.")
        Assert.False(serverDisconnected, "New server session shouldn't raise disconnected event.")
        Assert.False(serverRequest, "New server session should intercept the reconnect request.")
        // The session should still be in the reconnectable collection.
        Assert.Collection(this.reconnectableSessions, (s SshServerSession) -> Assert.Equal(this.serverSession, s))
    }

    private async func WaitUntilReconnectEnabled() {
        Assert.True(this.serverSession.IsConnected)
        Assert.True(this.clientSession.IsConnected)
        // Reconnect is not enabled until a few messages are exchanged.
        await TestTaskExtensions.WaitUntil(
            () -> this
                .serverSession
                .ProtocolExtensions
                ?.ContainsKey(SshProtocolExtensionNames.SessionReconnect) == true &&
                this.clientSession.ProtocolExtensions?.ContainsKey(SshProtocolExtensionNames.SessionReconnect) == true
        )
        await TestTaskExtensions.WaitUntil(
            () -> {
                lock this.reconnectableSessions {
                    return this.reconnectableSessions.Contains(this.serverSession)
                }
            }
        )
    }

    @Fact
    async func DisconnectViaStreamClose() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.False(this.clientSession.IsConnected)
        Assert.False(this.clientSession.IsClosed)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.False(this.serverSession.IsConnected)
        Assert.False(this.serverSession.IsClosed)
    }

    @Fact
    async func DisconnectViaStreamException() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        this.sessionPair.Disconnect(Exception("Mock exception."))
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.False(this.clientSession.IsConnected)
        Assert.False(this.clientSession.IsClosed)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.False(this.serverSession.IsConnected)
        Assert.False(this.serverSession.IsClosed)
    }

    @Fact
    async func DisconnectViaClientSessionClose() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        await this.sessionPair.ClientSession.CloseAsync(SshDisconnectReason.ConnectionLost)
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.False(this.clientSession.IsConnected)
        Assert.False(this.clientSession.IsClosed)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.False(this.serverSession.IsConnected)
        Assert.False(this.serverSession.IsClosed)
    }

    @Fact
    async func DisconnectViaServerSessionClose() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        await this.sessionPair.ServerSession.CloseAsync(SshDisconnectReason.ConnectionLost)
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.False(this.clientSession.IsConnected)
        Assert.False(this.clientSession.IsClosed)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.False(this.serverSession.IsConnected)
        Assert.False(this.serverSession.IsClosed)
    }

    @Fact
    async func Reconnect() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await ReconnectAsync()
        // Verify messages can be sent and received after reconnecting.
        this.serverSession.Request += (sender object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = true
        }
        let requestResult = await this
            .clientSession
            .RequestAsync(SessionRequestMessage{RequestType: "test", WantReply: true})
            .WithTimeout(ReconnectTests.Timeout)
        Assert.True(requestResult)
    }

    @Fact
    async func ReconnectBeforeServerDisconnected() {
        // The server may not immediately detect the network disconnection, especially
        // if it is not trying to send any messages. Meanwhile the client may already try
        // to reconnect. That should work so the reconnection is not unnecessarily delayed.
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        this.sessionPair.ClientStream.DisposeUnderlyingStream = false
        cast[IDisposable](this.sessionPair.ClientStream).Dispose()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.False(this.serverDisconnectedCompletion.Task.IsCompleted)
        await ReconnectAsync(waitUntilDisconnected: false)
    }

    @Fact
    async func ServerSendDuringReconnectIsNotDropped() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync(withCompletions: false)
        let clientReceived = List[uint8]()
        let clientReceivedTwo = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        clientChannel.DataReceived += (sender object?, data GeeSsh.Buffer) -> {
            var data = data
            lock clientReceived {
                clientReceived.AddRange(data.Copy().Array)
                if clientReceived.Count >= 2 {
                    clientReceivedTwo.TrySetResult(true)
                }
            }
        }
        // Leave the server unaware of the disconnection, so that it detects it during the
        // reconnect handoff (while the session is reconnecting) and raises Disconnected then.
        this.sessionPair.ClientStream.DisposeUnderlyingStream = false
        cast[IDisposable](this.sessionPair.ClientStream).Dispose()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        Assert.False(this.serverDisconnectedCompletion.Task.IsCompleted)
        let sendDuringReconnectStarted = TaskCompletionSource[Task](TaskCreationOptions.RunContinuationsAsynchronously)
        this.serverSession.Disconnected += (sender object?, e EventArgs) -> {
            sendDuringReconnectStarted.TrySetResult(serverChannel.SendAsync([]uint8{1}, cancellation))
        }
        await ReconnectAsync(waitUntilDisconnected: false)
        // The session marks itself disconnected before raising Disconnected, so the handover (and
        // ReconnectAsync) can complete before the handler has run.
        let sendDuringReconnectTask = await sendDuringReconnectStarted.Task.WithTimeout(ReconnectTests.Timeout)
        await sendDuringReconnectTask.WithTimeout(ReconnectTests.Timeout)
        await serverChannel.SendAsync([]uint8{2}, cancellation).WithTimeout(ReconnectTests.Timeout)
        await clientReceivedTwo.Task.WithTimeout(ReconnectTests.Timeout)
        lock clientReceived {
            Assert.Equal([]uint8{1, 2}, clientReceived.ToArray())
        }
    }

    @Fact
    async func ReconnectChannel() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync()
        let testData = []uint8{1, 2, 3}
        await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await ReconnectAsync()
        // Send more channel messages and verify they are received.
        this.serverReceivedCompletion = TaskCompletionSource[[]uint8]()
        this.clientReceivedCompletion = TaskCompletionSource[[]uint8]()
        await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
    }

    @Fact
    async func ServerSendToOldSessionDuringHandoverIsNotDropped() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync()
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        // Send on the old server session right after the reconnect handover has captured the
        // messages to re-send, while the reconnect response is being sent.
        let testData = []uint8{1, 2, 3}
        var sentDuringHandover = false
        let traceListener = TestTraceListener()
        traceListener.EventIds.Add(SshTraceEventIds.SendingMessage)
        traceListener.EventCallback = (id int32, message string) -> {
            if !sentDuringHandover && message.Contains(nameof(SessionReconnectResponseMessage)) {
                sentDuringHandover = true
                serverChannel.SendAsync(testData, cancellation).Wait(ReconnectTests.Timeout)
            }
        }
        this.sessionPair.ServerTrace.Listeners.Add(traceListener)
        await ReconnectAsync()
        this.sessionPair.ServerTrace.Listeners.Remove(traceListener)
        Assert.True(sentDuringHandover)
        Assert.Equal(testData, await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout))
    }

    @Fact
    async func ReconnectWithRetransmittedClientData() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync()
        let testData = []uint8{1, 2, 3}
        await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        this.serverReceivedCompletion = TaskCompletionSource[[]uint8]()
        cast[IDisposable](this.sessionPair.ServerStream).Dispose()
        this.sessionPair.ClientStream.MockDisconnect(Exception("Mock disconnect."), 36)
        await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        Assert.True(this.sessionPair.ClientStream.IsClosed)
        // The last sent message should have been dropped by the disconnection.
        await Task.Delay(5)
        Assert.False(this.serverReceivedCompletion.Task.IsCompleted)
        await ReconnectAsync()
        // The dropped message should be retransmitted after reconnection.
        await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        // Send more channel messages and verify they are received.
        this.serverReceivedCompletion = TaskCompletionSource[[]uint8]()
        this.clientReceivedCompletion = TaskCompletionSource[[]uint8]()
        await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
    }

    @Fact
    async func ReconnectWithRetransmittedServerData() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync()
        let testData = []uint8{1, 2, 3}
        await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        this.clientReceivedCompletion = TaskCompletionSource[[]uint8]()
        this.sessionPair.ServerStream.MockDisconnect(Exception("Mock disconnect."), 36)
        cast[IDisposable](this.sessionPair.ClientStream).Dispose()
        await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        Assert.True(this.sessionPair.ServerStream.IsClosed)
        // The last sent message should have been dropped by the disconnection.
        await Task.Delay(5)
        Assert.False(this.clientReceivedCompletion.Task.IsCompleted)
        await ReconnectAsync()
        // The dropped message should be retransmitted after reconnection.
        await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        // Send more channel messages and verify they are received.
        this.serverReceivedCompletion = TaskCompletionSource[[]uint8]()
        this.clientReceivedCompletion = TaskCompletionSource[[]uint8]()
        await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
    }

    @Fact
    async func SendWhileDisconnected() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync()
        let testData = []uint8{1, 2, 3}
        await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        // Sending on a disconnected session should still be possible. (Messages are buffered.)
        this.clientReceivedCompletion = TaskCompletionSource[[]uint8]()
        this.serverReceivedCompletion = TaskCompletionSource[[]uint8]()
        await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await ReconnectAsync()
        // The messages sent during disconnection should be received after reconnect.
        await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        this.clientReceivedCompletion = TaskCompletionSource[[]uint8]()
        this.serverReceivedCompletion = TaskCompletionSource[[]uint8]()
        await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
        await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
    }

    @Fact
    async func MultiReconnect() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync()
        let testData = []uint8{1, 2, 3}
        for var i = 0; i < 3; i++ {
            // Send some messages while the session is connected.
            this.clientReceivedCompletion = TaskCompletionSource[[]uint8]()
            this.serverReceivedCompletion = TaskCompletionSource[[]uint8]()
            await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
            await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
            await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
            await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
            // Disconnect while no messages are being sent.
            this.sessionPair.Disconnect()
            // Send some messages while the session is disconnected.
            this.clientReceivedCompletion = TaskCompletionSource[[]uint8]()
            this.serverReceivedCompletion = TaskCompletionSource[[]uint8]()
            await clientChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
            await serverChannel.SendAsync(testData, cancellation).WithTimeout(ReconnectTests.Timeout)
            await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
            await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
            await ReconnectAsync()
            // The messages sent during disconnection should be received after reconnect.
            await this.serverReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
            await this.clientReceivedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        }
    }

    @Fact
    async func ReconnectThenKeyExchange() {
        const testKeyRotationThreshold = 10 * 1024 * 1024 // 10 MB
        SetKeyRotationThreshold(this.sessionPair.ServerSession, testKeyRotationThreshold)
        SetKeyRotationThreshold(this.sessionPair.ClientSession, testKeyRotationThreshold)
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync(withCompletions: false)
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await ReconnectAsync()
        // After reconnecting, send enough data to trigger a key rotation.
        const largeMessageSize = 1024 * 1024 * 3 / 2
        let largeData = [largeMessageSize]uint8
        for var i = 0; i < largeData.Length; i++ {
            largeData[i] = uint8((i & 0xFF))
        }
        const messageCount = testKeyRotationThreshold / largeMessageSize + 5
        for var i = 0; i < messageCount; i++ {
            await clientChannel
                .SendAsync(largeData, cancellation)
                .WithTimeout(TimeSpan.FromSeconds(ReconnectTests.Timeout.TotalSeconds * float64(2.0)))
        }
    }

    @Fact
    async func ReconnectSessionNotFound() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        this.reconnectableSessions.Clear()
        let newServerSession = SshServerSession(
            SshSessionConfiguration.DefaultWithReconnect,
            this.reconnectableSessions,
            this.sessionPair.ServerTrace
        )
        newServerSession.Credentials = []IKeyPair{this.sessionPair.ServerKey}
        var serverDisconnected = false
        newServerSession.Disconnected += (sender object?, e EventArgs) -> {
            serverDisconnected = true
        }
        var clientDisconnected = false
        this.clientSession.Disconnected += (sender object?, e EventArgs) -> {
            clientDisconnected = true
        }
        let (newServerStream, newClientStream) = FullDuplexStream.CreatePair()
        this.sessionPair.ServerStream = MockNetworkStream(newServerStream)
        this.sessionPair.ClientStream = MockNetworkStream(newClientStream)
        let serverConnectTask = newServerSession.ConnectAsync(this.sessionPair.ServerStream)
        let reconnectTask = this.clientSession.ReconnectAsync(this.sessionPair.ClientStream)
        await serverConnectTask.WithTimeout(ReconnectTests.Timeout)
        let reconnectException = await Assert.ThrowsAsync[SshReconnectException](
            () -> reconnectTask.WithTimeout(ReconnectTests.Timeout)
        )
        Assert.Equal(SshReconnectFailureReason.SessionNotFound, reconnectException.FailureReason)
        Assert.False(serverDisconnected)
        Assert.False(clientDisconnected)
    }

    @Fact
    async func SendDuringRejectedReconnectKeepsOrder() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync(withCompletions: false)
        let serverReceived = List[uint8]()
        let serverReceivedTwo = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        serverChannel.DataReceived += (sender object?, data GeeSsh.Buffer) -> {
            var data = data
            lock serverReceived {
                serverReceived.AddRange(data.Copy().Array)
                if serverReceived.Count >= 2 {
                    serverReceivedTwo.TrySetResult(true)
                }
            }
        }
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await TestTaskExtensions
            .WaitUntil(() -> !this.clientSession.IsConnected && !this.serverSession.IsConnected)
            .WithTimeout(ReconnectTests.Timeout)
        // Make the first reconnect attempt fail, and send while it is in progress.
        this.reconnectableSessions.Clear()
        let rejectingServerSession = SshServerSession(
            SshSessionConfiguration.DefaultWithReconnect,
            this.reconnectableSessions,
            this.sessionPair.ServerTrace
        )
        rejectingServerSession.Credentials = []IKeyPair{this.sessionPair.ServerKey}
        let (newServerStream, newClientStream) = FullDuplexStream.CreatePair()
        this.sessionPair.ServerStream = MockNetworkStream(newServerStream)
        this.sessionPair.ClientStream = MockNetworkStream(newClientStream)
        let reconnectTask = this.clientSession.ReconnectAsync(this.sessionPair.ClientStream)
        await clientChannel.SendAsync([]uint8{1}, cancellation).WithTimeout(ReconnectTests.Timeout)
        Assert.False(reconnectTask.IsCompleted)
        let serverConnectTask = rejectingServerSession.ConnectAsync(this.sessionPair.ServerStream)
        let reconnectException = await Assert.ThrowsAsync[SshReconnectException](
            () -> reconnectTask.WithTimeout(ReconnectTests.Timeout)
        )
        Assert.Equal(SshReconnectFailureReason.SessionNotFound, reconnectException.FailureReason)
        await serverConnectTask.WithTimeout(ReconnectTests.Timeout)
        // Send after the failed attempt, then reconnect for real.
        await clientChannel.SendAsync([]uint8{2}, cancellation).WithTimeout(ReconnectTests.Timeout)
        // The rejecting session registered itself as reconnectable; restore the original one.
        rejectingServerSession.Dispose()
        lock this.reconnectableSessions {
            this.reconnectableSessions.Clear()
            this.reconnectableSessions.Add(this.serverSession)
        }
        // The client stays connected over the rejected attempt's transport until that closes.
        await ReconnectAsync()
        await serverReceivedTwo.Task.WithTimeout(ReconnectTests.Timeout)
        lock serverReceived {
            Assert.Equal([]uint8{1, 2}, serverReceived.ToArray())
        }
    }

    @Fact
    async func AcceptChannelOnServerReconnect() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        let newServerSession = SshServerSession(
            SshSessionConfiguration.DefaultWithReconnect,
            this.reconnectableSessions,
            this.sessionPair.ServerTrace
        )
        newServerSession.Credentials = []IKeyPair{this.sessionPair.ServerKey}
        let (newServerStream, newClientStream) = FullDuplexStream.CreatePair()
        this.sessionPair.ServerStream = MockNetworkStream(newServerStream)
        this.sessionPair.ClientStream = MockNetworkStream(newClientStream)
        let reconnectTask = this.clientSession.ReconnectAsync(this.sessionPair.ClientStream)
        let acceptChannelTask = Assert.ThrowsAsync[ObjectDisposedException](
            async () -> {
                await newServerSession.ConnectAsync(this.sessionPair.ServerStream)
                await newServerSession.AcceptChannelAsync()
                return
            }
        )!!
        await Task.WhenAll(reconnectTask, acceptChannelTask).WithTimeout(ReconnectTests.Timeout)
        await reconnectTask
        await acceptChannelTask
    }

    @Fact
    async func ReconnectAfterInterruptedReconnect() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync()
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        this.serverReconnectedCompletion = TaskCompletionSource[EventArgs]()
        var newServerSession = SshServerSession(
            SshSessionConfiguration.DefaultWithReconnect,
            this.reconnectableSessions,
            this.sessionPair.ServerTrace
        )
        newServerSession.Credentials = []IKeyPair{this.sessionPair.ServerKey}
        let (newServerStream, newClientStream) = FullDuplexStream.CreatePair()
        this.sessionPair.ServerStream = MockNetworkStream(newServerStream)
        this.sessionPair.ClientStream = MockNetworkStream(newClientStream)
        // Cause the first reconnect attempt to be interrupted by another disconnection.
        this.sessionPair.ClientStream.MockDisconnect(Exception("Test disconnection"), 50)
        var serverConnectTask = newServerSession.ConnectAsync(this.sessionPair.ServerStream)
        var reconnectTask = this.clientSession.ReconnectAsync(this.sessionPair.ClientStream)
        let ex = await Assert.ThrowsAnyAsync[Exception](() -> reconnectTask.WithTimeout(ReconnectTests.Timeout))
        Assert.True(ex is SshConnectionException || ex is ObjectDisposedException)
        let ex2 = await Assert.ThrowsAnyAsync[Exception](() -> serverConnectTask.WithTimeout(ReconnectTests.Timeout))
        Assert.True(ex2 is SshConnectionException || ex2 is ObjectDisposedException)
        Assert.False(this.clientSession.IsConnected)
        Assert.False(this.serverSession.IsConnected)
        Assert.Collection(this.reconnectableSessions, (s SshServerSession) -> Assert.Equal(this.serverSession, s))
        // Try again, this time with no interruption.
        newServerSession = SshServerSession(
            SshSessionConfiguration.DefaultWithReconnect,
            this.reconnectableSessions,
            this.sessionPair.ServerTrace
        )
        newServerSession.Credentials = []IKeyPair{this.sessionPair.ServerKey}
        let (newServerStream2, newClientStream2) = FullDuplexStream.CreatePair()
        this.sessionPair.ServerStream = MockNetworkStream(newServerStream2)
        this.sessionPair.ClientStream = MockNetworkStream(newClientStream2)
        serverConnectTask = newServerSession.ConnectAsync(this.sessionPair.ServerStream)
        reconnectTask = this.clientSession.ReconnectAsync(this.sessionPair.ClientStream)
        await reconnectTask.WithTimeout(ReconnectTests.Timeout)
        await serverConnectTask.WithTimeout(ReconnectTests.Timeout)
        await this.serverReconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
    }

    @Fact
    async func ReconnectWrongSessionId() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        // Avoid test timing problems by waiting until the sessions are fully disconnected.
        await TestTaskExtensions
            .WaitUntil(() -> !this.clientSession.IsConnected && !this.serverSession.IsConnected)
            .WithTimeout(ReconnectTests.Timeout)
        let newServerSession = SshServerSession(
            SshSessionConfiguration.DefaultWithReconnect,
            this.reconnectableSessions,
            this.sessionPair.ServerTrace
        )
        newServerSession.Credentials = []IKeyPair{this.sessionPair.ServerKey}
        // Change the ID of the reconnectable server session to invalidate the reconnect attempt.
        Array.Clear(this.reconnectableSessions.Single().SessionId!!, 0, 10)
        // Reconnect the session using a new pair of streams (and a temporary server session).
        let (newServerStream, newClientStream) = FullDuplexStream.CreatePair()
        this.sessionPair.ServerStream = MockNetworkStream(newServerStream)
        this.sessionPair.ClientStream = MockNetworkStream(newClientStream)
        let serverConnectTask = newServerSession.ConnectAsync(this.sessionPair.ServerStream)
        let reconnectTask = this.clientSession.ReconnectAsync(this.sessionPair.ClientStream)
        // Reconnection should fail.
        let reconnectException = await Assert.ThrowsAsync[SshReconnectException](
            () -> reconnectTask.WithTimeout(ReconnectTests.Timeout)
        )
        Assert.Equal(SshReconnectFailureReason.SessionNotFound, reconnectException.FailureReason)
        await serverConnectTask.WithTimeout(ReconnectTests.Timeout)
    }

    @Fact
    async func ReconnectWrongHostKey() {
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        this.sessionPair.Disconnect()
        await this.clientDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        await this.serverDisconnectedCompletion.Task.WithTimeout(ReconnectTests.Timeout)
        // Avoid test timing problems by waiting until the sessions are fully disconnected.
        await TestTaskExtensions
            .WaitUntil(() -> !this.clientSession.IsConnected && !this.serverSession.IsConnected)
            .WithTimeout(ReconnectTests.Timeout)
        let newServerSession = SshServerSession(
            SshSessionConfiguration.DefaultWithReconnect,
            this.reconnectableSessions,
            this.sessionPair.ServerTrace
        )
        // Change the host key of the server session to invalidate the reconnect attempt.
        newServerSession.Credentials = []IKeyPair{SshAlgorithms.PublicKey.ECDsaSha2Nistp384.GenerateKeyPair()}
        // Reconnect the session using a new pair of streams (and a temporary server session).
        let (newServerStream, newClientStream) = FullDuplexStream.CreatePair()
        this.sessionPair.ServerStream = MockNetworkStream(newServerStream)
        this.sessionPair.ClientStream = MockNetworkStream(newClientStream)
        let serverConnectTask = newServerSession.ConnectAsync(this.sessionPair.ServerStream)
        let reconnectTask = this.clientSession.ReconnectAsync(this.sessionPair.ClientStream)
        // Reconnection should fail.
        let reconnectException = await Assert.ThrowsAsync[SshReconnectException](
            () -> reconnectTask.WithTimeout(ReconnectTests.Timeout)
        )
        Assert.Equal(SshReconnectFailureReason.DifferentServerHostKey, reconnectException.FailureReason)
        await serverConnectTask.WithTimeout(ReconnectTests.Timeout)
    }

    @Fact
    async func ReconnectWhileStreaming() {
        this.sessionPair.ClientStream.MockLatency = 10
        this.sessionPair.ServerStream.MockLatency = 10
        this.sessionPair.ClientSession.Config.TraceChannelData = true
        await this.sessionPair.ConnectAsync().WithTimeout(ReconnectTests.Timeout)
        await WaitUntilReconnectEnabled().WithTimeout(ReconnectTests.Timeout)
        let (serverChannel, clientChannel) = await InitializeChannelPairAsync(withCompletions: false)
        // Start continuously sending/receiving data with both client and server sessions.
        let sendAndReceiveUntilEnd async (SshChannel, CancellationToken) -> int32 = async (
            channel SshChannel,
            cancellation CancellationToken
        ) -> {
            let stream = SshStream(channel)
            var receiveCount = 0
            let receiveBuffer = [4]uint8
            let name = if channel.Session is SshClientSession { "Client" } else { "Server" }
            while true {
                var sent = false
                let message = BitConverter.GetBytes(receiveCount)
                try {
                    channel.Session.Trace.TraceInformation("$name sending ${receiveCount:x2}")
                    await stream
                        .WriteAsync(message, 0, message.Length, cancellation)
                        .WithTimeout(ReconnectTests.Timeout)
                    sent = true
                    channel.Session.Trace.TraceInformation("$name receiving ${receiveCount:x2}")
                    await stream
                        .ReadAsync(receiveBuffer, 0, receiveBuffer.Length, cancellation)
                        .WithTimeout(ReconnectTests.Timeout)
                    Assert.Equal(receiveCount, BitConverter.ToInt32(receiveBuffer, 0))
                    channel.Session.Trace.TraceInformation("$name verified ${receiveCount:x2}")
                } catch (OperationCanceledException) when cancellation.IsCancellationRequested {
                    break
                } catch (ex Exception) {
                    channel
                        .Session
                        .Trace
                        .TraceEvent(
                            TraceEventType.Error,
                            0,
                            "$name failed to ${(if sent { "receive" } else { "send" })} ${receiveCount:x2}: $ex"
                        )
                    stream.Close()
                    rethrow
                }
                receiveCount++
            }
            return receiveCount
        }
        let streamCancellationSource = CancellationTokenSource()
        let clientStreamTask = Task.Run(
            async () -> await sendAndReceiveUntilEnd(clientChannel, streamCancellationSource.Token)
        )
        let serverStreamTask = Task.Run(
            async () -> await sendAndReceiveUntilEnd(serverChannel, streamCancellationSource.Token)
        )
        // Wait for a few messages to be exchanged.
        await Task.Delay(100)
        // Disconnect and reconnect.
        cast[IDisposable](this.sessionPair.ServerStream).Dispose()
        this.sessionPair.ClientStream.MockDisconnect(Exception("Mock disconnect."), 36)
        await TestTaskExtensions
            .WaitUntil(() -> !this.clientSession.IsConnected && !this.serverSession.IsConnected)
            .WithTimeout(ReconnectTests.Timeout)
        let serverBytesReceivedBeforeReconnect = serverChannel.Metrics.BytesReceived
        let clientBytesReceivedBeforeReconnect = clientChannel.Metrics.BytesReceived
        await ReconnectAsync(mockLatency: 10)
        // Verify some messages were received after reconnection.
        await TestTaskExtensions
            .WaitUntil(
                () -> serverChannel.Metrics.BytesReceived > serverBytesReceivedBeforeReconnect &&
                    clientChannel.Metrics.BytesReceived > clientBytesReceivedBeforeReconnect
            )
            .WithTimeout(ReconnectTests.Timeout)
        streamCancellationSource.Cancel()
        let clientPacketsReceived = await clientStreamTask
        let serverPacketsReceived = await serverStreamTask
        Assert.NotEqual(0, clientPacketsReceived)
        Assert.NotEqual(0, serverPacketsReceived)
    }

    shared {
        private let Timeout TimeSpan = TimeSpan.FromSeconds(10)
        private let LongTimeout TimeSpan = TimeSpan.FromSeconds(100)
        private let TestRequestMessage SessionRequestMessage = SessionRequestMessage{
            RequestType: "test",
            WantReply: true
        }

        private func SetKeyRotationThreshold(session SshSession, value int32) {
            let keyRotationThresholdProperty PropertyInfo? = typeof(SshSessionConfiguration).GetProperty(
                "KeyRotationThreshold",
                BindingFlags.NonPublic | BindingFlags.Instance
            )
            keyRotationThresholdProperty!!.SetValue(session.Config, value)
        }
    }
}
