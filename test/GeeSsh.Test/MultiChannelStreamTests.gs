package GeeSsh.Test

import GeeSsh
import GeeSsh.Events
import Nerdbank.Streams
import System
import System.Diagnostics
import System.IO
import System.Linq
import System.Text
import System.Threading
import System.Threading.Tasks
import Xunit

open class MultiChannelStreamTests {
    private let TimeoutToken CancellationToken = CancellationTokenSource(MultiChannelStreamTests.Timeout).Token
    private let clientStream Stream
    private let serverStream Stream

    init() {
        this.serverStream, this.clientStream = FullDuplexStream.CreatePair()
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func Dispose_DisposesTransportStream(disposeAsync bool) {
        let stream = MemoryStream()
        let server = MultiChannelStream(stream)
        Assert.False(server.IsClosed)
        var isClosedEventFired = false
        server.Closed += (_ object?, _ SshSessionClosedEventArgs) -> {
            isClosedEventFired = true
        }
        await DisposeServerAsync(server, disposeAsync)
        Assert.True(server.IsClosed)
        Assert.True(isClosedEventFired)
        // The stream is disposed even if the server has not connected yet.
        Assert.Throws[ObjectDisposedException](() -> stream.WriteByte(0))
    }

    private async func DisposeServerAsync(stream MultiChannelStream, disposeAsync bool) ValueTask {
        if disposeAsync {
            await stream.CloseAsync()
        } else {
            stream.Dispose()
        }
    }

    @Theory
    @InlineData(true, true)
    @InlineData(true, false)
    @InlineData(false, true)
    @InlineData(false, false)
    async func Dispose_FiresCloseEvent(isConnected bool, disposeAsync bool) {
        let server = MultiChannelStream(this.serverStream)
        using let client = MultiChannelStream(this.clientStream)
        var closedEventFired = false
        let Server_Closed = func(sender object, e SshSessionClosedEventArgs) {
            Assert.Equal(server, sender)
            Assert.Equal(SshDisconnectReason.None, e.Reason)
            Assert.Equal(typeof(SshSession).Name + " disposed.", e.Message)
            Assert.IsType[SshConnectionException](e.Exception)
            Assert.Equal(SshDisconnectReason.None, (cast[SshConnectionException](e.Exception)).DisconnectReason)
            closedEventFired = true
        }
        server.Closed += Server_Closed
        if isConnected {
            await Task.WhenAll(client.ConnectAsync(TimeoutToken), server.ConnectAsync(TimeoutToken))
        }
        await DisposeServerAsync(server, disposeAsync)
        Assert.True(server.IsClosed)
        Assert.True(closedEventFired)
    }

    @Fact
    async func ConnectAndRunUntilClosedAsync_Cancelled() {
        let server = MultiChannelStream(this.serverStream)
        let client = MultiChannelStream(this.clientStream)
        let cts = CancellationTokenSource.CreateLinkedTokenSource(TimeoutToken)
        let serverTask = server.ConnectAndRunUntilClosedAsync(cts.Token)
        let clientTask = client.ConnectAndRunUntilClosedAsync(TimeoutToken)
        await ExchangeDataAsync(server, client)
        cts.Cancel()
        await Assert.ThrowsAnyAsync[OperationCanceledException](
            () -> serverTask.WithTimeout(MultiChannelStreamTests.Timeout)
        )
        await clientTask.WithTimeout(MultiChannelStreamTests.Timeout)
        Assert.True(server.IsClosed)
        Assert.True(client.IsClosed)
    }

    @Fact
    async func SingleChannelConnect() {
        let server = MultiChannelStream(this.serverStream)
        let client = MultiChannelStream(this.clientStream)
        let serverChannelTask = server.AcceptStreamAsync()
        let clientChannel = await client.OpenStreamAsync().WithTimeout(MultiChannelStreamTests.Timeout)
        let serverChannel = await serverChannelTask.WithTimeout(MultiChannelStreamTests.Timeout)
        Assert.NotNull(serverChannel)
        Assert.NotNull(clientChannel)
        clientChannel.Close()
        serverChannel.Close()
    }

    @Fact
    async func OpenChannelEvent_FiresWhenChannelOpened() {
        const ChannelType = "MyChannelType"
        let server = MultiChannelStream(this.serverStream)
        let client = MultiChannelStream(this.clientStream)
        var serverChannelTask Task[SshStream]? = nil
        var serverChannelOpeningEventFired = false
        let Server_ChannelOpening = func(sender object, e SshChannelOpeningEventArgs) {
            serverChannelOpeningEventFired = true
            Assert.Equal(server, sender)
            Assert.True(e.IsRemoteRequest)
            Assert.Equal(ChannelType, e.Channel?.ChannelType)
            serverChannelTask = server.AcceptStreamAsync(ChannelType)
        }
        var clientChannelOpeningEventFired = false
        let Client_ChannelOpening = func(sender object, e SshChannelOpeningEventArgs) {
            clientChannelOpeningEventFired = true
            Assert.Equal(client, sender)
            Assert.False(e.IsRemoteRequest)
            Assert.Equal(ChannelType, e.Channel?.ChannelType)
        }
        server.ChannelOpening += Server_ChannelOpening
        client.ChannelOpening += Client_ChannelOpening
        let clientTask = client.ConnectAndRunUntilClosedAsync(TimeoutToken)
        let serverTask = server.ConnectAndRunUntilClosedAsync(TimeoutToken)
        let clientChannel = await client.OpenStreamAsync(ChannelType, TimeoutToken)
        Assert.NotNull(clientChannel)
        Assert.NotNull(serverChannelTask)
        Assert.True(serverChannelOpeningEventFired)
        Assert.True(clientChannelOpeningEventFired)
        let serverChannel = await serverChannelTask.WithTimeout(MultiChannelStreamTests.Timeout)
        Assert.NotNull(serverChannel)
        await clientChannel.DisposeAsync()
        await serverStream.DisposeAsync()
        await client.CloseAsync()
        await server.CloseAsync()
        try {
            await clientTask.WithTimeout(MultiChannelStreamTests.Timeout)
        } catch (SshConnectionException) {
            // This may happen due to a race: when then the client session sends DisconnectMessage and then closes the client stream,
            // which immediately closes the server stream, and that might happen sooner than the server gets the disconnect message.
            // For the server it would look like connection ended prematurely.
            // This is specific to duplex streams used in testing.
            // Other streams may behave differently.
        }
        try {
            await serverTask.WithTimeout(MultiChannelStreamTests.Timeout)
        } catch (SshConnectionException) {
            // See above.
        }
    }

    @Fact
    async func SingleChannelReadWrite() {
        let server = MultiChannelStream(this.serverStream)
        let client = MultiChannelStream(this.clientStream)
        await ExchangeDataAsync(server, client)
    }

    @Fact
    async func SequentialChannelOpenAccept() {
        let server = MultiChannelStream(this.serverStream)
        let client = MultiChannelStream(this.clientStream)
        var clientChannelTask = client.OpenStreamAsync()
        var serverChannel = await server.AcceptStreamAsync().WithTimeout(MultiChannelStreamTests.Timeout)
        var clientChannel = await clientChannelTask.WithTimeout(MultiChannelStreamTests.Timeout)
        Assert.NotNull(serverChannel)
        Assert.NotNull(clientChannel)
        clientChannel.Close()
        serverChannel.Close()
        clientChannelTask = client.OpenStreamAsync()
        // Allow time for the open message to reach the server before accepting.
        await Task.Delay(10)
        serverChannel = await server.AcceptStreamAsync().WithTimeout(MultiChannelStreamTests.Timeout)
        clientChannel = await clientChannelTask.WithTimeout(MultiChannelStreamTests.Timeout)
        Assert.NotNull(serverChannel)
        Assert.NotNull(clientChannel)
        clientChannel.Close()
        serverChannel.Close()
    }

    @Fact
    async func MultiChannelConnect() {
        const ParallelTasks = 20
        let server = MultiChannelStream(this.serverStream)
        let client = MultiChannelStream(this.clientStream)
        let serverChannelTasks = Enumerable
            .Range(0, ParallelTasks)
            .Select((i int32) -> server.AcceptStreamAsync())
            .ToArray()
        let clientChannelTasks = Enumerable
            .Range(0, ParallelTasks)
            .Select((i int32) -> client.OpenStreamAsync())
            .ToArray()
        await Task.WhenAll(serverChannelTasks.Concat(clientChannelTasks)).WithTimeout(MultiChannelStreamTests.Timeout)
        for t in serverChannelTasks {
            t.Result.Close()
        }
        for t in clientChannelTasks {
            t.Result.Close()
        }
    }

    @Fact
    async func MultiChannelReadWrite() {
        const ParallelTasksCount = 20
        let server = MultiChannelStream(this.serverStream)
        let client = MultiChannelStream(this.clientStream)
        const payloadString = "Hello!"
        let payload = Encoding.UTF8.GetBytes(payloadString)
        let tasks = Enumerable
            .Range(0, ParallelTasksCount)
            .Select(
                (i int32) -> Task.Run(
                    async () -> {
                        var channel Stream
                        let result = [100]uint8
                        if i % 2 == 0 {
                            channel = await server.AcceptStreamAsync()
                            // Write then read from client
                            for var j = 0; j < 10; j++ {
                                await channel.WriteAsync(payload, 0, payload.Length)
                                let resultCount = await channel.ReadAsync(result, 0, result.Length)
                                Assert.Equal(payload.Length, resultCount)
                                Assert.Equal(payloadString, Encoding.UTF8.GetString(result, 0, resultCount))
                            }
                        } else {
                            channel = await client.OpenStreamAsync()
                            // Read then write from server
                            for var j = 0; j < 10; j++ {
                                let resultCount = await channel.ReadAsync(result, 0, result.Length)
                                Assert.Equal(payload.Length, resultCount)
                                Assert.Equal(payloadString, Encoding.UTF8.GetString(result, 0, resultCount))
                                await channel.WriteAsync(payload, 0, payload.Length)
                            }
                        }
                        return channel
                    }
                )
            )
            .ToArray()
        await Task.WhenAll(tasks).WithTimeout(LongTimeout)
        for t in tasks {
            t.Result.Close()
        }
    }

    shared {
        private let Timeout TimeSpan = if Debugger.IsAttached { TimeSpan.FromDays(1) } else { TimeSpan.FromSeconds(20) }
        private let LongTimeout TimeSpan = if Debugger.IsAttached {
            TimeSpan.FromDays(1)
        } else {
            TimeSpan.FromSeconds(100)
        }

        private async func ExchangeDataAsync(server MultiChannelStream, client MultiChannelStream) {
            let serverChannelTask = server.AcceptStreamAsync()
            let clientChannel = await client.OpenStreamAsync().WithTimeout(MultiChannelStreamTests.Timeout)
            let serverChannel = await serverChannelTask.WithTimeout(MultiChannelStreamTests.Timeout)
            Assert.NotNull(serverChannel)
            Assert.NotNull(clientChannel)
            const payloadString = "Hello!"
            let payload = Encoding.UTF8.GetBytes(payloadString)
            let result = [100]uint8
            // Write from client, read from server
            await clientChannel.WriteAsync(payload, 0, payload.Length)
            var resultCount = await serverChannel.ReadAsync(result, 0, result.Length)
            Assert.Equal(payload.Length, resultCount)
            Assert.Equal(payloadString, Encoding.UTF8.GetString(result, 0, resultCount))
            // Write from server, read from client
            await serverChannel.WriteAsync(payload, 0, payload.Length)
            resultCount = await clientChannel.ReadAsync(result, 0, result.Length)
            Assert.Equal(payload.Length, resultCount)
            Assert.Equal(payloadString, Encoding.UTF8.GetString(result, 0, resultCount))
            clientChannel.Close()
            serverChannel.Close()
        }
    }
}
