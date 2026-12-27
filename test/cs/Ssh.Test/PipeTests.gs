package Microsoft.DevTunnels.Ssh.Test

import System
import System.IO
import System.Text
import System.Threading
import System.Threading.Tasks
import Microsoft.DevTunnels.Ssh.Events
import Microsoft.DevTunnels.Ssh.IO
import Microsoft.DevTunnels.Ssh.Messages
import Xunit
import Microsoft.DevTunnels.Ssh

open class PipeTests {
    private let sessionPair1 SessionPair
    private let clientSession1 SshClientSession
    private let serverSession1 SshServerSession
    private let sessionPair2 SessionPair
    private let clientSession2 SshClientSession
    private let serverSession2 SshServerSession

    init() {
        let config = SshSessionConfiguration()
        this.sessionPair1 = SessionPair(config)
        this.clientSession1 = sessionPair1.ClientSession
        this.serverSession1 = sessionPair1.ServerSession
        this.sessionPair2 = SessionPair(config)
        this.clientSession2 = sessionPair2.ClientSession
        this.serverSession2 = sessionPair2.ServerSession
    }

    private async func ConnectSessions() {
        await Task.WhenAll(this.sessionPair1.ConnectAsync(true), this.sessionPair2.ConnectAsync(true))
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func PipeChannelClose(closeTarget bool) {
        await this.ConnectSessions()
        let (clientChannel1, serverChannel1) = await this.sessionPair1.OpenChannelAsync()
        let (clientChannel2, serverChannel2) = await this.sessionPair2.OpenChannelAsync()
        let pipeTask = serverChannel1.PipeAsync(serverChannel2)
        let closedCompletion = TaskCompletionSource[SshChannelClosedEventArgs]()
        (
            if closeTarget {
                clientChannel1
            } else {
                clientChannel2
            }
        ).Closed += (sender object?, e SshChannelClosedEventArgs) -> closedCompletion.TrySetResult(e)
        await (
            if closeTarget {
                clientChannel2
            } else {
                clientChannel1
            }
        ).CloseAsync()
        await closedCompletion.Task.WithTimeout(PipeTests.Timeout)
        await pipeTask.WithTimeout(PipeTests.Timeout)
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func PipeChannelSend(fromTarget bool) {
        await this.ConnectSessions()
        let (clientChannel1, serverChannel1) = await this.sessionPair1.OpenChannelAsync()
        let (clientChannel2, serverChannel2) = await this.sessionPair2.OpenChannelAsync()
        let _ = serverChannel1.PipeAsync(serverChannel2)
        let testData = Microsoft.DevTunnels.Ssh.Buffer.From(Encoding.UTF8.GetBytes("test"))
        let dataCompletion = TaskCompletionSource[Microsoft.DevTunnels.Ssh.Buffer]()
        (
            if fromTarget {
                clientChannel1
            } else {
                clientChannel2
            }
        ).DataReceived += (sender object?, data Microsoft.DevTunnels.Ssh.Buffer) -> dataCompletion.TrySetResult(
            data.Copy()
        )
        await (
            if fromTarget {
                clientChannel2
            } else {
                clientChannel1
            }
        ).SendAsync(testData, CancellationToken.None)
        var receivedData = await dataCompletion.Task.WithTimeout(PipeTests.Timeout)
        Assert.True(receivedData.Equals(testData))
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func PipeChannelSendSequence(fromTarget bool) {
        await this.ConnectSessions()
        let (clientChannel1, serverChannel1) = await this.sessionPair1.OpenChannelAsync()
        let (clientChannel2, serverChannel2) = await this.sessionPair2.OpenChannelAsync()
        let _ = serverChannel1.PipeAsync(serverChannel2)
        let count = 1000
        let receivedCompletion = TaskCompletionSource[int32]()
        var receivedCount = 0
        (
            if fromTarget {
                clientChannel1
            } else {
                clientChannel2
            }
        ).DataReceived += (sender object?, data Microsoft.DevTunnels.Ssh.Buffer) -> {
            var data = data
            let expectedData = Microsoft
                .DevTunnels
                .Ssh
                .Buffer
                .From(Encoding.UTF8.GetBytes("test:" + receivedCount.ToString()))
            Assert.True(data.Equals(expectedData))
            if (receivedCount += 1) == count {
                receivedCompletion.SetResult(count)
            }
            (cast[SshChannel](sender)).AdjustWindow(uint32(data.Count))
        }
        for var i = 0; i < count; i++ {
            let testData = Microsoft.DevTunnels.Ssh.Buffer.From(Encoding.UTF8.GetBytes("test:" + i.ToString()))
            let _ = (
                if fromTarget {
                    clientChannel2
                } else {
                    clientChannel1
                }
            ).SendAsync(testData, CancellationToken.None)
        }
        await receivedCompletion.Task.WithTimeout(PipeTests.Timeout)
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func PipeChannelSendLargeData(fromTarget bool) {
        await this.ConnectSessions()
        let (clientChannel1, serverChannel1) = await this.sessionPair1.OpenChannelAsync()
        let (clientChannel2, serverChannel2) = await this.sessionPair2.OpenChannelAsync()
        let _ = serverChannel1.PipeAsync(serverChannel2)
        // Test data that is larger than the channel flow-control window size (1MB).
        const largeDataSize = 1024 * 1024 * 7 / 2
        let largeData = [largeDataSize]uint8
        for var i = 0; i < largeData.Length; i++ {
            largeData[i] = uint8((i & 0xFF))
        }
        let receivingStream = MemoryStream()
        let receivedCompletion = TaskCompletionSource[[]uint8]()
        (
            if fromTarget {
                clientChannel1
            } else {
                clientChannel2
            }
        ).DataReceived += (sender object?, data Microsoft.DevTunnels.Ssh.Buffer) -> {
            var data = data
            receivingStream.Write(data.Array, data.Offset, data.Count)
            if receivingStream.Length >= int64(largeDataSize) {
                receivedCompletion.SetResult(receivingStream.ToArray())
            }
            (cast[SshChannel](sender)).AdjustWindow(uint32(data.Count))
        }
        await (
            if fromTarget {
                clientChannel2
            } else {
                clientChannel1
            }
        )
            .SendAsync(largeData, CancellationToken.None).WithTimeout(PipeTests.Timeout)
        let receivedData = await receivedCompletion.Task.WithTimeout(PipeTests.Timeout)
        Assert.True(Microsoft.DevTunnels.Ssh.Buffer.From(receivedData).Equals(largeData))
    }

    @Fact
    async func PipeChannelPendingRequest() {
        await this.ConnectSessions()
        let (clientChannel1, serverChannel1) = await this.sessionPair1.OpenChannelAsync()
        let (clientChannel2, serverChannel2) = await this.sessionPair2.OpenChannelAsync()
        let _ = serverChannel1.PipeAsync(clientChannel2)
        let firstRequest = ChannelRequestMessage{RequestType: "first", WantReply: true}
        let secondRequest = ChannelRequestMessage{RequestType: "second", WantReply: true}
        let secondMessageCompletion = TaskCompletionSource[bool]()
        let firstMessageCompletion = TaskCompletionSource[bool]()
        let responseTask = async (e SshRequestEventArgs[ChannelRequestMessage]) -> {
            if e.Request.RequestType == "second" {
                secondMessageCompletion.SetResult(true)
            } else {
                firstMessageCompletion.SetResult(true)
                await secondMessageCompletion.Task
            }
            return cast[SshMessage](ChannelSuccessMessage())
        }
        serverChannel2.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
            e.ResponseTask = responseTask(e)
            return
        }
        let firstTask = clientChannel1.RequestAsync(firstRequest, CancellationToken.None)
        await clientChannel1.RequestAsync(secondRequest, CancellationToken.None)
        await firstTask
        Assert.True(await secondMessageCompletion.Task)
        Assert.True(await firstMessageCompletion.Task)
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func PipeSessionClose(closeTarget bool) {
        await this.ConnectSessions()
        let pipeTask = this.sessionPair1.ServerSession.PipeAsync(this.sessionPair2.ServerSession)
        let closedCompletion = TaskCompletionSource[SshSessionClosedEventArgs]()
        (
            if closeTarget {
                this.sessionPair1.ClientSession
            } else {
                this.sessionPair2.ClientSession
            }
        ).Closed += (sender object?, e SshSessionClosedEventArgs) -> closedCompletion.TrySetResult(e)
        await (
            if closeTarget {
                this.sessionPair2.ClientSession
            } else {
                this.sessionPair1.ClientSession
            }
        ).CloseAsync(SshDisconnectReason.ByApplication)
        let closedEvent = await closedCompletion.Task.WithTimeout(PipeTests.Timeout)
        Assert.Equal(SshDisconnectReason.ByApplication, closedEvent.Reason)
        await pipeTask.WithTimeout(PipeTests.Timeout)
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func PipeSessionChannelOpen(fromTarget bool) {
        await this.ConnectSessions()
        let _ = this.sessionPair1.ServerSession.PipeAsync(this.sessionPair2.ServerSession)
        let channelTask = (
            if fromTarget {
                this.sessionPair1.ClientSession
            } else {
                this.sessionPair2.ClientSession
            }
        ).AcceptChannelAsync("test")
        let _ = await (
            if fromTarget {
                this.sessionPair2.ClientSession
            } else {
                this.sessionPair1.ClientSession
            }
        )
            .OpenChannelAsync("test").WithTimeout(PipeTests.Timeout)
        let channel = await channelTask.WithTimeout(PipeTests.Timeout)
        Assert.Equal("test", channel.ChannelType)
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func PipeSessionChannelOpenAndClose(fromTarget bool) {
        await this.ConnectSessions()
        let _ = this.sessionPair1.ServerSession.PipeAsync(this.sessionPair2.ServerSession)
        let channelTask = (
            if fromTarget {
                this.sessionPair1.ClientSession
            } else {
                this.sessionPair2.ClientSession
            }
        ).AcceptChannelAsync()
        let channelA = await (
            if fromTarget {
                this.sessionPair2.ClientSession
            } else {
                this.sessionPair1.ClientSession
            }
        )
            .OpenChannelAsync().WithTimeout(PipeTests.Timeout)
        let channelB = await channelTask.WithTimeout(PipeTests.Timeout)
        let closedCompletion = TaskCompletionSource[SshChannelClosedEventArgs]()
        (
            if fromTarget {
                channelA
            } else {
                channelB
            }
        ).Closed += (sender object?, e SshChannelClosedEventArgs) -> closedCompletion.TrySetResult(e)
        await (
            if fromTarget {
                channelB
            } else {
                channelA
            }
        ).CloseAsync()
        await closedCompletion.Task.WithTimeout(PipeTests.Timeout)
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func PipeSessionChannelSend(fromTarget bool) {
        await this.ConnectSessions()
        let _ = this.sessionPair1.ServerSession.PipeAsync(this.sessionPair2.ServerSession)
        let channelTask = (
            if fromTarget {
                this.sessionPair1.ClientSession
            } else {
                this.sessionPair2.ClientSession
            }
        ).AcceptChannelAsync()
        let channelA = await (
            if fromTarget {
                this.sessionPair2.ClientSession
            } else {
                this.sessionPair1.ClientSession
            }
        )
            .OpenChannelAsync().WithTimeout(PipeTests.Timeout)
        let channelB = await channelTask.WithTimeout(PipeTests.Timeout)
        let testData = Microsoft.DevTunnels.Ssh.Buffer.From(Encoding.UTF8.GetBytes("test"))
        let dataCompletion = TaskCompletionSource[Microsoft.DevTunnels.Ssh.Buffer]()
        channelB.DataReceived += (sender object?, data Microsoft.DevTunnels.Ssh.Buffer) -> {
            var data = data
            dataCompletion.TrySetResult(data.Copy())
            return
        }
        await channelA.SendAsync(testData, CancellationToken.None)
        var receivedData = await dataCompletion.Task.WithTimeout(PipeTests.Timeout)
        Assert.True(receivedData.Equals(testData))
    }

    @Fact
    async func PipeExtensibleSessionRequest() {
        await this.ConnectSessions()
        let _ = this.sessionPair1.ServerSession.PipeAsync(this.sessionPair2.ServerSession)
        let client1 = this.sessionPair1.ClientSession
        let client2 = this.sessionPair2.ClientSession
        let requestCompletion = TaskCompletionSource[SessionRequestMessage]()
        client2.Request += (sender object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            requestCompletion.TrySetResult(e.Request)
            e.ResponseTask = Task.FromResult[SshMessage](TestSessionRequestSuccessMessage())
            return
        }
        let testSessionRequestMessage = TestSessionRequestMessage()
        testSessionRequestMessage.RequestType = "test"
        let requestTask = client1.RequestAsync[TestSessionRequestSuccessMessage](
            testSessionRequestMessage,
            CancellationToken.None
        )
        let testRequest = await requestCompletion.Task.WithTimeout(PipeTests.Timeout)
        Assert.Equal("test", testRequest.RequestType)
        testRequest.ConvertTo[TestSessionRequestMessage]()
        let testResponse TestSessionRequestSuccessMessage? = await requestTask
        Assert.NotNull(testResponse)
    }

    @Fact
    async func PipeSessionPendingRequest() {
        await this.ConnectSessions()
        let _ = this.sessionPair1.ServerSession.PipeAsync(this.sessionPair2.ClientSession)
        let firstRequest = SessionRequestMessage{RequestType: "first", WantReply: true}
        let secondRequest = SessionRequestMessage{RequestType: "second", WantReply: true}
        let secondMessageCompletion = TaskCompletionSource[bool]()
        let firstMessageCompletion = TaskCompletionSource[bool]()
        let responseTask = async (e SshRequestEventArgs[SessionRequestMessage]) -> {
            if e.Request.RequestType == "second" {
                secondMessageCompletion.SetResult(true)
            } else {
                firstMessageCompletion.SetResult(true)
                await secondMessageCompletion.Task
            }
            return cast[SshMessage](SessionRequestSuccessMessage())
        }
        this.sessionPair2.ServerSession.Request += (sender object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.ResponseTask = responseTask(e)
            return
        }
        let firstTask = this.sessionPair1.ClientSession.RequestAsync(firstRequest, CancellationToken.None)
        await this.sessionPair1.ClientSession.RequestAsync(secondRequest, CancellationToken.None)
        await firstTask
        Assert.True(await secondMessageCompletion.Task)
        Assert.True(await firstMessageCompletion.Task)
    }

    @Fact
    async func PipeExtensibleChannelOpen() {
        await this.ConnectSessions()
        let _ = this.sessionPair1.ServerSession.PipeAsync(this.sessionPair2.ServerSession)
        let requestCompletion = TaskCompletionSource[ChannelOpenMessage]()
        let channelCompletion = TaskCompletionSource[SshChannel]()
        this.sessionPair2.ClientSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
            requestCompletion.TrySetResult(e.Request)
            channelCompletion.TrySetResult(e.Channel)
            return
        }
        let testChannelOpenMessage = TestChannelOpenMessage()
        testChannelOpenMessage.ChannelType = "test"
        let openTask = this
            .sessionPair1
            .ClientSession
            .OpenChannelAsync(testChannelOpenMessage, nil)
            .WithTimeout(PipeTests.Timeout)
        let testRequest = await requestCompletion.Task.WithTimeout(PipeTests.Timeout)
        testRequest.ConvertTo[TestChannelOpenMessage]()
        let channel1 = await openTask.WithTimeout(PipeTests.Timeout)
        Assert.Equal("test", channel1.ChannelType)
        let channel2 = await channelCompletion.Task
        Assert.Equal("test", channel2.ChannelType)
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func PipeExtensibleChannelRequest(withChannelIdMapping bool) {
        await this.ConnectSessions()
        if withChannelIdMapping {
            // Open a channel BEFORE piping, so that the channel IDs will not be in sync.
            // Channel piping should support re-mapping channel IDs.
            let _ = await this.sessionPair1.ClientSession.OpenChannelAsync()
        }
        let _ = this.sessionPair1.ServerSession.PipeAsync(this.sessionPair2.ServerSession)
        let acceptTask = this.sessionPair2.ClientSession.AcceptChannelAsync("test")
        let channel1 = await this.sessionPair1.ClientSession.OpenChannelAsync("test").WithTimeout(PipeTests.Timeout)
        let channel2 = await acceptTask.WithTimeout(PipeTests.Timeout)
        let requestCompletion = TaskCompletionSource[ChannelRequestMessage]()
        channel2.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
            requestCompletion.TrySetResult(e.Request)
            e.IsAuthorized = true
            return
        }
        let testChannelRequestMessage = TestChannelRequestMessage()
        testChannelRequestMessage.RequestType = "test"
        let requestTask = channel1.RequestAsync(testChannelRequestMessage)
        let request = await requestCompletion.Task.WithTimeout(PipeTests.Timeout)
        Assert.Equal("test", request.RequestType)
        request.ConvertTo[TestChannelRequestMessage]()
        let result = await requestTask.WithTimeout(PipeTests.Timeout)
        Assert.True(result)
    }

    private open class TestSessionRequestMessage : SessionRequestMessage {
        protected open override func OnWrite(ref writer SshDataWriter) {
            base.OnWrite(&writer)
            writer.Write(uint32(1))
        }

        protected open override func OnRead(ref reader SshDataReader) {
            base.OnRead(&reader)
            Assert.Equal(uint32(1), reader.ReadUInt32())
        }
    }

    private open class TestSessionRequestSuccessMessage : SessionRequestSuccessMessage {
        protected open override func OnWrite(ref writer SshDataWriter) {
            base.OnWrite(&writer)
            writer.Write(uint32(1))
        }

        protected open override func OnRead(ref reader SshDataReader) {
            base.OnRead(&reader)
            Assert.Equal(uint32(1), reader.ReadUInt32())
        }
    }

    private open class TestChannelOpenMessage : ChannelOpenMessage {
        protected open override func OnWrite(ref writer SshDataWriter) {
            base.OnWrite(&writer)
            writer.Write(uint32(1))
        }

        protected open override func OnRead(ref reader SshDataReader) {
            base.OnRead(&reader)
            Assert.Equal(uint32(1), reader.ReadUInt32())
        }
    }

    private open class TestChannelRequestMessage : ChannelRequestMessage {
        protected open override func OnWrite(ref writer SshDataWriter) {
            base.OnWrite(&writer)
            writer.Write(uint32(1))
        }

        protected open override func OnRead(ref reader SshDataReader) {
            base.OnRead(&reader)
            Assert.Equal(uint32(1), reader.ReadUInt32())
        }
    }

    shared {
        private let Timeout TimeSpan = TimeSpan.FromSeconds(10)
    }
}
