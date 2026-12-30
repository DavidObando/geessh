package GeeSsh.Test

import GeeSsh
import GeeSsh.Metrics
import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Linq
import System.Reflection
import System.Threading
import System.Threading.Tasks
import Xunit

open class MetricsTests : IDisposable {
    private var sessionPair SessionPair
    private var serverSession SshServerSession
    private var clientSession SshClientSession
    private var sessionContour SessionContour

    init() {
        InitializeSessionPair()
    }

    private func InitializeSessionPair() {
        let serverConfig = SshSessionConfiguration.DefaultWithReconnect
        let clientConfig = SshSessionConfiguration.DefaultWithReconnect
        let reconnectableSessions = List[SshServerSession]()
        this.sessionPair = SessionPair(serverConfig, clientConfig, reconnectableSessions)
        this.serverSession = this.sessionPair.ServerSession
        this.clientSession = this.sessionPair.ClientSession
        this.sessionContour = SessionContour(4)
    }

    func Dispose() {
        this.sessionPair.Dispose()
    }

    @Fact
    async func MeasureChannelBytes() {
        let channels = await OpenClientChannelAsync()
        let data = [][]uint8{[]uint8{1}, []uint8{1, 2, 3}}
        await SendDataBetweenChannelsAsync(data, channels.Client, channels.Server)
        Assert.Equal(int64(4), channels.Client.Metrics.BytesSent)
        Assert.Equal(int64(0), channels.Client.Metrics.BytesReceived)
        Assert.Equal(int64(0), channels.Server.Metrics.BytesSent)
        Assert.Equal(int64(4), channels.Server.Metrics.BytesReceived)
    }

    @Fact
    async func MeasureSessionBytes() {
        let channels = await OpenClientChannelAsync()
        let initialClientBytesSent = this.clientSession.Metrics.BytesSent
        let initialClientBytesReceived = this.clientSession.Metrics.BytesReceived
        let initialServerBytesSent = this.serverSession.Metrics.BytesSent
        let initialServerBytesReceived = this.serverSession.Metrics.BytesReceived
        Assert.NotEqual(int64(0), initialClientBytesSent)
        Assert.NotEqual(int64(0), initialClientBytesReceived)
        Assert.NotEqual(int64(0), initialServerBytesSent)
        Assert.NotEqual(int64(0), initialServerBytesReceived)
        let data = [][]uint8{[]uint8{1}, []uint8{1, 2, 3}}
        await SendDataBetweenChannelsAsync(data, channels.Client, channels.Server)
        Assert.True(this.clientSession.Metrics.BytesSent > initialClientBytesSent)
        Assert.Equal(initialClientBytesReceived, this.clientSession.Metrics.BytesReceived)
        Assert.Equal(initialServerBytesSent, this.serverSession.Metrics.BytesSent)
        Assert.True(this.serverSession.Metrics.BytesReceived > initialServerBytesReceived)
    }

    @Fact
    async func MeasureSessionBytesWithoutMac() {
        using let noSecurityPair = SessionPair(SshSessionConfiguration.NoSecurity, SshSessionConfiguration.NoSecurity)
        await noSecurityPair.ConnectAsync(authenticate: false).WithTimeout(MetricsTests.Timeout)
        let (clientChannel, serverChannel) = await noSecurityPair.OpenChannelAsync().WithTimeout(MetricsTests.Timeout)
        let client = noSecurityPair.ClientSession
        let server = noSecurityPair.ServerSession
        Assert.NotEqual(int64(0), client.Metrics.BytesSent)
        Assert.NotEqual(int64(0), server.Metrics.BytesReceived)
        let initialClientBytesSent = client.Metrics.BytesSent
        let initialServerBytesReceived = server.Metrics.BytesReceived
        let data = [][]uint8{[4096]uint8}
        await SendDataBetweenChannelsAsync(data, clientChannel, serverChannel)
        Assert.True(client.Metrics.BytesSent - initialClientBytesSent >= int64(4096))
        Assert.True(server.Metrics.BytesReceived - initialServerBytesReceived >= int64(4096))
    }

    @Fact
    async func MeasureSessionMessages() {
        let channels = await OpenClientChannelAsync()
        let initialClientMessagesSent = this.clientSession.Metrics.MessagesSent
        let initialClientMessagesReceived = this.clientSession.Metrics.MessagesReceived
        let initialServerMessagesSent = this.serverSession.Metrics.MessagesSent
        let initialServerMessagesReceived = this.serverSession.Metrics.MessagesReceived
        Assert.NotEqual(int64(0), initialClientMessagesSent)
        Assert.NotEqual(int64(0), initialClientMessagesReceived)
        Assert.NotEqual(int64(0), initialServerMessagesSent)
        Assert.NotEqual(int64(0), initialServerMessagesReceived)
        let data = [][]uint8{[]uint8{1}, []uint8{1, 2, 3}}
        await SendDataBetweenChannelsAsync(data, channels.Client, channels.Server)
        Assert.True(this.clientSession.Metrics.MessagesSent > initialClientMessagesSent)
        Assert.Equal(initialClientMessagesReceived, this.clientSession.Metrics.MessagesReceived)
        Assert.Equal(initialServerMessagesSent, this.serverSession.Metrics.MessagesSent)
        Assert.True(this.serverSession.Metrics.MessagesReceived > initialServerMessagesReceived)
    }

    @Fact
    async func MeasureSessionLatency() {
        let channels = await OpenClientChannelAsync()
        let data = [][]uint8{[]uint8{1}}
        await SendDataBetweenChannelsAsync(data, channels.Client, channels.Server)
        await SendDataBetweenChannelsAsync(data, channels.Server, channels.Client)
        let ValidateLatency = func(metrics SessionMetrics) {
            Assert.NotEqual(float32(0.0f), metrics.LatencyMaxMs)
            Assert.NotEqual(float32(0.0f), metrics.LatencyAverageMs)
            Assert.NotEqual(float32(0.0f), metrics.LatencyMinMs)
            Assert.NotEqual(float32(0.0f), metrics.LatencyCurrentMs)
            Assert.True(metrics.LatencyMinMs <= metrics.LatencyAverageMs)
            Assert.True(metrics.LatencyAverageMs <= metrics.LatencyMaxMs)
        }
        ValidateLatency(this.clientSession.Metrics)
        ValidateLatency(this.serverSession.Metrics)
    }

    @Fact
    async func ClosedSessionHasNoLatency() {
        await OpenClientChannelAsync()
        await this.clientSession.CloseAsync(SshDisconnectReason.ByApplication)
        await this.serverSession.CloseAsync(SshDisconnectReason.ByApplication)
        await TestTaskExtensions
            .WaitUntil(
                () -> this.clientSession.Metrics.LatencyCurrentMs == float32(0.0f) &&
                    this.serverSession.Metrics.LatencyCurrentMs == float32(0.0f)
            )
            .WithTimeout(MetricsTests.Timeout)
    }

    @Fact
    async func RecordSessionContour() {
        let clientContour = SessionContour(256)
        let serverContour = SessionContour(256)
        let clientContourTask = clientContour.CollectMetricsAsync(this.clientSession.Metrics)
        let serverContourTask = serverContour.CollectMetricsAsync(this.serverSession.Metrics)
        let ValidateContour = func(contour SessionContour) {
            // Normally the interval should be 1 second, but tests tests need to work
            // on very slow build machines where the interval could grow larger.
            Assert.Contains(
                contour.Interval,
                []TimeSpan{TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(4)}
            )
            Assert.NotEqual(0, contour.IntervalCount)
            Assert.NotEqual(float32(0.0f), contour.LatencyMinMs.Sum())
            Assert.NotEqual(float32(0.0f), contour.LatencyMaxMs.Sum())
            Assert.NotEqual(float32(0.0f), contour.LatencyAverageMs.Sum())
            Assert.NotEqual(int64(0), contour.BytesSent.Sum())
            Assert.NotEqual(int64(0), contour.BytesReceived.Sum())
            for var i = 0; i < contour.IntervalCount; i++ {
                Assert.True(contour.LatencyMinMs[i] <= contour.LatencyAverageMs[i])
                Assert.True(contour.LatencyAverageMs[i] <= contour.LatencyMaxMs[i])
            }
        }
        let channels = await OpenClientChannelAsync()
        await Task.Delay(TimeSpan.FromSeconds(1))
        let data = [][]uint8{[]uint8{1}}
        await SendDataBetweenChannelsAsync(data, channels.Client, channels.Server)
        await SendDataBetweenChannelsAsync(data, channels.Server, channels.Client)
        await Task.Delay(TimeSpan.FromSeconds(1))
        await SendDataBetweenChannelsAsync(data, channels.Client, channels.Server)
        await SendDataBetweenChannelsAsync(data, channels.Server, channels.Client)
        await Task.Delay(TimeSpan.FromSeconds(1))
        await SendDataBetweenChannelsAsync(data, channels.Client, channels.Server)
        await SendDataBetweenChannelsAsync(data, channels.Server, channels.Client)
        await WaitForContourUpdateAsync(clientContour, clientContourTask)
        await WaitForContourUpdateAsync(serverContour, serverContourTask)
        ValidateContour(clientContour)
        ValidateContour(serverContour)
    }

    @Fact
    async func ExpandContourIntervals() {
        let session = SshClientSession(SshSessionConfiguration.Default, TraceSource("MetricsTests"))
        let metrics = session.Metrics
        var updateTask = this.sessionContour.CollectMetricsAsync(metrics)
        Assert.Equal(TimeSpan.FromSeconds(1), this.sessionContour.Interval)
        AddMessageReceived(2_000, 2)
        UpdateLatency(3_000, 16.0f)
        UpdateLatency(3_500, 32.0f)
        AddMessageSent(3_800, 1)
        AddMessageReceived(3_900, 3)
        await WaitForContourUpdateAsync(this.sessionContour, updateTask)
        Assert.Equal(TimeSpan.FromSeconds(1), this.sessionContour.Interval)
        Assert.Equal([]float32{0.0f, 0.0f, 0.0f, 16.0f}, this.sessionContour.LatencyMinMs)
        Assert.Equal([]float32{0.0f, 0.0f, 0.0f, 32.0f}, this.sessionContour.LatencyMaxMs)
        Assert.Equal([]float32{0.0f, 0.0f, 0.0f, 24.0f}, this.sessionContour.LatencyAverageMs)
        Assert.Equal([]int64{0, 0, 0, 1}, this.sessionContour.BytesSent)
        Assert.Equal([]int64{0, 0, 2, 3}, this.sessionContour.BytesReceived)
        updateTask = this.sessionContour.CollectMetricsAsync(metrics)
        AddMessageSent(4_000, 1)
        UpdateLatency(4_500, 32.0f)
        UpdateLatency(4_600, 16.0f)
        await WaitForContourUpdateAsync(this.sessionContour, updateTask)
        Assert.Equal(TimeSpan.FromSeconds(2), this.sessionContour.Interval)
        Assert.Equal([]float32{0.0f, 16.0f, 16.0f}, this.sessionContour.LatencyMinMs)
        Assert.Equal([]float32{0.0f, 32.0f, 32.0f}, this.sessionContour.LatencyMaxMs)
        Assert.Equal([]float32{0.0f, 24.0f, 24.0f}, this.sessionContour.LatencyAverageMs)
        Assert.Equal([]int64{0, 1, 1}, this.sessionContour.BytesSent)
        Assert.Equal([]int64{0, 5, 0}, this.sessionContour.BytesReceived)
        updateTask = this.sessionContour.CollectMetricsAsync(metrics)
        AddMessageSent(8_000, 1)
        UpdateLatency(8_100, 32.0f)
        AddMessageSent(12_000, 2)
        UpdateLatency(12_500, 64.0f)
        await WaitForContourUpdateAsync(this.sessionContour, updateTask)
        Assert.Equal(TimeSpan.FromSeconds(4), this.sessionContour.Interval)
        Assert.Equal([]float32{16.0f, 16.0f, 32.0f, 64.0f}, this.sessionContour.LatencyMinMs)
        Assert.Equal([]float32{32.0f, 32.0f, 32.0f, 64.0f}, this.sessionContour.LatencyMaxMs)
        Assert.Equal([]float32{24.0f, 24.0f, 32.0f, 64.0f}, this.sessionContour.LatencyAverageMs)
        Assert.Equal([]int64{1, 1, 1, 2}, this.sessionContour.BytesSent)
        Assert.Equal([]int64{5, 0, 0, 0}, this.sessionContour.BytesReceived)
        updateTask = this.sessionContour.CollectMetricsAsync(metrics)
        AddMessageSent(16_000, 10)
        await WaitForContourUpdateAsync(this.sessionContour, updateTask)
        Assert.Equal(TimeSpan.FromSeconds(8), this.sessionContour.Interval)
        Assert.Equal([]float32{16.0f, 32.0f, 0.0f}, this.sessionContour.LatencyMinMs)
        Assert.Equal([]float32{32.0f, 64.0f, 0.0f}, this.sessionContour.LatencyMaxMs)
        Assert.Equal([]float32{24.0f, 48.0f, 0.0f}, this.sessionContour.LatencyAverageMs)
        Assert.Equal([]int64{2, 3, 10}, this.sessionContour.BytesSent)
        Assert.Equal([]int64{5, 0, 0}, this.sessionContour.BytesReceived)
    }

    @Fact
    async func ExportImportContour() {
        let session = SshClientSession(SshSessionConfiguration.Default, TraceSource("MetricsTests"))
        let metrics = session.Metrics
        let updateTask = this.sessionContour.CollectMetricsAsync(metrics)
        AddMessageReceived(0, 2000)
        UpdateLatency(2_000, 16.0f)
        UpdateLatency(3_000, 32.0f)
        AddMessageSent(3_600, 1000)
        AddMessageReceived(3_800, 3000)
        AddMessageSent(4_000, 1)
        UpdateLatency(5_000, 32.0f)
        UpdateLatency(5_200, 16.0f)
        await WaitForContourUpdateAsync(this.sessionContour, updateTask)
        Assert.Equal(TimeSpan.FromSeconds(2), this.sessionContour.Interval)
        let result = this.sessionContour.Export()
        let resultBytes = Convert.FromBase64String(result)
        Assert.Equal(
            string.Join(
                " ",
                []uint8{
                    1,
                    5,
                    1,
                    0,
                    0,
                    0,
                    2,
                    4,
                    1,
                    2,
                    3,
                    11,
                    12,
                    0,
                    0,
                    0,
                    0,
                    125,
                    16,
                    32,
                    24,
                    250,
                    188,
                    16,
                    32,
                    24,
                    0,
                    0
                }
            ),
            string.Join(" ", resultBytes)
        )
        let sessionContour2 = SessionContour.Import(result)
        Assert.Equal(3, sessionContour2.IntervalCount)
        Assert.Equal(TimeSpan.FromSeconds(2), sessionContour2.Interval)
        let result2 = sessionContour2.Export()
        let result2Bytes = Convert.FromBase64String(result2)
        Assert.Equal(string.Join(" ", resultBytes), string.Join(" ", result2Bytes))
    }

    private func AddMessageSent(time int64, size int32) {
        SessionContourOnMessageSentMethod!!.Invoke(this.sessionContour, []object? {nil, (time, size)})
    }

    private func AddMessageReceived(time int64, size int32) {
        SessionContourOnMessageReceivedMethod!!.Invoke(this.sessionContour, []object? {nil, (time, size)})
    }

    private func UpdateLatency(time int64, latency float32) {
        SessionContourOnLatencyUpdatedMethod!!.Invoke(this.sessionContour, []object? {nil, (time, latency)})
    }

    private async func WaitForContourUpdateAsync(sessionContour SessionContour, t Task) {
        SessionContourSessionClosedMethod!!.Invoke(sessionContour, []object? {nil, EventArgs.Empty})
        await t.WithTimeout(MetricsTests.Timeout)
    }

    private async func OpenClientChannelAsync() MetricsTests.Channels {
        await this.sessionPair.ConnectAsync().WithTimeout(MetricsTests.Timeout)
        let serverChannelTask = this.serverSession.AcceptChannelAsync()
        let clientChannel = await this.clientSession.OpenChannelAsync().WithTimeout(MetricsTests.Timeout)
        let serverChannel = await serverChannelTask.WithTimeout(MetricsTests.Timeout)
        return MetricsTests.Channels{Client: clientChannel, Server: serverChannel}
    }

    @DebuggerStepThrough
    private class Channels {
        prop Client SshChannel
        prop Server SshChannel
    }

    shared {
        private let Timeout TimeSpan = TimeSpan.FromSeconds(10)
        private let PrivateInstanceBinding BindingFlags = BindingFlags.NonPublic | BindingFlags.Instance
        private let SessionContourOnMessageSentMethod MethodInfo? = typeof(SessionContour).GetMethod(
            "OnMessageSent",
            PrivateInstanceBinding
        )
        private let SessionContourOnMessageReceivedMethod MethodInfo? = typeof(SessionContour).GetMethod(
            "OnMessageReceived",
            PrivateInstanceBinding
        )
        private let SessionContourOnLatencyUpdatedMethod MethodInfo? = typeof(SessionContour).GetMethod(
            "OnLatencyUpdated",
            PrivateInstanceBinding
        )
        private let SessionContourSessionClosedMethod MethodInfo? = typeof(SessionContour).GetMethod(
            "OnSessionClosed",
            PrivateInstanceBinding
        )

        private async func SendDataBetweenChannelsAsync(data [][]uint8, channelA SshChannel, channelB SshChannel) {
            var receivingStream MemoryStream? = nil
            var receivedCompletion TaskCompletionSource[[]uint8]? = nil
            var expectedDataLength = 0
            let dataReceivedHandler EventHandler[GeeSsh.Buffer] = (sender object?, bytes GeeSsh.Buffer) -> {
                var bytes = bytes
                receivingStream!!.Write(bytes.Array, bytes.Offset, bytes.Count)
                if receivingStream!!.Length >= int64(expectedDataLength) {
                    receivedCompletion!!.SetResult(receivingStream!!.ToArray())
                }
                channelB.AdjustWindow(uint32(bytes.Count))
            }
            channelB.DataReceived += dataReceivedHandler
            for var i = 0; i < data.Length; i++ {
                receivingStream = MemoryStream()
                receivedCompletion = TaskCompletionSource[[]uint8]()
                expectedDataLength = data[i].Length
                await channelA.SendAsync(data[i], CancellationToken.None)
                let receivedData = await receivedCompletion.Task.WithTimeout(
                    TimeSpan.FromMilliseconds(float64(4.0) * MetricsTests.Timeout.TotalMilliseconds)
                )
                Assert.Equal(data[i], receivedData)
            }
            channelB.DataReceived -= dataReceivedHandler
        }
    }
}
