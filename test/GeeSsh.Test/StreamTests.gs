package GeeSsh.Test

import GeeSsh
import GeeSsh.Events
import System
import System.Threading
import System.Threading.Tasks
import Xunit

open class StreamTests : IDisposable {
    private let sessionPair SessionPair
    private var serverChannel SshChannel
    private var clientChannel SshChannel

    init() {
        this.sessionPair = SessionPair()
    }

    func Dispose() {
        this.sessionPair.Dispose()
    }

    private async func OpenChannelAsync() {
        await this.sessionPair.ConnectAsync()
        let serverChannelTask = this.sessionPair.ServerSession.AcceptChannelAsync()
        this.clientChannel = await this.sessionPair.ClientSession.OpenChannelAsync()
        this.serverChannel = await serverChannelTask
    }

    @Fact
    async func CloseStreamClosesChannel() {
        await OpenChannelAsync()
        let clientStream = SshStream(this.clientChannel)
        let closeCompletion = TaskCompletionSource[bool]()
        this.serverChannel.Closed += (sender object?, e SshChannelClosedEventArgs) -> {
            closeCompletion.SetResult(true)
        }
        clientStream.Close()
        await closeCompletion.Task.WithTimeout(StreamTests.Timeout)
    }

    @Fact
    async func ClosedStreamCannotReadOrWrite() {
        await OpenChannelAsync()
        let clientStream = SshStream(this.clientChannel)
        Assert.True(clientStream.CanRead)
        Assert.True(clientStream.CanWrite)
        clientStream.Close()
        Assert.False(clientStream.CanRead)
        Assert.False(clientStream.CanWrite)
    }

    @Theory
    @MemberData("GetTestChannelData", MemberType = typeof(ChannelTests))
    async func StreamData(data [][]uint8) {
        await OpenChannelAsync()
        let clientStream = SshStream(this.clientChannel)
        let serverStream = SshStream(this.serverChannel)
        for var i = 0; i < data.Length; i++ {
            await clientStream.WriteAsync(data[i], 0, data[i].Length)
            let buffer = [data[i].Length]uint8
            await serverStream.ReadExactlyAsync(buffer, 0, buffer.Length)
            Assert.Equal(data[i], buffer)
        }
    }

    @Fact
    async func ZeroLengthWriteIsNoOp() {
        await OpenChannelAsync()
        let clientStream = SshStream(this.clientChannel)
        let serverStream = SshStream(this.serverChannel)
        clientStream.Write([0]uint8, 0, 0)
        clientStream.Write(ReadOnlySpan[uint8]([0]uint8))
        await clientStream.WriteAsync([0]uint8, 0, 0)
        await clientStream.WriteAsync(ReadOnlyMemory[uint8]([0]uint8))
        Assert.Throws[ArgumentOutOfRangeException](() -> clientStream.Write([1]uint8, 2, 0))
        await Assert.ThrowsAsync[ArgumentOutOfRangeException](() -> clientStream.WriteAsync([1]uint8, 2, 0))
        let data = [3]uint8{1, 2, 3}
        await clientStream.WriteAsync(data, 0, data.Length)
        let buffer = [data.Length]uint8
        await serverStream.ReadExactlyAsync(buffer, 0, buffer.Length).AsTask().WithTimeout(StreamTests.Timeout)
        Assert.Equal(data, buffer)
    }

    @Fact
    async func EofIsStickyOnRead() {
        await OpenChannelAsync()
        let clientStream = SshStream(this.clientChannel)
        let serverStream = SshStream(this.serverChannel)
        let data = [3]uint8{1, 2, 3}
        await clientStream.WriteAsync(data, 0, data.Length)
        await this.clientChannel.SendAsync(GeeSsh.Buffer.Empty, CancellationToken.None)
        let buffer = [data.Length]uint8
        await serverStream.ReadExactlyAsync(buffer, 0, buffer.Length).AsTask().WithTimeout(StreamTests.Timeout)
        Assert.Equal(data, buffer)
        for var i = 0; i < 3; i++ {
            Assert.Equal(0, await serverStream.ReadAsync(buffer, 0, buffer.Length).WithTimeout(StreamTests.Timeout))
        }
        Assert.Equal(
            0,
            await Task.Run[int32](() -> serverStream.Read(buffer, 0, buffer.Length)).WithTimeout(StreamTests.Timeout)
        )
    }

    shared {
        private let Timeout TimeSpan = TimeSpan.FromSeconds(20)
    }
}
