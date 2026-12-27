package Microsoft.DevTunnels.Ssh.Test

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Events
import System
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
    async func StreamData(data[][]uint8) {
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

    shared {
        private let Timeout TimeSpan = TimeSpan.FromSeconds(20)
    }
}
