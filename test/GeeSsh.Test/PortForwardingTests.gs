package GeeSsh.Test

import System
import System.Diagnostics
import System.IO
import System.Linq
import System.Net
import System.Net.Sockets
import System.Threading
import System.Threading.Tasks
import GeeSsh.Messages
import GeeSsh.Tcp
import GeeSsh.Tcp.Events
import Xunit
import Xunit.Abstractions
import GeeSsh
import GeeSsh.Events
import System.IO.Compression

open class PortForwardingTests : IDisposable {
    private let sessionPair SessionPair

    private let testPorts Lazy[(int32, int32)] = Lazy[(int32, int32)](
        func ()(int32, int32) {
            let port1 = PortForwardingTests.GetAvailableTestPort(0)
            let port2 = PortForwardingTests.GetAvailableTestPort(port1)
            return (port1, port2)
        }
    )

    private prop TestPort1 int32 -> this.testPorts.Value.Item1
    private prop TestPort2 int32 -> this.testPorts.Value.Item2

    private let testOutput ITestOutputHelper

    init(testOutput ITestOutputHelper) {
        this.testOutput = testOutput
        this.sessionPair = CreateSessionPair()
    }

    private func CreateSessionPair(withPortForwardingServer bool = true) SessionPair {
        let clientConfig = SshSessionConfiguration()
        clientConfig.AddService(typeof(PortForwardingService))
        let serverConfig = SshSessionConfiguration()
        if withPortForwardingServer {
            serverConfig.AddService(typeof(PortForwardingService))
        }
        return SessionPair(this.testOutput, serverConfig, clientConfig)
    }

    func Dispose() {
        this.sessionPair.Dispose()
    }

    @Theory
    @InlineData(true, true)
    @InlineData(true, false)
    @InlineData(false, false)
    async func ForwardFromRemotePortRequest(isRegistered bool, isAuthorized bool) {
        await this.sessionPair.ConnectAsync()
        var requestMessage SessionRequestMessage? = nil
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            requestMessage = e.Request
            e.IsAuthorized = isAuthorized
            return
        }
        if !isRegistered {
            this
                .sessionPair
                .ServerSession
                .Config
                .Services
                .Remove(this.sessionPair.ServerSession.Config.Services.Keys.Single((t Type) -> t.Name.Contains("Port")))
        }
        let forwarder RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
        Assert.Equal("tcpip-forward", requestMessage!!.RequestType)
        Assert.IsType(
            if isRegistered {
                typeof(PortForwardRequestMessage)
            } else {
                typeof(SessionRequestMessage)
            },
            requestMessage
        )
        if isRegistered {
            Assert.Equal(uint32(TestPort1), (cast[PortForwardRequestMessage](requestMessage)).Port)
        }
        Assert.Equal(isRegistered && isAuthorized, forwarder != nil)
        if isRegistered && isAuthorized {
            Assert.Equal(IPAddress.Loopback, forwarder!!.RemoteIPAddress)
            Assert.Equal(TestPort1, forwarder!!.RemotePort)
            Assert.Equal(IPAddress.Loopback.ToString(), forwarder!!.LocalHost)
            Assert.Equal(TestPort1, forwarder!!.LocalPort)
        }
    }

    @Fact
    func RemoteForwarderDisposesTcpClientWhenConnectionIsUnusable() {
        let method = typeof(RemotePortForwarder).GetMethod(
            "CreateStreamForwarder",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static
        )
        Assert.NotNull(method)
        // A TCP client that isn't connected stands in for a connection closed right after opening.
        let tcpClient = TcpClient()
        let ex = Assert.Throws[System.Reflection.TargetInvocationException](
            () -> method!!.Invoke(nil, []object? {tcpClient, MemoryStream(), TraceSource("test")})
        )
        Assert.IsType[InvalidOperationException](ex.InnerException)
        Assert.Throws[ObjectDisposedException](() -> tcpClient.GetStream())
    }

    @Fact
    async func ForwardFromRemotePortWithListenerFactory() {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = true
            return
        }
        let pfs = this.sessionPair.ServerSession.ActivateService[PortForwardingService]()
        pfs.TcpListenerFactory = TestTcpListenerFactory(TestPort2)
        let forwarder RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
        Assert.NotNull(forwarder)
        Assert.Equal(IPAddress.Loopback, forwarder!!.RemoteIPAddress)
        // The client does not know (or need to know) that the remote side chose a different port.
        Assert.Equal(TestPort1, forwarder!!.RemotePort)
        Assert.Equal(IPAddress.Loopback.ToString(), forwarder!!.LocalHost)
        Assert.Equal(TestPort1, forwarder!!.LocalPort)
        let localServer = TcpListener(IPAddress.Loopback, TestPort1)
        localServer.Start()
        try {
            let acceptTask = localServer.AcceptTcpClientAsync()
            let remoteClient = TcpClient()
            await remoteClient.ConnectAsync(IPAddress.Loopback, TestPort2)
            let remoteStream = remoteClient.GetStream()
            let localClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let localStream = localClient.GetStream()
        } finally {
            localServer.Stop()
        }
    }

    private class TestTcpListenerFactory : ITcpListenerFactory {
        private var localPortOverride int32
        private let autoIncrement bool

        init(localPortOverride int32, autoIncrement bool = false) {
            this.localPortOverride = localPortOverride
            this.autoIncrement = autoIncrement
        }

        func CreateTcpListenerAsync(
            remotePort int32?,
            localIPAddress IPAddress,
            localPort int32,
            canChangeLocalPort bool,
            trace TraceSource,
            cancellation CancellationToken
        ) Task[TcpListener] {
            let listener = TcpListener(localIPAddress, this.localPortOverride)
            listener.Start()
            if this.autoIncrement {
                this.localPortOverride++
            }
            return Task.FromResult(listener)
        }
    }

    @Fact
    async func ForwardFromRemotePortAutoChoose() {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = true
            return
        }
        let forwarder RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, 0, IPAddress.Loopback.ToString(), TestPort1)
        Assert.NotNull(forwarder)
        Assert.Equal(IPAddress.Loopback, forwarder!!.RemoteIPAddress)
        Assert.NotEqual(0, forwarder!!.RemotePort)
        Assert.Equal(IPAddress.Loopback.ToString(), forwarder!!.LocalHost)
        Assert.Equal(TestPort1, forwarder!!.LocalPort)
    }

    @Fact
    async func ForwardFromRemotePortInUse() {
        let tcpListener = TcpListener(IPAddress.Loopback, TestPort1)
        tcpListener.Start()
        try {
            await this.sessionPair.ConnectAsync()
            this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
                e.IsAuthorized = true
                return
            }
            let forwarder RemotePortForwarder? = await this
                .sessionPair
                .ClientSession
                .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
            Assert.Null(forwarder)
        } finally {
            tcpListener.Stop()
        }
    }

    @Theory
    @InlineData("0.0.0.0", "127.0.0.1", "localhost", "127.0.0.1")
    @InlineData("127.0.0.1", "127.0.0.1", "127.0.0.1", "127.0.0.1")
    @InlineData("127.0.0.1", "127.0.0.1", "localhost", "127.0.0.1")
    @InlineData("127.0.0.1", "127.0.0.1", "localhost", "::1")
    @InlineData("0.0.0.0", "::1", "::1", "::1")
    @InlineData("127.0.0.1", "::1", "::1", "::1")
    @InlineData("127.0.0.1", "::1", "localhost", "::1")
    @InlineData("::", "::1", "::1", "::1")
    @InlineData("::1", "::1", "::1", "::1")
    async func ForwardFromRemotePortReadWrite(
        remoteServerIPAddress string,
        remoteClientIPAddress string,
        localForwardHost string,
        localServerIPAddress string
    ) {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        let forwarder RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Parse(remoteServerIPAddress), TestPort1, localForwardHost, TestPort2)
        Assert.NotNull(forwarder)
        let localServer = TcpListener(IPAddress.Parse(localServerIPAddress), TestPort2)
        if localServer.Server.AddressFamily == AddressFamily.InterNetworkV6 {
            localServer.Server.DualMode = false
        }
        localServer.Start()
        try {
            let acceptTask = localServer.AcceptTcpClientAsync()
            let remoteClient = TcpClient()
            await remoteClient.ConnectAsync(IPAddress.Parse(remoteClientIPAddress), TestPort1)
            let remoteStream = remoteClient.GetStream()
            let localClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let localStream = localClient.GetStream()
            await Task.WhenAll(
                WriteAndReadAsync(localStream, remoteStream, 100),
                WriteAndReadAsync(remoteStream, localStream, 100)
            )
        } finally {
            localServer.Stop()
        }
    }

    @Fact
    async func ForwardFromRemotePortAcceptsConnectionBeforePortIsPublished() {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        let serverPfs = this.sessionPair.ServerSession.ActivateService[PortForwardingService]()
        let listenerFactory = EarlyConnectTcpListenerFactory(this.sessionPair.ServerStream)
        serverPfs.TcpListenerFactory = listenerFactory
        let localServer = TcpListener(IPAddress.Loopback, TestPort2)
        localServer.Start()
        try {
            let acceptTask = localServer.AcceptTcpClientAsync()
            let forwarder = await this
                .sessionPair
                .ClientSession
                .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
                .WithTimeout(PortForwardingTests.Timeout)
            Assert.NotNull(forwarder)
            // The connection made before the port was published must still be forwarded.
            let localClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            await WriteAndReadAsync(localClient.GetStream(), listenerFactory.EarlyClient!!.GetStream(), 100)
            localClient.Dispose()
            listenerFactory.EarlyClient!!.Dispose()
        } finally {
            localServer.Stop()
        }
    }

    // Connects a client as soon as the forwarding listener starts, and delays the server's outgoing
    // messages, so the connection is accepted before the forwarded port is published.
    private class EarlyConnectTcpListenerFactory : ITcpListenerFactory {
        private let serverStream MockNetworkStream

        init(serverStream MockNetworkStream) {
            this.serverStream = serverStream
        }

        prop EarlyClient TcpClient? {
            get;
            private set;
        }

        async func CreateTcpListenerAsync(
            remotePort int32?,
            localIPAddress IPAddress,
            localPort int32,
            canChangeLocalPort bool,
            trace TraceSource,
            cancellation CancellationToken
        ) TcpListener {
            let listener = TcpListener(localIPAddress, localPort)
            listener.Start()
            if this.EarlyClient == nil {
                let client = TcpClient(localIPAddress.AddressFamily)
                await client.ConnectAsync(localIPAddress, (cast[IPEndPoint](listener.LocalEndpoint)).Port)
                this.EarlyClient = client
                this.serverStream.MockLatency = 500
            }
            return listener
        }
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func ForwardFromRemotePortClose(remoteClose bool) {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        var forwardingChannel SshChannel? = nil
        this.sessionPair.ClientSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            if e.Request is PortForwardChannelOpenMessage {
                forwardingChannel = e.Channel
            }
        }
        let forwarder RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
        Assert.NotNull(forwarder)
        Assert.Null(forwardingChannel)
        let localServer = TcpListener(IPAddress.Loopback, TestPort2)
        localServer.Start()
        try {
            let acceptTask = localServer.AcceptTcpClientAsync()
            let remoteClient = TcpClient()
            await remoteClient.ConnectAsync(IPAddress.Loopback, TestPort1)
            let remoteStream = remoteClient.GetStream()
            let localClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let localStream = localClient.GetStream()
            Assert.NotNull(forwardingChannel)
            (
                if remoteClose {
                    remoteStream
                } else {
                    localStream
                }
            )
                .Close()
            let readBuffer = [1]uint8
            let count = await (
                if remoteClose {
                    localStream
                } else {
                    remoteStream
                }
            )
                .ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(PortForwardingTests.Timeout)
            Assert.Equal(0, count)
            // The channel will be closed asynchronously.
            await TestTaskExtensions.WaitUntil(() -> forwardingChannel!!.IsClosed).WithTimeout(
                PortForwardingTests.Timeout
            )
        } finally {
            localServer.Stop()
        }
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func ForwardFromRemotePortError(remoteError bool) {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        var clientForwardingChannel SshChannel? = nil
        var serverForwardingChannel SshChannel? = nil
        this.sessionPair.ClientSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            clientForwardingChannel = e.Channel
            return
        }
        this.sessionPair.ServerSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            serverForwardingChannel = e.Channel
            return
        }
        let forwarder RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
        Assert.NotNull(forwarder)
        let localServer = TcpListener(IPAddress.Loopback, TestPort2)
        localServer.Start()
        try {
            let acceptTask = localServer.AcceptTcpClientAsync()
            let remoteClient = TcpClient()
            await remoteClient.ConnectAsync(IPAddress.Loopback, TestPort1)
            let remoteStream = remoteClient.GetStream()
            let localClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let localStream = localClient.GetStream()
            await TestTaskExtensions.WaitUntil(
                () -> {
                    return clientForwardingChannel != nil && serverForwardingChannel != nil
                }
            )
                .WithTimeout(PortForwardingTests.Timeout)
            await (
                if remoteError {
                    serverForwardingChannel
                } else {
                    clientForwardingChannel
                }
            )!!.CloseAsync("SIGABRT", "Test error.")
            await AssertSocketStreamClosedAsync(
                if remoteError {
                    localStream
                } else {
                    remoteStream
                }
            )
        } finally {
            localServer.Stop()
        }
    }

    @Fact
    async func ForwardFromRemotePortConnectFailedDisposesTransformedStream() {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        let clientPfs = this.sessionPair.ClientSession.ActivateService[PortForwardingService]()
        let transformedStream = DisposeTrackingStream()
        clientPfs.ForwardedPortConnecting += (_ object?, e ForwardedPortConnectingEventArgs) -> {
            e.TransformTask = Task.FromResult[Stream?](transformedStream)
            return
        }
        let forwarder RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1, "127.0.0.1", TestPort2)
        Assert.NotNull(forwarder)
        // Nothing is listening on the local port, so connecting to it fails.
        let remoteClient = TcpClient()
        await remoteClient.ConnectAsync(IPAddress.Loopback, TestPort1)
        let remoteStream = remoteClient.GetStream()
        await AssertSocketStreamClosedAsync(remoteStream)
        Assert.True(await transformedStream.DisposedTask.WithTimeout(PortForwardingTests.Timeout))
    }

    private class DisposeTrackingStream : MemoryStream {
        private let disposedCompletion TaskCompletionSource[bool] = TaskCompletionSource[bool]()

        prop DisposedTask Task[bool] -> this.disposedCompletion.Task

        protected open override func Dispose(disposing bool) {
            this.disposedCompletion.TrySetResult(disposing)
            base.Dispose(disposing)
        }
    }

    @Fact
    async func ForwardFromRemotePortCancel() {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        let forwarder RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
        Assert.NotNull(forwarder)
        forwarder!!.Dispose()
        // Wait until a connection failure indicates forwarding was successfully cancelled.
        await TestTaskExtensions.WaitUntil(
            async () -> {
                let remoteClient = TcpClient()
                try {
                    await remoteClient.ConnectAsync(IPAddress.Loopback, TestPort1)
                } catch (SocketException) {
                    return true
                }
                remoteClient.Close()
                return false
            }
        )
            .WithTimeout(PortForwardingTests.Timeout)
        // Forward the same port again after the previous forwarding was cancelled.
        let forwarder2 RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
        Assert.NotNull(forwarder2)
        let remoteClient2 = TcpClient()
        await remoteClient2.ConnectAsync(IPAddress.Loopback, TestPort1)
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func ForwardFromRemotePortEndSession(remoteEnd bool) {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        var clientForwardingChannel SshChannel? = nil
        var serverForwardingChannel SshChannel? = nil
        this.sessionPair.ClientSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            clientForwardingChannel = e.Channel
            return
        }
        this.sessionPair.ServerSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            serverForwardingChannel = e.Channel
            return
        }
        let forwarder RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
        Assert.NotNull(forwarder)
        let localServer = TcpListener(IPAddress.Loopback, TestPort2)
        localServer.Start()
        try {
            let acceptTask = localServer.AcceptTcpClientAsync()
            let remoteClient = TcpClient()
            await remoteClient.ConnectAsync(IPAddress.Loopback, TestPort1)
            let remoteStream = remoteClient.GetStream()
            let localClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let localStream = localClient.GetStream()
            await TestTaskExtensions
                .WaitUntil(
                () -> {
                    return clientForwardingChannel != nil && serverForwardingChannel != nil
                }
            )
                .WithTimeout(PortForwardingTests.Timeout)
            (
                if remoteEnd {
                    cast[SshSession](this.sessionPair.ServerSession)
                } else {
                    cast[SshSession](this.sessionPair.ClientSession)
                }
            )
                .Dispose()
            await AssertSocketStreamClosedAsync(
                if remoteEnd {
                    localStream
                } else {
                    remoteStream
                }
            )
            // The channel will be closed asynchronously.
            await TestTaskExtensions.WaitUntil(() -> clientForwardingChannel!!.IsClosed).WithTimeout(
                PortForwardingTests.Timeout
            )
        } finally {
            localServer.Stop()
        }
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func ForwardFromRemotePortRace(acceptLocalConnections bool) {
        await this.sessionPair.ConnectAsync()
        let clientSession = this.sessionPair.ClientSession
        let serverSession = this.sessionPair.ServerSession
        clientSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = true
        }
        clientSession.ActivateService[PortForwardingService]()
            .AcceptLocalConnectionsForForwardedPorts = acceptLocalConnections
        let forwarder1Task = serverSession.ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
        let forwarder2Task = serverSession.ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
        await Task.WhenAll(forwarder1Task, forwarder2Task).WithTimeout(PortForwardingTests.Timeout)
        // The same port was forwarded twice concurrently.
        // Only one forwarder should have been returned.
        Assert.Equal(
            1,
            (
                if await forwarder1Task != nil {
                    1
                } else {
                    0
                }
            ) +
                (
                if await forwarder2Task != nil {
                    1
                } else {
                    0
                }
            )
        )
    }

    @Fact
    async func ForwardToRemotePortRequest() {
        await this.sessionPair.ConnectAsync()
        let forwarder = await this.sessionPair.ClientSession.ForwardToRemotePortAsync(IPAddress.Loopback, TestPort1)
        Assert.NotNull(forwarder)
        Assert.Equal(IPAddress.Loopback, forwarder.LocalIPAddress)
        Assert.Equal(TestPort1, forwarder.LocalPort)
        Assert.Equal(IPAddress.Loopback.ToString(), forwarder.RemoteHost)
        Assert.Equal(TestPort1, forwarder.RemotePort)
    }

    @Fact
    async func ForwardToRemotePortAutoChoose() {
        await this.sessionPair.ConnectAsync()
        let forwarder = await this
            .sessionPair
            .ClientSession
            .ForwardToRemotePortAsync(IPAddress.Loopback, 0, IPAddress.Loopback.ToString(), TestPort1)
        Assert.NotNull(forwarder)
        Assert.Equal(IPAddress.Loopback, forwarder.LocalIPAddress)
        Assert.NotEqual(0, forwarder.LocalPort)
        Assert.Equal(IPAddress.Loopback.ToString(), forwarder.RemoteHost)
        Assert.Equal(TestPort1, forwarder.RemotePort)
    }

    @Fact
    async func ForwardToRemotePortInUse() {
        await this.sessionPair.ConnectAsync()
        let tcpListener = TcpListener(IPAddress.Loopback, TestPort1)
        tcpListener.Start()
        try {
            await this.sessionPair.ConnectAsync()
            let sockex = await Assert.ThrowsAsync[SocketException](
                async () -> {
                    await this.sessionPair.ClientSession.ForwardToRemotePortAsync(IPAddress.Loopback, TestPort1)
                    return
                }
            )
            Assert.True(
                sockex.SocketErrorCode == SocketError.AccessDenied ||
                    sockex.SocketErrorCode == SocketError.AddressAlreadyInUse
            )
        } finally {
            tcpListener.Stop()
        }
    }

    @Fact
    async func ForwardToRemotePortUnauthorized() {
        await this.sessionPair.ConnectAsync()
        let forwarder = await this.sessionPair.ClientSession.ForwardToRemotePortAsync(IPAddress.Loopback, TestPort1)
        Assert.NotNull(forwarder)
        var forwardingChannel SshChannel? = nil
        this.sessionPair.ServerSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            if e.Request is PortForwardChannelOpenMessage {
                forwardingChannel = e.Channel
                e.FailureReason = SshChannelOpenFailureReason.ConnectFailed
            }
        }
        let localClient = TcpClient()
        await localClient.ConnectAsync(IPAddress.Loopback, TestPort1)
        let localStream = localClient.GetStream()
        await TestTaskExtensions.WaitUntil(() -> forwardingChannel != nil)
        let ioex = await Assert.ThrowsAsync[IOException](
            async () -> {
                let buffer = [1]uint8
                let _ = await localStream.ReadAsync(buffer, 0, buffer.Length)
            }
        )
        Assert.IsType[SocketException](ioex.InnerException)
        // The channel will be closed asynchronously.
        await TestTaskExtensions.WaitUntil(() -> forwardingChannel!!.IsClosed).WithTimeout(PortForwardingTests.Timeout)
    }

    @Theory
    @InlineData("0.0.0.0", "127.0.0.1", "localhost", "127.0.0.1")
    @InlineData("127.0.0.1", "127.0.0.1", "127.0.0.1", "127.0.0.1")
    @InlineData("127.0.0.1", "127.0.0.1", "localhost", "127.0.0.1")
    @InlineData("127.0.0.1", "127.0.0.1", "localhost", "::1")
    @InlineData("0.0.0.0", "::1", "::1", "::1")
    @InlineData("127.0.0.1", "::1", "::1", "::1")
    @InlineData("127.0.0.1", "::1", "localhost", "::1")
    @InlineData("::", "::1", "::1", "::1")
    @InlineData("::1", "::1", "::1", "::1")
    async func ForwardToRemotePortReadWrite(
        localServerIPAddress string,
        localClientIPAddress string,
        remoteForwardHost string,
        remoteServerIPAddress string
    ) {
        await this.sessionPair.ConnectAsync()
        let forwarder = await this
            .sessionPair
            .ClientSession
            .ForwardToRemotePortAsync(IPAddress.Parse(localServerIPAddress), TestPort1, remoteForwardHost, TestPort2)
        Assert.NotNull(forwarder)
        var forwardingChannel SshChannel? = nil
        this.sessionPair.ServerSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            if e.Request is PortForwardChannelOpenMessage {
                forwardingChannel = e.Channel
            }
        }
        let remoteServer = TcpListener(IPAddress.Parse(remoteServerIPAddress), TestPort2)
        if remoteServer.Server.AddressFamily == AddressFamily.InterNetworkV6 {
            remoteServer.Server.DualMode = false
        }
        remoteServer.Start()
        try {
            let acceptTask = remoteServer.AcceptTcpClientAsync()
            let localClient = TcpClient()
            await localClient.ConnectAsync(IPAddress.Parse(localClientIPAddress), TestPort1)
            let localStream = localClient.GetStream()
            let remoteClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let remoteStream = remoteClient.GetStream()
            Assert.NotNull(forwardingChannel)
            await Task.WhenAll(
                WriteAndReadAsync(localStream, remoteStream, 100),
                WriteAndReadAsync(remoteStream, localStream, 100)
            )
        } finally {
            remoteServer.Stop()
        }
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func ForwardToRemotePortClose(remoteClose bool) {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        var forwardingChannel SshChannel? = nil
        this.sessionPair.ServerSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            forwardingChannel = e.Channel
            return
        }
        let forwarder = await this
            .sessionPair
            .ClientSession
            .ForwardToRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
        Assert.NotNull(forwarder)
        Assert.Null(forwardingChannel)
        let remoteServer = TcpListener(IPAddress.Loopback, TestPort2)
        remoteServer.Start()
        try {
            let acceptTask = remoteServer.AcceptTcpClientAsync()
            let localClient = TcpClient()
            await localClient.ConnectAsync(IPAddress.Loopback, TestPort1)
            let localStream = localClient.GetStream()
            let remoteClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let remoteStream = remoteClient.GetStream()
            Assert.NotNull(forwardingChannel)
            (
                if remoteClose {
                    remoteStream
                } else {
                    localStream
                }
            )
                .Close()
            let readBuffer = [1]uint8
            let count = await (
                if remoteClose {
                    localStream
                } else {
                    remoteStream
                }
            )
                .ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(PortForwardingTests.Timeout)
            Assert.Equal(0, count)
            // The channel will be closed asynchronously.
            await TestTaskExtensions.WaitUntil(() -> forwardingChannel!!.IsClosed).WithTimeout(
                PortForwardingTests.Timeout
            )
        } finally {
            remoteServer.Stop()
        }
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func ForwardToRemotePortError(remoteError bool) {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        var clientForwardingChannel SshChannel? = nil
        var serverForwardingChannel SshChannel? = nil
        this.sessionPair.ClientSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            clientForwardingChannel = e.Channel
            return
        }
        this.sessionPair.ServerSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            serverForwardingChannel = e.Channel
            return
        }
        let forwarder = await this
            .sessionPair
            .ClientSession
            .ForwardToRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
        Assert.NotNull(forwarder)
        let remoteServer = TcpListener(IPAddress.Loopback, TestPort2)
        remoteServer.Start()
        try {
            let acceptTask = remoteServer.AcceptTcpClientAsync()
            let localClient = TcpClient()
            await localClient.ConnectAsync(IPAddress.Loopback, TestPort1)
            let localStream = localClient.GetStream()
            let remoteClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let remoteStream = remoteClient.GetStream()
            await TestTaskExtensions.WaitUntil(
                () -> {
                    return clientForwardingChannel != nil && serverForwardingChannel != nil
                }
            )
                .WithTimeout(PortForwardingTests.Timeout)
            await (
                if remoteError {
                    serverForwardingChannel
                } else {
                    clientForwardingChannel
                }
            )!!.CloseAsync("SIGABRT", "Test error.")
            await AssertSocketStreamClosedAsync(
                if remoteError {
                    localStream
                } else {
                    remoteStream
                }
            )
        } finally {
            remoteServer.Stop()
        }
    }

    @Fact
    async func ForwardToRemotePortCancel() {
        await this.sessionPair.ConnectAsync()
        let forwarder = await this
            .sessionPair
            .ClientSession
            .ForwardToRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
        Assert.NotNull(forwarder)
        forwarder.Dispose()
        // Wait until a connection failure indicates forwarding was successfully cancelled.
        await TestTaskExtensions.WaitUntil(
            async () -> {
                let localClient = TcpClient()
                try {
                    await localClient.ConnectAsync(IPAddress.Loopback, TestPort1)
                } catch (SocketException) {
                    return true
                }
                localClient.Close()
                return false
            }
        )
            .WithTimeout(PortForwardingTests.Timeout)
        // Forward the same port again after the previous forwarding was cancelled.
        let forwarder2 = await this
            .sessionPair
            .ClientSession
            .ForwardToRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
        Assert.NotNull(forwarder2)
        let remoteClient2 = TcpClient()
        await remoteClient2.ConnectAsync(IPAddress.Loopback, TestPort1)
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func ForwardToRemotePortEndSession(remoteEnd bool) {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        var forwardingChannel SshChannel? = nil
        this.sessionPair.ServerSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            forwardingChannel = e.Channel
            return
        }
        let forwarder = await this
            .sessionPair
            .ClientSession
            .ForwardToRemotePortAsync(IPAddress.Loopback, TestPort1, "localhost", TestPort2)
        Assert.NotNull(forwarder)
        let remoteServer = TcpListener(IPAddress.Loopback, TestPort2)
        remoteServer.Start()
        try {
            let acceptTask = remoteServer.AcceptTcpClientAsync()
            let localClient = TcpClient()
            await localClient.ConnectAsync(IPAddress.Loopback, TestPort1)
            let localStream = localClient.GetStream()
            let remoteClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let remoteStream = remoteClient.GetStream()
            Assert.NotNull(forwardingChannel)
            (
                if remoteEnd {
                    cast[SshSession](this.sessionPair.ServerSession)
                } else {
                    cast[SshSession](this.sessionPair.ClientSession)
                }
            )
                .Dispose()
            await AssertSocketStreamClosedAsync(
                if remoteEnd {
                    localStream
                } else {
                    remoteStream
                }
            )
            // The channel will be closed asynchronously.
            await TestTaskExtensions.WaitUntil(() -> forwardingChannel!!.IsClosed).WithTimeout(
                PortForwardingTests.Timeout
            )
        } finally {
            remoteServer.Stop()
        }
    }

    @Fact
    async func StreamToRemotePort() {
        await this.sessionPair.ConnectAsync()
        let remoteServer = TcpListener(IPAddress.Loopback, TestPort2)
        remoteServer.Start()
        try {
            let acceptTask = remoteServer.AcceptTcpClientAsync()
            let localStream = await this.sessionPair.ClientSession.StreamToRemotePortAsync("localhost", TestPort2)
            Assert.NotNull(localStream)
            let remoteClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let remoteStream = remoteClient.GetStream()
            let writeBuffer = []uint8{1, 2, 3}
            await remoteStream.WriteAsync(writeBuffer, 0, writeBuffer.Length)
            await localStream.WriteAsync(writeBuffer, 0, writeBuffer.Length)
            let readBuffer = [10]uint8
            var count = await localStream.ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(
                PortForwardingTests.Timeout
            )
            Assert.Equal(writeBuffer.Length, count)
            Assert.True(writeBuffer.SequenceEqual(readBuffer.Take(count)))
            count = await remoteStream.ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(
                PortForwardingTests.Timeout
            )
            Assert.Equal(writeBuffer.Length, count)
            Assert.True(writeBuffer.SequenceEqual(readBuffer.Take(count)))
        } finally {
            remoteServer.Stop()
        }
    }

    @Fact
    async func StreamToRemotePortError() {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.ChannelOpening += (_ object?, e SshChannelOpeningEventArgs) -> {
            e.FailureReason = SshChannelOpenFailureReason.AdministrativelyProhibited
            return
        }
        await Assert.ThrowsAsync[SshChannelException](
            async () -> {
                await this.sessionPair.ClientSession.StreamToRemotePortAsync("localhost", TestPort2)
                return
            }
        )
    }

    @Fact
    async func StreamToRemotePortRejectedByTransform() {
        await this.sessionPair.ConnectAsync()
        let serverPfs = this.sessionPair.ServerSession.ActivateService[PortForwardingService]()
        serverPfs.ForwardedPortConnecting += (_ object?, e ForwardedPortConnectingEventArgs) -> {
            e.TransformTask = Task.FromResult[Stream?](nil)
            return
        }
        let ex = await Assert.ThrowsAsync[SshChannelException](
            async () -> {
                await this
                    .sessionPair
                    .ClientSession
                    .StreamToRemotePortAsync("localhost", TestPort2)
                    .WithTimeout(PortForwardingTests.Timeout)
                return
            }
        )
        Assert.Equal(SshChannelOpenFailureReason.ConnectFailed, ex.OpenFailureReason)
        // The session must still be usable after the rejected forward.
        let channel = await this.sessionPair.ClientSession.OpenChannelAsync().WithTimeout(PortForwardingTests.Timeout)
        Assert.NotNull(channel)
    }

    @Fact
    async func StreamToRemotePortConnectFailed() {
        await this.sessionPair.ConnectAsync()
        // Nothing is listening on TestPort2, so the server's TCP connect fails.
        let ex = await Assert.ThrowsAsync[SshChannelException](
            async () -> {
                await this
                    .sessionPair
                    .ClientSession
                    .StreamToRemotePortAsync("localhost", TestPort2)
                    .WithTimeout(PortForwardingTests.Timeout)
                return
            }
        )
        Assert.Equal(SshChannelOpenFailureReason.ConnectFailed, ex.OpenFailureReason)
        let channel = await this.sessionPair.ClientSession.OpenChannelAsync().WithTimeout(PortForwardingTests.Timeout)
        Assert.NotNull(channel)
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func StreamFromRemotePort(autoChoose bool) {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = e.Request is PortForwardRequestMessage
        }
        let streamer RemotePortStreamer? = await this
            .sessionPair
            .ClientSession
            .StreamFromRemotePortAsync(
            IPAddress.Loopback,
            if autoChoose {
                0
            } else {
                TestPort1
            }
        )
        Assert.NotNull(streamer)
        if !autoChoose {
            Assert.Equal(TestPort1, streamer!!.RemotePort)
        }
        let openCompletion = TaskCompletionSource[SshStream]()
        streamer!!.StreamOpened += (sender object?, stream SshStream) -> {
            openCompletion.SetResult(stream)
        }
        let remoteClient = TcpClient()
        await remoteClient.ConnectAsync(
            IPAddress.Loopback,
            if autoChoose {
                streamer!!.RemotePort
            } else {
                TestPort1
            }
        )
        let remoteStream = remoteClient.GetStream()
        let localStream = await openCompletion.Task.WithTimeout(PortForwardingTests.Timeout)
        let writeBuffer = []uint8{1, 2, 3}
        await remoteStream.WriteAsync(writeBuffer, 0, writeBuffer.Length)
        await localStream.WriteAsync(writeBuffer, 0, writeBuffer.Length)
        let readBuffer = [10]uint8
        var count = await localStream.ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(
            PortForwardingTests.Timeout
        )
        Assert.Equal(writeBuffer.Length, count)
        Assert.True(writeBuffer.SequenceEqual(readBuffer.Take(count)))
        count = await remoteStream.ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(PortForwardingTests.Timeout)
        Assert.Equal(writeBuffer.Length, count)
        Assert.True(writeBuffer.SequenceEqual(readBuffer.Take(count)))
    }

    @Fact
    async func ConnectToForwardedPort() {
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = true
        }
        await this.sessionPair.ConnectAsync()
        let serverPfs = this.sessionPair.ServerSession.ActivateService[PortForwardingService]()
        serverPfs.AcceptLocalConnectionsForForwardedPorts = false
        let localServer = TcpListener(IPAddress.Loopback, TestPort1)
        localServer.Start()
        try {
            let acceptTask = localServer.AcceptTcpClientAsync()
            let waitTask = this
                .sessionPair
                .ServerSession
                .WaitForForwardedPortAsync(TestPort1)
                .WithTimeout(PortForwardingTests.Timeout)
            let forwardTask = this
                .sessionPair
                .ClientSession
                .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
                .WithTimeout[RemotePortForwarder?](PortForwardingTests.Timeout)
            await waitTask
            let remoteStream = await this
                .sessionPair
                .ServerSession
                .ConnectToForwardedPortAsync(TestPort1)
                .WithTimeout(PortForwardingTests.Timeout)
            let localClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            // Don't wait for the forward response until after connecting.
            // The side that receives the forward request can open a port-forwarding channel
            // immediately (before the request sender has received the response).
            await forwardTask
        } finally {
            localServer.Stop()
        }
    }

    @Fact
    async func ConnectToForwardedPortWithTransform() {
        this.sessionPair.ServerSession.Config.TraceChannelData = true
        this.sessionPair.ClientSession.Config.TraceChannelData = true
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = true
        }
        await this.sessionPair.ConnectAsync()
        let clientPfs = this.sessionPair.ClientSession.ActivateService[PortForwardingService]()
        let serverPfs = this.sessionPair.ServerSession.ActivateService[PortForwardingService]()
        serverPfs.AcceptLocalConnectionsForForwardedPorts = false
        let localServer = TcpListener(IPAddress.Loopback, TestPort1)
        localServer.Start()
        try {
            let acceptTask = localServer.AcceptTcpClientAsync()
            let waitTask = this
                .sessionPair
                .ServerSession
                .WaitForForwardedPortAsync(TestPort1)
                .WithTimeout(PortForwardingTests.Timeout)
            let forwardTask = this
                .sessionPair
                .ClientSession
                .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
                .WithTimeout[RemotePortForwarder?](PortForwardingTests.Timeout)
            await waitTask
            // For testing, insert compression and decompression transform streams.
            serverPfs.ForwardedPortConnecting += (_ object?, e ForwardedPortConnectingEventArgs) -> {
                e.TransformTask = Task.FromResult[Stream?](
                    DeflateStream(e.Stream, CompressionMode.Compress, leaveOpen: true)
                )
                return
            }
            clientPfs.ForwardedPortConnecting += (_ object?, e ForwardedPortConnectingEventArgs) -> {
                e.TransformTask = Task.FromResult[Stream?](DeflateStream(e.Stream, CompressionMode.Decompress))
                return
            }
            let remoteStream = await this
                .sessionPair
                .ServerSession
                .ConnectToForwardedPortAsync(TestPort1)
                .WithTimeout(PortForwardingTests.Timeout)
            Assert.IsType[DeflateStream](remoteStream)
            let localClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let localStream = localClient.GetStream()
            await WriteAndReadAsync(remoteStream, localStream, 10_000)
            await forwardTask
        } finally {
            localServer.Stop()
        }
    }

    @Fact
    async func ConnectToForwardedPortWithoutForwardingConnectionToLocalPort() {
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = true
        }
        await this.sessionPair.ConnectAsync()
        let serverPfs = this.sessionPair.ServerSession.ActivateService[PortForwardingService]()
        serverPfs.AcceptLocalConnectionsForForwardedPorts = false
        let clientPfs = this.sessionPair.ClientSession.ActivateService[PortForwardingService]()
        clientPfs.ForwardConnectionsToLocalPorts = false
        var localStream SshStream? = nil
        this.sessionPair.ClientSession.ChannelOpening += (sender object, e SshChannelOpeningEventArgs) -> {
            localStream = SshStream(e.Channel)
            return
        }
        let waitTask = this
            .sessionPair
            .ServerSession
            .WaitForForwardedPortAsync(TestPort1)
            .WithTimeout(PortForwardingTests.Timeout)
        let forwardTask = this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
            .WithTimeout[RemotePortForwarder?](PortForwardingTests.Timeout)
        await waitTask
        let remoteStream = await this
            .sessionPair
            .ServerSession
            .ConnectToForwardedPortAsync(TestPort1)
            .WithTimeout(PortForwardingTests.Timeout)
        Assert.NotNull(localStream)
        Assert.NotNull(remoteStream)
    }

    @Fact
    async func BlockConnectToNonForwardedPort() {
        await this.sessionPair.ConnectAsync()
        let serverPfs = this.sessionPair.ServerSession.ActivateService[PortForwardingService]()
        serverPfs.AcceptRemoteConnectionsForNonForwardedPorts = false
        let ex = await Assert.ThrowsAsync[SshChannelException](
            async () -> {
                await this
                    .sessionPair
                    .ClientSession
                    .StreamToRemotePortAsync("localhost", TestPort2)
                    .WithTimeout(PortForwardingTests.Timeout)
                return
            }
        )
        Assert.Equal(SshChannelOpenFailureReason.AdministrativelyProhibited, ex.OpenFailureReason)
    }

    @Fact
    async func BlockForwardAlreadyForwardedPort() {
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = true
        }
        let pfs = this.sessionPair.ServerSession.ActivateService[PortForwardingService]()
        pfs.TcpListenerFactory = TestTcpListenerFactory(TestPort2, autoIncrement: true)
        await this.sessionPair.ConnectAsync()
        using let forwarder1 RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
        Assert.NotNull(forwarder1)
        // Bypass the ForwardFromRemotePort API because it has a client-side check
        // that prevents validation of the remote block.
        let portRequest = PortForwardRequestMessage()
        portRequest.Port = uint32(TestPort1)
        let result = await this.sessionPair.ClientSession.RequestAsync(portRequest)
        Assert.False(result)
        forwarder1!!.Dispose()
        // After disposing (cancelling the forwarding), now try again.
        using let forwarder3 = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
            .WithTimeout(PortForwardingTests.Timeout)
        Assert.NotNull(forwarder3)
    }

    @Fact
    async func RaiseForwardedPortEvents() {
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = true
        }
        await this.sessionPair.ConnectAsync()
        let clientPfs = this.sessionPair.ClientSession.ActivateService[PortForwardingService]()
        let serverPfs = this.sessionPair.ServerSession.ActivateService[PortForwardingService]()
        var clientLocalPortAddedEvent ForwardedPortEventArgs? = nil
        clientPfs.LocalForwardedPorts.PortAdded += (_ object?, e ForwardedPortEventArgs) -> {
            clientLocalPortAddedEvent = e
        }
        var clientRemotePortAddedEvent ForwardedPortEventArgs? = nil
        clientPfs.RemoteForwardedPorts.PortAdded += (_ object?, e ForwardedPortEventArgs) -> {
            clientRemotePortAddedEvent = e
        }
        var serverLocalPortAddedEvent ForwardedPortEventArgs? = nil
        serverPfs.LocalForwardedPorts.PortAdded += (_ object?, e ForwardedPortEventArgs) -> {
            serverLocalPortAddedEvent = e
        }
        var serverRemotePortAddedEvent ForwardedPortEventArgs? = nil
        serverPfs.RemoteForwardedPorts.PortAdded += (_ object?, e ForwardedPortEventArgs) -> {
            serverRemotePortAddedEvent = e
        }
        var clientLocalPortRemovedEvent ForwardedPortEventArgs? = nil
        clientPfs.LocalForwardedPorts.PortRemoved += (_ object?, e ForwardedPortEventArgs) -> {
            clientLocalPortRemovedEvent = e
        }
        var clientRemotePortRemovedEvent ForwardedPortEventArgs? = nil
        clientPfs.RemoteForwardedPorts.PortRemoved += (_ object?, e ForwardedPortEventArgs) -> {
            clientRemotePortRemovedEvent = e
        }
        var serverLocalPortRemovedEvent ForwardedPortEventArgs? = nil
        serverPfs.LocalForwardedPorts.PortRemoved += (_ object?, e ForwardedPortEventArgs) -> {
            serverLocalPortRemovedEvent = e
        }
        var serverRemotePortRemovedEvent ForwardedPortEventArgs? = nil
        serverPfs.RemoteForwardedPorts.PortRemoved += (_ object?, e ForwardedPortEventArgs) -> {
            serverRemotePortRemovedEvent = e
        }
        var clientLocalChannelAddedEvent ForwardedPortChannelEventArgs? = nil
        clientPfs.LocalForwardedPorts.PortChannelAdded += (_ object?, e ForwardedPortChannelEventArgs) -> {
            clientLocalChannelAddedEvent = e
        }
        var clientRemoteChannelAddedEvent ForwardedPortChannelEventArgs? = nil
        clientPfs.RemoteForwardedPorts.PortChannelAdded += (_ object?, e ForwardedPortChannelEventArgs) -> {
            clientRemoteChannelAddedEvent = e
        }
        var serverLocalChannelAddedEvent ForwardedPortChannelEventArgs? = nil
        serverPfs.LocalForwardedPorts.PortChannelAdded += (_ object?, e ForwardedPortChannelEventArgs) -> {
            serverLocalChannelAddedEvent = e
        }
        var serverRemoteChannelAddedEvent ForwardedPortChannelEventArgs? = nil
        serverPfs.RemoteForwardedPorts.PortChannelAdded += (_ object?, e ForwardedPortChannelEventArgs) -> {
            serverRemoteChannelAddedEvent = e
        }
        var clientLocalChannelRemovedEvent ForwardedPortChannelEventArgs? = nil
        clientPfs.LocalForwardedPorts.PortChannelRemoved += (_ object?, e ForwardedPortChannelEventArgs) -> {
            clientLocalChannelRemovedEvent = e
        }
        var clientRemoteChannelRemovedEvent ForwardedPortChannelEventArgs? = nil
        clientPfs.RemoteForwardedPorts.PortChannelRemoved += (_ object?, e ForwardedPortChannelEventArgs) -> {
            clientRemoteChannelRemovedEvent = e
        }
        var serverLocalChannelRemovedEvent ForwardedPortChannelEventArgs? = nil
        serverPfs.LocalForwardedPorts.PortChannelRemoved += (_ object?, e ForwardedPortChannelEventArgs) -> {
            serverLocalChannelRemovedEvent = e
        }
        var serverRemoteChannelRemovedEvent ForwardedPortChannelEventArgs? = nil
        serverPfs.RemoteForwardedPorts.PortChannelRemoved += (_ object?, e ForwardedPortChannelEventArgs) -> {
            serverRemoteChannelRemovedEvent = e
        }
        var serverConnectingEvent ForwardedPortConnectingEventArgs? = nil
        serverPfs.ForwardedPortConnecting += (_ object?, e ForwardedPortConnectingEventArgs) -> {
            serverConnectingEvent = e
        }
        var clientConnectingEvent ForwardedPortConnectingEventArgs? = nil
        clientPfs.ForwardedPortConnecting += (_ object?, e ForwardedPortConnectingEventArgs) -> {
            clientConnectingEvent = e
        }
        // This causes the server to choose a different port than the one that was requested.
        serverPfs.TcpListenerFactory = TestTcpListenerFactory(TestPort2)
        let forwarder = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
            .WithTimeout(PortForwardingTests.Timeout)
        // The server adds the port (and raises its event) only after sending the response.
        await TestTaskExtensions.WaitUntil(() -> serverRemotePortAddedEvent != nil).WithTimeout(
            PortForwardingTests.Timeout
        )
        Assert.Single(clientPfs.LocalForwardedPorts)
        Assert.Empty(clientPfs.RemoteForwardedPorts)
        Assert.Empty(serverPfs.LocalForwardedPorts)
        Assert.Single(serverPfs.RemoteForwardedPorts)
        // The client does not know (or need to know) that the remote side chose a different port.
        Assert.Contains(
            clientPfs.LocalForwardedPorts,
            (p ForwardedPort) -> p.LocalPort == TestPort1 && p.RemotePort == TestPort1
        )
        Assert.Contains(
            serverPfs.RemoteForwardedPorts,
            (p ForwardedPort) -> p.LocalPort == TestPort2 && p.RemotePort == TestPort1
        )
        Assert.NotNull(clientLocalPortAddedEvent)
        Assert.Equal(TestPort1, clientLocalPortAddedEvent!!.Port.LocalPort)
        Assert.Equal(TestPort1, clientLocalPortAddedEvent!!.Port.RemotePort)
        Assert.Null(clientRemotePortAddedEvent)
        Assert.Null(serverLocalPortAddedEvent)
        Assert.NotNull(serverRemotePortAddedEvent)
        Assert.Equal(TestPort2, serverRemotePortAddedEvent!!.Port.LocalPort)
        Assert.Equal(TestPort1, serverRemotePortAddedEvent!!.Port.RemotePort)
        Assert.Null(clientLocalChannelAddedEvent)
        Assert.Null(clientRemoteChannelAddedEvent)
        Assert.Null(serverLocalChannelAddedEvent)
        Assert.Null(serverRemoteChannelAddedEvent)
        Assert.Null(serverConnectingEvent)
        Assert.Null(clientConnectingEvent)
        let localServer = TcpListener(IPAddress.Loopback, TestPort1)
        localServer.Start()
        try {
            let acceptTask = localServer.AcceptTcpClientAsync()
            let remoteStream = await this
                .sessionPair
                .ServerSession
                .ConnectToForwardedPortAsync(TestPort1)
                .WithTimeout(PortForwardingTests.Timeout)
            let localClient = await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            let clientLocalForwardedPort = clientPfs.LocalForwardedPorts.Single()
            Assert.Single(clientPfs.LocalForwardedPorts.GetChannels(clientLocalForwardedPort))
            Assert.Empty(clientPfs.RemoteForwardedPorts)
            Assert.Empty(serverPfs.LocalForwardedPorts)
            let serverRemoteForwardedPort = serverPfs.RemoteForwardedPorts.Single()
            Assert.Single(serverPfs.RemoteForwardedPorts.GetChannels(serverRemoteForwardedPort))
            Assert.NotNull(clientLocalChannelAddedEvent)
            Assert.Equal(TestPort1, clientLocalChannelAddedEvent!!.Port.LocalPort)
            Assert.Equal(TestPort1, clientLocalChannelAddedEvent!!.Port.RemotePort)
            Assert.NotNull(clientLocalChannelAddedEvent!!.Channel)
            Assert.Null(clientRemoteChannelAddedEvent)
            Assert.Null(serverLocalChannelAddedEvent)
            Assert.NotNull(serverRemoteChannelAddedEvent)
            Assert.Equal(TestPort2, serverRemoteChannelAddedEvent!!.Port.LocalPort)
            Assert.Equal(TestPort1, serverRemoteChannelAddedEvent!!.Port.RemotePort)
            Assert.NotNull(serverRemoteChannelAddedEvent!!.Channel)
            Assert.Null(clientLocalChannelRemovedEvent)
            Assert.Null(clientRemoteChannelRemovedEvent)
            Assert.Null(serverLocalChannelRemovedEvent)
            Assert.Null(serverRemoteChannelRemovedEvent)
            Assert.NotNull(serverConnectingEvent)
            Assert.Equal(TestPort1, serverConnectingEvent!!.Port)
            Assert.False(serverConnectingEvent!!.IsIncoming)
            Assert.NotNull(serverConnectingEvent!!.Stream)
            Assert.NotNull(clientConnectingEvent)
            Assert.Equal(TestPort1, clientConnectingEvent!!.Port)
            Assert.True(clientConnectingEvent!!.IsIncoming)
            Assert.NotNull(clientConnectingEvent!!.Stream)
            remoteStream.Close()
        } finally {
            localServer.Stop()
        }
        await TestTaskExtensions.WaitUntil(() -> serverRemoteChannelRemovedEvent != nil).WithTimeout(
            PortForwardingTests.Timeout
        )
        await TestTaskExtensions.WaitUntil(() -> clientLocalChannelRemovedEvent != nil).WithTimeout(
            PortForwardingTests.Timeout
        )
        let clientLocalForwardedPort2 = clientPfs.LocalForwardedPorts.Single()
        Assert.Empty(clientPfs.LocalForwardedPorts.GetChannels(clientLocalForwardedPort2))
        let serverRemoteForwardedPort2 = serverPfs.RemoteForwardedPorts.Single()
        Assert.Empty(serverPfs.RemoteForwardedPorts.GetChannels(serverRemoteForwardedPort2))
        Assert.NotNull(clientLocalChannelRemovedEvent)
        Assert.Equal(TestPort1, clientLocalChannelRemovedEvent!!.Port.LocalPort)
        Assert.Equal(TestPort1, clientLocalChannelRemovedEvent!!.Port.RemotePort)
        Assert.NotNull(clientLocalChannelRemovedEvent!!.Channel)
        Assert.Null(clientRemoteChannelRemovedEvent)
        Assert.Null(serverLocalChannelRemovedEvent)
        Assert.Equal(TestPort2, serverRemoteChannelRemovedEvent!!.Port.LocalPort)
        Assert.Equal(TestPort1, serverRemoteChannelRemovedEvent!!.Port.RemotePort)
        Assert.NotNull(serverRemoteChannelRemovedEvent!!.Channel)
        forwarder!!.Dispose()
        await TestTaskExtensions.WaitUntil(() -> clientLocalPortRemovedEvent != nil).WithTimeout(
            PortForwardingTests.Timeout
        )
        await TestTaskExtensions.WaitUntil(() -> serverRemotePortRemovedEvent != nil).WithTimeout(
            PortForwardingTests.Timeout
        )
        Assert.Empty(clientPfs.LocalForwardedPorts)
        Assert.Empty(clientPfs.RemoteForwardedPorts)
        Assert.Empty(serverPfs.LocalForwardedPorts)
        Assert.Null(clientRemotePortRemovedEvent)
        Assert.Null(serverLocalPortRemovedEvent)
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    async func ForwardThroughPipe(fromRemote bool) {
        let sessionPair1 = CreateSessionPair(false)
        let sessionPair2 = CreateSessionPair(false)
        await sessionPair1.ConnectAsync()
        await sessionPair2.ConnectAsync()
        let _ = sessionPair1.ServerSession.PipeAsync(sessionPair2.ServerSession)
        if fromRemote {
            // Authorize piped port-forwarding requests.
            sessionPair2.ClientSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
                e.IsAuthorized = true
                return
            }
            let forwarder RemotePortForwarder? = await sessionPair1.ClientSession.ForwardFromRemotePortAsync(
                IPAddress.Loopback,
                TestPort1,
                "localhost",
                TestPort2
            )
            Assert.NotNull(forwarder)
            let localServer = TcpListener(IPAddress.Loopback, TestPort2)
            localServer.Start()
            try {
                let acceptTask = localServer.AcceptTcpClientAsync()
                let remoteClient = TcpClient()
                await remoteClient.ConnectAsync(IPAddress.Loopback, TestPort1)
                await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            } finally {
                localServer.Stop()
            }
        } else {
            let forwarder = await sessionPair1.ClientSession.ForwardToRemotePortAsync(
                IPAddress.Loopback,
                TestPort1,
                "localhost",
                TestPort2
            )
            Assert.NotNull(forwarder)
            let remoteServer = TcpListener(IPAddress.Loopback, TestPort2)
            remoteServer.Start()
            try {
                let acceptTask = remoteServer.AcceptTcpClientAsync()
                let localClient = TcpClient()
                await localClient.ConnectAsync(IPAddress.Loopback, TestPort1)
                await acceptTask.WithTimeout(PortForwardingTests.Timeout)
            } finally {
                remoteServer.Stop()
            }
        }
    }

    @Fact
    async func ForwardAndConnectTwoPorts() {
        // Previously there was a deadlock in the following scernario:
        // 1. Server sends request tcpip-forward for port one, and receives response
        // 2. Client sends channel-open for port one
        // 3. Server sends request tcpip-forward for port two
        // 4. Server receives channel-open for port one
        // 5. Server deadlocks waiting for response to port two request
        await this.sessionPair.ConnectAsync()
        let clientPfs = this.sessionPair.ClientSession.ActivateService[PortForwardingService]()
        clientPfs.AcceptLocalConnectionsForForwardedPorts = false
        let localServer = TcpListener(IPAddress.Loopback, TestPort1)
        localServer.Start()
        try {
            let acceptTask = localServer.AcceptTcpClientAsync()
            this.sessionPair.ClientSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
                let pfr = e.Request.ConvertTo[PortForwardRequestMessage](copy: true)
                if int64(pfr.Port) == int64(TestPort2) {
                    // This sleep would (usually) trigger the deadlock.
                    Thread.Sleep(100)
                }
                e.IsAuthorized = true
                return
            }
            await this.sessionPair.ServerSession.ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
            let forwardTaskTwo = this
                .sessionPair
                .ServerSession
                .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort2)
            let connectTaskOne = clientPfs.ConnectToForwardedPortAsync(TestPort1, CancellationToken.None)
            await Task.WhenAll(forwardTaskTwo, connectTaskOne)
        } finally {
            localServer.Stop()
        }
    }

    @Fact
    async func ReforwardingTheSamePortWhenNotAcceptLocalConnectionsForForwardedPorts() {
        await this.sessionPair.ConnectAsync()
        this.sessionPair.ServerSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.IsAuthorized = true
        }
        let clientPfs = this.sessionPair.ClientSession.ActivateService[PortForwardingService]()
        let serverPfs = this.sessionPair.ServerSession.ActivateService[PortForwardingService]()
        serverPfs.AcceptLocalConnectionsForForwardedPorts = false
        let forwarder1 RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
        Assert.NotNull(forwarder1)
        forwarder1!!.Dispose()
        // Wait until a connection failure indicates forwarding was successfully cancelled.
        await TestTaskExtensions.WaitUntil(
            async () -> {
                let remoteClient = TcpClient()
                try {
                    await remoteClient.ConnectAsync(IPAddress.Loopback, TestPort1)
                } catch (SocketException) {
                    return true
                }
                remoteClient.Close()
                return false
            }
        )
            .WithTimeout(PortForwardingTests.Timeout)
        let forwarder2 RemotePortForwarder? = await this
            .sessionPair
            .ClientSession
            .ForwardFromRemotePortAsync(IPAddress.Loopback, TestPort1)
        Assert.NotNull(forwarder2)
    }

    shared {
        // Choose test ports below the OS ephemeral port ranges (Linux 32768+, Windows/macOS 49152+).
        // Ports obtained by binding to port 0 come from the ephemeral range, so outgoing connections
        // made later in the test (or by other tests) could take the port before the test binds it.
        private func GetAvailableTestPort(excludedPort int32) int32 {
            for var i = 0; i < 1000; i++ {
                let port = Random.Shared.Next(20000, 32000)
                if port != excludedPort && PortForwardingTests.IsPortAvailable(port) {
                    return port
                }
            }
            throw InvalidOperationException("No available test port.")
        }

        private func IsPortAvailable(port int32) bool {
            let addresses = if Socket.OSSupportsIPv6 {
                []IPAddress{IPAddress.Any, IPAddress.Loopback, IPAddress.IPv6Loopback}
            } else {
                []IPAddress{IPAddress.Any, IPAddress.Loopback}
            }
            for address in addresses {
                let listener = TcpListener(address, port)
                try {
                    listener.Start()
                } catch (SocketException) {
                    return false
                } finally {
                    listener.Stop()
                }
            }
            return true
        }

        private let Timeout TimeSpan = TimeSpan.FromSeconds(10)

        private async func WriteAndReadAsync(writeStream Stream, readStream Stream, count int32) {
            let writeBuffer = [count]uint8
            for var i = 0; i < count; i++ {
                writeBuffer[i] = uint8((i % 256))
            }
            await writeStream.WriteAsync(writeBuffer, 0, writeBuffer.Length)
            {
                await writeStream.FlushAsync()
            }
            let readBuffer = [count + 10]uint8
            var totalReadCount = 0
            while totalReadCount < count {
                let readCount = await readStream.ReadAsync(
                    readBuffer,
                    totalReadCount,
                    readBuffer.Length - totalReadCount
                )
                    .WithTimeout(PortForwardingTests.Timeout)
                if readCount == 0 {
                    break
                }
                totalReadCount += readCount
            }
            Assert.Equal(count, totalReadCount)
            Assert.True(writeBuffer.SequenceEqual(readBuffer.Take(count)))
        }

        private async func AssertSocketStreamClosedAsync(stream Stream) {
            // The read may return 0 bytes or throw an IOException, depending on timing.
            let readBuffer = [1]uint8
            let ioex = await Assert.ThrowsAnyAsync[IOException](
                async () -> {
                    let result = await stream.ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(
                        PortForwardingTests.Timeout
                    )
                    Assert.Equal(0, result)
                    throw EndOfStreamException()
                }
            )
            if !(ioex is EndOfStreamException) {
                Assert.IsType[SocketException](ioex.InnerException)
            }
        }
    }
}
