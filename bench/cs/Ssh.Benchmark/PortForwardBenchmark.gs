package Microsoft.DevTunnels.Ssh.Benchmark

import System
import System.Collections.Generic
import System.Diagnostics
import System.Net
import System.Net.Sockets
import System.Security.Claims
import System.Threading.Tasks
import Microsoft.DevTunnels.Ssh.Events
import Microsoft.DevTunnels.Ssh.Messages
import Microsoft.DevTunnels.Ssh.Tcp
import Microsoft.DevTunnels.Ssh.Tcp.Events
import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms

internal open class PortForwardBenchmark : Benchmark {
    private let listenAddress IPAddress
    private let hostAddress string
    private let server SshServer
    private let serverTask Task
    private let client SshClient

    init(listenAddress IPAddress, hostAddress string) : base(
        "Port forward to $hostAddress ($listenAddress)",
        "e2e-portforward",
        Dictionary[string, string]{
            "address": if listenAddress.AddressFamily == AddressFamily.InterNetworkV6 {
                "ipv6"
            } else {
                "ipv4"
            },
            "host": hostAddress
        }
    ) {
        HigherIsBetter[ConnectTimeMeasurement] = false
        this.listenAddress = listenAddress
        this.hostAddress = hostAddress
        let config = SshSessionConfiguration()
        config.AddService(typeof(PortForwardingService))
        let trace = TraceSource("PortForwardBenchmark")
        this.server = SshServer(config, trace)
        this.client = SshClient(config, trace)
        let serverKey = SshAlgorithms.PublicKey.RsaWithSha512.GenerateKeyPair()
        this.server.Credentials = []IKeyPair{serverKey}
        this.server.SessionAuthenticating += OnServerSessionAuthenticating
        this.serverTask = this.server.AcceptSessionsAsync(Benchmark.ServerPort, IPAddress.Loopback)
    }

    protected open override async func RunAsync(stopwatch Stopwatch) {
        let serverSessionCompletion = TaskCompletionSource[SshServerSession]()
        var sessionOpenedHandler EventHandler[SshServerSession]? = nil
        sessionOpenedHandler = (sender object?, session SshServerSession) -> {
            serverSessionCompletion.SetResult(session)
            this.server.SessionOpened -= sessionOpenedHandler
        }
        this.server.SessionOpened += sessionOpenedHandler
        let clientSession = await this.client.OpenSessionAsync(IPAddress.Loopback.ToString(), Benchmark.ServerPort)
        clientSession.Authenticating += OnClientSessionAuthenticating
        clientSession.Request += OnClientSessionRequest
        await clientSession.AuthenticateAsync(("benchmark", default(string)))
        let serverSession = await serverSessionCompletion.Task
        let connectServer = TcpListener(this.listenAddress, 0)
        connectServer.Start()
        let serverPort = (cast[IPEndPoint](connectServer.LocalEndpoint)).Port
        let availablePortListener = TcpListener(IPAddress.Loopback, 0)
        availablePortListener.Start()
        let clientPort = (cast[IPEndPoint](availablePortListener.LocalEndpoint)).Port
        availablePortListener.Stop()
        let forwarder RemotePortForwarder? = await serverSession.ForwardFromRemotePortAsync(
            IPAddress.Loopback,
            clientPort,
            this.hostAddress,
            serverPort
        )
        if forwarder == nil {
            throw InvalidOperationException("Failed to forward port")
        }
        let channelOpenedCompletion = TaskCompletionSource[ForwardedPortChannelEventArgs]()
        clientSession
            .GetService[PortForwardingService]()
            .RemoteForwardedPorts
            .PortChannelAdded += (sender object?, e ForwardedPortChannelEventArgs) -> channelOpenedCompletion.SetResult(
            e
        )
        let connectClient = TcpClient()
        let connectStartMark = stopwatch.Elapsed.TotalMilliseconds
        let clientConnectTask = connectClient.ConnectAsync(IPAddress.Loopback, clientPort)
        let serverAcceptTask = connectServer.AcceptTcpClientAsync()
        await Task.WhenAll(clientConnectTask, serverAcceptTask, channelOpenedCompletion.Task)
        let connectEndMark = stopwatch.Elapsed.TotalMilliseconds
        connectServer.Stop()
        AddMeasurement(ConnectTimeMeasurement, connectEndMark - connectStartMark)
    }

    private func OnClientSessionAuthenticating(sender object, e SshAuthenticatingEventArgs) {
        e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
    }

    private func OnServerSessionAuthenticating(sender object, e SshAuthenticatingEventArgs) {
        e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
    }

    private func OnClientSessionRequest(sender object, e SshRequestEventArgs[SessionRequestMessage]) {
        e.IsAuthorized = true
    }

    open override async func DisposeAsync() ValueTask {
        this.server.Dispose()
        this.client.Dispose()
        await this.serverTask
    }

    shared {
        private const ConnectTimeMeasurement string = "Connect time (ms)"
    }
}
