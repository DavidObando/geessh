package Microsoft.DevTunnels.Ssh.Benchmark

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.Events
import Microsoft.DevTunnels.Ssh.Messages
import Microsoft.DevTunnels.Ssh.Tcp
import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Linq
import System.Net
import System.Net.Sockets
import System.Security.Claims
import System.Threading
import System.Threading.Tasks

internal open class SessionSetupBenchmark : Benchmark {
    private let server SshServer
    private let serverTask Task
    private let client SshClient

    init(withLatency bool) : base(
        "Session setup" +
            (
            if withLatency {
                " with latency"
            } else {
                ""
            }
        ),
        "session-setup",
        Dictionary[string, string]{
            "latency": if withLatency {
                "100"
            } else {
                "0"
            }
        }
    ) {
        HigherIsBetter[ConnectTimeMeasurement] = false
        HigherIsBetter[EncryptTimeMeasurement] = false
        HigherIsBetter[AuthTimeMeasurement] = false
        HigherIsBetter[ChannelTimeMeasurement] = false
        HigherIsBetter[TotalTimeMeasurement] = false
        HigherIsBetter[BytesAllocatedMeasurement] = false
        HigherIsBetter[BytesCopiedMeasurement] = false
        HigherIsBetter[LatencyMeasurement] = false
        let config = SshSessionConfiguration.DefaultWithReconnect
        let trace = TraceSource("SessionSetupBenchmark")
        this.server = if withLatency {
            cast[SshServer](SshServerWithLatency(config, trace))
        } else {
            SshServer(config, trace)
        }
        this.client = if withLatency {
            cast[SshClient](SshClientWithLatency(config, trace))
        } else {
            SshClient(config, trace)
        }
        let serverKey = SshAlgorithms.PublicKey.RsaWithSha512.GenerateKeyPair()
        this.server.Credentials = []IKeyPair{serverKey}
        this.server.SessionAuthenticating += OnServerSessionAuthenticating
        this.server.ChannelRequest += OnServerChannelRequest
        this.serverTask = this.server.AcceptSessionsAsync(Benchmark.ServerPort, IPAddress.Loopback)
    }

    protected open override async func RunAsync(stopwatch Stopwatch) {
        var connectMark float64 = 0.0
        var sessionOpenedHandler EventHandler[SshServerSession]? = nil
        sessionOpenedHandler = (sender object?, serverSession SshServerSession) -> {
            connectMark = stopwatch.Elapsed.TotalMilliseconds
            this.server.SessionOpened -= sessionOpenedHandler
        }
        this.server.SessionOpened += sessionOpenedHandler
        let clientSession = await client.OpenSessionAsync(IPAddress.Loopback.ToString(), Benchmark.ServerPort)
        let encryptMark = stopwatch.Elapsed.TotalMilliseconds
        clientSession.Authenticating += OnClientSessionAuthenticating
        await clientSession.AuthenticateServerAsync()
        await clientSession.AuthenticateClientAsync(("benchmark", "benchmark"))
        let authMark = stopwatch.Elapsed.TotalMilliseconds
        let channelRequest = ChannelRequestMessage{RequestType: "benchmark", WantReply: true}
        // Protocol extension: Send initial request when opening channel.
        let clientChannel = await clientSession.OpenChannelAsync(ChannelOpenMessage(), channelRequest)
        let channelMark = stopwatch.Elapsed.TotalMilliseconds
        AddMeasurement(ConnectTimeMeasurement, connectMark)
        AddMeasurement(EncryptTimeMeasurement, encryptMark - connectMark)
        AddMeasurement(AuthTimeMeasurement, authMark - encryptMark)
        AddMeasurement(ChannelTimeMeasurement, channelMark - authMark)
        AddMeasurement(TotalTimeMeasurement, channelMark)
        // Add an additional request-reply to enable latency measurement,
        // which doesn't start until after the extension-info exchange.
        await clientChannel.RequestAsync(ChannelRequestMessage{RequestType: "benchmark", WantReply: true})
        AddMeasurement(LatencyMeasurement, clientSession.Metrics.LatencyAverageMs)
    }

    private func OnClientSessionAuthenticating(sender object, e SshAuthenticatingEventArgs) {
        e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
    }

    private func OnServerSessionAuthenticating(sender object, e SshAuthenticatingEventArgs) {
        e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
    }

    private func OnServerChannelRequest(sender object, e SshRequestEventArgs[ChannelRequestMessage]) {
        e.IsAuthorized = true
    }

    open override async func VerifyAsync() {
        // Open a fresh session, channel, and send/receive data to prove it works.
        let tcs = TaskCompletionSource[[]uint8]()
        var sessionOpenedHandler EventHandler[SshServerSession]? = nil
        sessionOpenedHandler = (_ object?, serverSession SshServerSession) -> {
            this.server.SessionOpened -= sessionOpenedHandler
            serverSession.ChannelOpening += (__ object?, e SshChannelOpeningEventArgs) -> {
                e.Channel.DataReceived += (___ object?, data Microsoft.DevTunnels.Ssh.Buffer) -> {
                    var data = data
                    tcs.TrySetResult(data.ToArray())
                    return
                }
            }
        }
        this.server.SessionOpened += sessionOpenedHandler
        using let clientSession = await client.OpenSessionAsync(IPAddress.Loopback.ToString(), Benchmark.ServerPort)
        clientSession.Authenticating += OnClientSessionAuthenticating
        await clientSession.AuthenticateServerAsync()
        await clientSession.AuthenticateClientAsync(("benchmark", "benchmark"))
        let channel = await clientSession.OpenChannelAsync()
        let testData = []uint8{0xDE, 0xAD, 0xBE, 0xEF}
        await channel.SendAsync(testData, CancellationToken.None)
        let received = await Task.WhenAny(tcs.Task, Task.Delay(5000))
        if received != tcs.Task {
            throw Exception("Timed out waiting for data on server side")
        }
        let receivedData = await tcs.Task
        if !receivedData.SequenceEqual(testData) {
            throw Exception("Received data does not match sent data")
        }
    }

    open override async func DisposeAsync() ValueTask {
        this.server.Dispose()
        this.client.Dispose()
        await this.serverTask
    }

    private open class SshServerWithLatency : SshServer {
        init(config SshSessionConfiguration, trace TraceSource) : base(config, trace) { }

        protected open override async func AcceptConnectionAsync(listener TcpListener) Stream? {
            let stream Stream? = await base.AcceptConnectionAsync(listener)
            return if stream == nil {
                default(SlowStream?)
            } else {
                SlowStream(stream, SessionSetupBenchmark.latency)
            }
        }
    }

    private open class SshClientWithLatency : SshClient {
        init(config SshSessionConfiguration, trace TraceSource) : base(config, trace) { }

        protected open override async func OpenConnectionAsync(
            host string,
            port int32,
            cancellation CancellationToken
        ) Stream {
            return SlowStream(await base.OpenConnectionAsync(host, port, cancellation), SessionSetupBenchmark.latency)
        }
    }

    shared {
        private const ConnectTimeMeasurement string = "Connect time (ms)"
        private const EncryptTimeMeasurement string = "Encrypt time (ms)"
        private const AuthTimeMeasurement string = "Authenticate time (ms)"
        private const ChannelTimeMeasurement string = "Channel open time (ms)"
        private const TotalTimeMeasurement string = "Total setup time (ms)"
        private const BytesAllocatedMeasurement string = "Bytes allocated (KB)"
        private const BytesCopiedMeasurement string = "Bytes copied (KB)"
        private const LatencyMeasurement string = "Latency (ms)"
        private let latency TimeSpan = TimeSpan.FromMilliseconds(100)
    }
}
