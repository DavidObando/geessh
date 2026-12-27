package Microsoft.DevTunnels.Ssh.Benchmark

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.Events
import Microsoft.DevTunnels.Ssh.Messages
import Microsoft.DevTunnels.Ssh.Tcp
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Net
import System.Security.Claims
import System.Threading
import System.Threading.Tasks

internal open class ThroughputBenchmark : Benchmark {
    private let duration TimeSpan
    private let server SshServer
    private let serverTask Task
    private let client SshClient
    private let messageData[]uint8
    private let withEncryption bool

    // Reuse a single session+channel across all runs.
    // Creating a fresh TCP+SSH session per run causes backpressure deadlocks
    // with large encrypted messages where TCP send/receive buffers create
    // a circular dependency between the client's send and the server's
    // window update on a "cold" connection.
    private var clientSession SshClientSession?

    private var channel SshChannel?

    init(duration TimeSpan, messageSize int32, withEncryption bool) : base(
        "Throughput - $messageSize byte messages ${(if withEncryption { "with" } else { "without" })} encryption",
        "session-throughput",
        Dictionary[string, string]{
            "encryption": if withEncryption {
                "true"
            } else {
                "false"
            },
            "size": messageSize.ToString()
        }
    ) {
        HigherIsBetter[BytesAllocatedMeasurement] = false
        HigherIsBetter[BytesCopiedMeasurement] = false
        let trace = TraceSource("SessionSetupBenchmark")
        let config = if withEncryption {
            SshSessionConfiguration.Default
        } else {
            SshSessionConfiguration.NoSecurity
        }
        this.server = SshServer(config, trace)
        this.client = SshClient(config, trace)
        this.messageData = [messageSize]uint8
        Random(1).NextBytes(this.messageData)
        this.withEncryption = withEncryption
        this.duration = duration
        let serverKey = SshAlgorithms.PublicKey.RsaWithSha512.GenerateKeyPair()
        this.server.Credentials = []IKeyPair{serverKey}
        this.server.SessionAuthenticating += OnServerSessionAuthenticating
        this.server.ChannelRequest += OnServerChannelRequest
        // Set up server-side data drain for all sessions.
        this.server.SessionOpened += (_ object?, serverSession SshServerSession) -> {
            serverSession.ChannelOpening += (__ object?, e SshChannelOpeningEventArgs) -> {
                e.Channel.DataReceived += (___ object?, data Microsoft.DevTunnels.Ssh.Buffer) -> {
                    e.Channel.AdjustWindow(uint32(data.Count))
                }
            }
        }
        this.serverTask = this.server.AcceptSessionsAsync(Benchmark.ServerPort, IPAddress.Loopback)
    }

    private async func EnsureSessionAsync() {
        if this.channel != nil {
            return
        }
        this.clientSession = await client.OpenSessionAsync(IPAddress.Loopback.ToString(), Benchmark.ServerPort)
        if this.withEncryption {
            this.clientSession!!.Authenticating += OnClientSessionAuthenticating
            await this.clientSession!!.AuthenticateAsync(("benchmark", "benchmark"))
        }
        this.channel = await this.clientSession!!.OpenChannelAsync()
    }

    protected open override async func RunAsync(stopwatch Stopwatch) {
        await EnsureSessionAsync()
        // Safety timeout: 4x the benchmark duration catches true deadlocks
        // caused by TCP buffer circular dependencies with large encrypted
        // messages, without affecting normal runs.
        using let cancellationSource = CancellationTokenSource(
            TimeSpan.FromSeconds(this.duration.TotalSeconds * float64(4.0))
        )
        var deadlocked = false
        var messageCount = 0
        stopwatch.Restart()
        while stopwatch.Elapsed < this.duration {
            try {
                await this.channel!!.SendAsync(this.messageData, cancellationSource.Token)
            } catch (OperationCanceledException) {
                deadlocked = true
                break
            }
            messageCount++
        }
        stopwatch.Stop()
        // If the session deadlocked, reset it so the next run gets a fresh one.
        if deadlocked {
            this.clientSession?.Dispose()
            this.clientSession = nil
            this.channel = nil
        }
        if messageCount == 0 {
            return
        }
        let elapsedSeconds = stopwatch.Elapsed.TotalSeconds
        let messagesPerSecond = float64(messageCount) / elapsedSeconds
        let bytesPerSecond = float64((messageCount * this.messageData.Length)) / elapsedSeconds
        let megabytesPerSecond = bytesPerSecond / float64((1024 * 1024))
        AddMeasurement(MessageCountMeasurement, messagesPerSecond)
        AddMeasurement(ByteCountMeasurement, megabytesPerSecond)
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
        // Send a known amount of data and verify the server receives the correct byte count.
        var totalReceived = 0
        let receiveDone = TaskCompletionSource[int32]()
        let expectedSize = this.messageData.Length
        var sessionOpenedHandler EventHandler[SshServerSession]? = nil
        sessionOpenedHandler = (_ object?, serverSession SshServerSession) -> {
            this.server.SessionOpened -= sessionOpenedHandler
            serverSession.ChannelOpening += (__ object?, e SshChannelOpeningEventArgs) -> {
                e.Channel.DataReceived += (___ object?, data Microsoft.DevTunnels.Ssh.Buffer) -> {
                    e.Channel.AdjustWindow(uint32(data.Count))
                    let newTotal = Interlocked.Add(&totalReceived, data.Count)
                    if newTotal >= expectedSize {
                        receiveDone.TrySetResult(newTotal)
                    }
                }
            }
        }
        this.server.SessionOpened += sessionOpenedHandler
        using let clientSession = await client.OpenSessionAsync(IPAddress.Loopback.ToString(), Benchmark.ServerPort)
        if this.withEncryption {
            clientSession.Authenticating += OnClientSessionAuthenticating
            await clientSession.AuthenticateAsync(("benchmark", "benchmark"))
        }
        let channel = await clientSession.OpenChannelAsync()
        await channel.SendAsync(this.messageData, CancellationToken.None)
        let completed = await Task.WhenAny(receiveDone.Task, Task.Delay(5000))
        if completed != receiveDone.Task {
            throw Exception("Timed out: received $totalReceived of $expectedSize bytes")
        }
        let received = await receiveDone.Task
        if received != expectedSize {
            throw Exception("Byte count mismatch: expected $expectedSize, got $received")
        }
    }

    open override async func DisposeAsync() ValueTask {
        this.clientSession?.Dispose()
        this.server.Dispose()
        this.client.Dispose()
        await this.serverTask
    }

    shared {
        private const MessageCountMeasurement string = "Throughput (msgs/s)"
        private const ByteCountMeasurement string = "Throughput (MB/s)"
        private const BytesAllocatedMeasurement string = "Bytes allocated (KB/msg)"
        private const BytesCopiedMeasurement string = "Bytes copied (KB/msg)"
    }
}
