package Microsoft.DevTunnels.Ssh.Test

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.Events
import Nerdbank.Streams
import System
import System.Collections.Generic
import System.Diagnostics
import System.Security.Claims
import System.Threading.Tasks
import Xunit
import Xunit.Abstractions

@file: DefineSymbol("TRACE")

internal class SessionPair : IDisposable {
    let ClientTrace TraceSource = TraceSource("SshClientSession")
    let ServerTrace TraceSource = TraceSource("SshServerSession")

    convenience init(
        serverConfig SshSessionConfiguration? = nil,
        clientConfig SshSessionConfiguration? = nil,
        disconnectedSessions ICollection[SshServerSession]? = nil
    ) {
        init(nil, serverConfig, clientConfig, disconnectedSessions)
    }

    init(
        testOutput ITestOutputHelper?,
        serverConfig SshSessionConfiguration? = nil,
        clientConfig SshSessionConfiguration? = nil,
        disconnectedSessions ICollection[SshServerSession]? = nil
    ) {
        var serverConfig = serverConfig
        var clientConfig = clientConfig
        if serverConfig == nil {
            serverConfig = SshSessionConfiguration()
            serverConfig.EnableKeyExchangeGuess = true
        }
        if clientConfig == nil {
            clientConfig = serverConfig
        }
        if testOutput != nil {
            let testOutputListener = TestOutputTraceListener(testOutput)
            ClientTrace.Listeners.Add(testOutputListener)
            ServerTrace.Listeners.Add(testOutputListener)
        }
        ClientTrace.Switch.Level = SourceLevels.All
        ServerTrace.Switch.Level = SourceLevels.All
        let (serverStream, clientStream) = FullDuplexStream.CreatePair()
        ServerStream = MockNetworkStream(serverStream)
        ClientStream = MockNetworkStream(clientStream)
        if SshAlgorithms.PublicKey.ECDsaSha2Nistp384.IsAvailable {
            ServerKey = SshAlgorithms.PublicKey.ECDsaSha2Nistp384.GenerateKeyPair()
            ClientKey = SshAlgorithms.PublicKey.ECDsaSha2Nistp384.GenerateKeyPair()
        } else {
            ServerKey = SshAlgorithms.PublicKey.RsaWithSha256.GenerateKeyPair()
            ClientKey = SshAlgorithms.PublicKey.RsaWithSha256.GenerateKeyPair()
        }
        ServerSession = SshServerSession(serverConfig, disconnectedSessions, ServerTrace)
        this.ServerSession.Credentials = []IKeyPair{ServerKey}
        ClientSession = SshClientSession(clientConfig, ClientTrace)
        this.ServerSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
        }
        this.ClientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
        }
    }

    async func ConnectAsync(authenticate bool = true) {
        await Task.WhenAll(ServerSession.ConnectAsync(ServerStream), ClientSession.ConnectAsync(ClientStream))
        if authenticate {
            let authenticated = await ClientSession.AuthenticateAsync(SshClientCredentials())
            Assert.True(authenticated)
        }
    }

    async func OpenChannelAsync()(SshChannel, SshChannel) {
        let serverChannelTask = ServerSession.AcceptChannelAsync()
        let clientChannel = await ClientSession.OpenChannelAsync()
        let serverChannel = await serverChannelTask
        return (clientChannel, serverChannel)
    }

    func Disconnect(disconnectException Exception? = nil) {
        if disconnectException != nil {
            ClientStream.MockDisconnect(disconnectException)
            ServerStream.MockDisconnect(disconnectException)
        } else {
            ClientStream.Close()
            ServerStream.Close()
        }
    }

    func Dispose() {
        try {
            ClientSession.Dispose()
        } catch (ex Exception) {
            ClientTrace.TraceEvent(TraceEventType.Error, 0, ex.ToString())
        }
        try {
            ServerSession.Dispose()
        } catch (ex Exception) {
            ServerTrace.TraceEvent(TraceEventType.Error, 0, ex.ToString())
        }
    }

    prop ClientKey IKeyPair {
        get;
    }

    prop ServerKey IKeyPair {
        get;
    }

    prop ClientStream MockNetworkStream
    prop ServerStream MockNetworkStream

    prop ClientSession SshClientSession {
        get;
    }

    prop ServerSession SshServerSession {
        get;
    }

    shared {
        private const TestUsername string = "test"
    }
}
