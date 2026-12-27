package Microsoft.DevTunnels.Ssh.Test

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.Events
import Nerdbank.Streams
import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Security.Claims
import System.Text
import System.Threading
import System.Threading.Tasks
import Xunit

open class SecureStreamTests {
    private let TimeoutToken CancellationToken = CancellationTokenSource(SecureStreamTests.Timeout).Token
    private let serverKey IKeyPair
    private let clientKey IKeyPair
    private let serverCredentials SshServerCredentials
    private let clientCredentials SshClientCredentials
    private var clientStream Stream
    private var serverStream Stream

    init() {
        this.serverKey = SshAlgorithms.PublicKey.ECDsaSha2Nistp384.GenerateKeyPair()
        this.serverCredentials = SshServerCredentials(serverKey)
        this.clientKey = SshAlgorithms.PublicKey.ECDsaSha2Nistp384.GenerateKeyPair()
        this.clientCredentials = SshClientCredentials("test", clientKey)
        this.serverStream, this.clientStream = FullDuplexStream.CreatePair()
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func AuthenticateServer(authenticateSuccess bool) {
        let server = SecureStream(this.serverStream, this.serverCredentials)
        server.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
        }
        var serverAuthenticatingEvent SshAuthenticatingEventArgs? = nil
        let client = SecureStream(this.clientStream, this.clientCredentials)
        client.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
            serverAuthenticatingEvent = e
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](
                if authenticateSuccess {
                    ClaimsPrincipal()
                } else {
                    default(ClaimsPrincipal?)
                }
            )
            return
        }
        let serverConnectTask = server.ConnectAsync(TimeoutToken)
        let clientConnectTask = client.ConnectAsync(TimeoutToken)
        try {
            await Task.WhenAll(serverConnectTask, clientConnectTask)
        } catch (Exception) {
            Assert.False(authenticateSuccess)
        }
        Assert.Equal(authenticateSuccess, !serverConnectTask.IsFaulted)
        Assert.Equal(authenticateSuccess, !clientConnectTask.IsFaulted)
        if !authenticateSuccess {
            let serverEx = await Assert.ThrowsAsync[SshConnectionException](() -> serverConnectTask)
            Assert.Equal(SshDisconnectReason.HostKeyNotVerifiable, serverEx.DisconnectReason)
            let clientEx = await Assert.ThrowsAsync[SshConnectionException](() -> clientConnectTask)
            Assert.Equal(SshDisconnectReason.HostKeyNotVerifiable, clientEx.DisconnectReason)
        }
        Assert.Null(serverAuthenticatingEvent?.Username)
        Assert.NotNull(serverAuthenticatingEvent?.PublicKey)
        Assert.True(
            serverAuthenticatingEvent!!.PublicKey!!.GetPublicKeyBytes().Equals(this.serverKey.GetPublicKeyBytes())
        )
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func AuthenticateClient(authenticateSuccess bool) {
        var clientAuthenticatingEvent SshAuthenticatingEventArgs? = nil
        let server = SecureStream(this.serverStream, this.serverCredentials)
        server.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
            clientAuthenticatingEvent = e
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](
                if authenticateSuccess {
                    ClaimsPrincipal()
                } else {
                    default(ClaimsPrincipal?)
                }
            )
            return
        }
        let client = SecureStream(this.clientStream, this.clientCredentials)
        client.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
        }
        let serverConnectTask = server.ConnectAsync(TimeoutToken)
        let clientConnectTask = client.ConnectAsync(TimeoutToken)
        try {
            await Task.WhenAll(serverConnectTask, clientConnectTask)
        } catch (Exception) {
            Assert.False(authenticateSuccess)
        }
        Assert.Equal(authenticateSuccess, !serverConnectTask.IsFaulted)
        Assert.Equal(authenticateSuccess, !clientConnectTask.IsFaulted)
        if !authenticateSuccess {
            let serverEx = await Assert.ThrowsAsync[SshConnectionException](() -> serverConnectTask)
            Assert.Equal(SshDisconnectReason.NoMoreAuthMethodsAvailable, serverEx.DisconnectReason)
            let clientEx = await Assert.ThrowsAsync[SshConnectionException](() -> clientConnectTask)
            Assert.Equal(SshDisconnectReason.NoMoreAuthMethodsAvailable, clientEx.DisconnectReason)
        }
        Assert.Equal(this.clientCredentials.Username, clientAuthenticatingEvent!!.Username)
        Assert.NotNull(clientAuthenticatingEvent?.PublicKey)
        Assert.True(
            clientAuthenticatingEvent!!.PublicKey!!.GetPublicKeyBytes().Equals(this.clientKey.GetPublicKeyBytes())
        )
    }

    @Fact
    async func ReadWrite() {
        let (server, client) = await ConnectAsync()
        await ExchangeDataAsync(server, client)
        await server.CloseAsync()
        await client.CloseAsync()
    }

    private async func ConnectAsync(reconnectableSessions ICollection[SshServerSession]? = nil)(
        Server SecureStream,
        Client SecureStream
    ) {
        let server = SecureStream(this.serverStream, this.serverCredentials, reconnectableSessions)
        server.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
        }
        let client = SecureStream(
            this.clientStream,
            this.clientCredentials,
            enableReconnect: reconnectableSessions != nil
        )
        client.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
        }
        await Task.WhenAll(server.ConnectAsync(TimeoutToken), client.ConnectAsync(TimeoutToken))
        return (server, client)
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func DisposeClosesTransportStream(disposeAsync bool) {
        let stream = MemoryStream()
        let server = SecureStream(stream, this.serverCredentials)
        Assert.False(server.IsClosed)
        var closedEventRaised = false
        server.Closed += (_ object?, _ SshSessionClosedEventArgs) -> {
            closedEventRaised = true
        }
        await DisposeSecureStreamAsync(server, disposeAsync)
        Assert.True(server.IsClosed)
        Assert.True(closedEventRaised)
        // The transport stream should have been disposed.
        Assert.Throws[ObjectDisposedException](() -> stream.WriteByte(0))
    }

    private async func DisposeSecureStreamAsync(stream SecureStream, disposeAsync bool) ValueTask {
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
    async func DisposeRaisesCloseEvent(isConnected bool, disposeAsync bool) {
        let server = SecureStream(this.serverStream, this.serverCredentials)
        server.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
        }
        using let client = SecureStream(this.clientStream, this.clientCredentials)
        client.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
        }
        var closedEventRaised = false
        server.Closed += (sender object?, e SshSessionClosedEventArgs) -> {
            Assert.Equal(server, sender)
            Assert.Equal(SshDisconnectReason.None, e.Reason)
            Assert.Equal(typeof(SshServerSession).Name + " disposed.", e.Message)
            closedEventRaised = true
            return
        }
        if isConnected {
            await Task.WhenAll(client.ConnectAsync(TimeoutToken), server.ConnectAsync(TimeoutToken))
        }
        await DisposeSecureStreamAsync(server, disposeAsync)
        Assert.True(server.IsClosed)
        Assert.True(closedEventRaised)
    }

    @Fact
    async func ReconnectSecureStream() {
        let disconnectableServerStream = MockNetworkStream(this.serverStream)
        let disconnectableClientStream = MockNetworkStream(this.clientStream)
        this.serverStream = disconnectableServerStream
        this.clientStream = disconnectableClientStream
        let reconnectableSessions = List[SshServerSession]()
        let (server, client) = await ConnectAsync(reconnectableSessions)
        let serverDisconnected = TaskCompletionSource[EventArgs]()
        server.Disconnected += (_ object?, e EventArgs) -> serverDisconnected.TrySetResult(e)
        let clientDisconnected = TaskCompletionSource[EventArgs]()
        client.Disconnected += (_ object?, e EventArgs) -> clientDisconnected.TrySetResult(e)
        await ExchangeDataAsync(server, client)
        disconnectableServerStream.MockDisconnect(Exception("Mock disconnect."))
        disconnectableClientStream.MockDisconnect(Exception("Mock disconnect."))
        await serverDisconnected.Task.WithTimeout(SecureStreamTests.Timeout)
        await clientDisconnected.Task.WithTimeout(SecureStreamTests.Timeout)
        var (serverStream2, clientStream2) = FullDuplexStream.CreatePair()
        serverStream2 = MockNetworkStream(serverStream2)
        clientStream2 = MockNetworkStream(clientStream2)
        let server2 = SecureStream(serverStream2, this.serverCredentials, reconnectableSessions)
        server2.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
        }
        await Task.WhenAll(server2.ConnectAsync(TimeoutToken), client.ReconnectAsync(clientStream2, TimeoutToken))
        await ExchangeDataAsync(server, client)
    }

    shared {
        private let Timeout TimeSpan = if Debugger.IsAttached {
            TimeSpan.FromDays(1)
        } else {
            TimeSpan.FromSeconds(10)
        }

        private async func ExchangeDataAsync(server SecureStream, client SecureStream) {
            const payloadString = "Hello!"
            let payload = Encoding.UTF8.GetBytes(payloadString)
            let result = [100]uint8
            // Write from client, read from server
            await client.WriteAsync(payload, 0, payload.Length)
            var resultCount = await server.ReadAsync(result, 0, result.Length)
            Assert.Equal(payload.Length, resultCount)
            Assert.Equal(payloadString, Encoding.UTF8.GetString(result, 0, resultCount))
            // Write from server, read from client
            await server.WriteAsync(payload, 0, payload.Length)
            resultCount = await client.ReadAsync(result, 0, result.Length)
            Assert.Equal(payload.Length, resultCount)
            Assert.Equal(payloadString, Encoding.UTF8.GetString(result, 0, resultCount))
        }
    }
}
