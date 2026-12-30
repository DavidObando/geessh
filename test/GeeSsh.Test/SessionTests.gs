package GeeSsh.Test

import GeeSsh
import GeeSsh.Algorithms
import GeeSsh.Events
import GeeSsh.IO
import GeeSsh.Messages
import System
import System.Collections.Generic
import System.Linq
import System.Reflection
import System.Security.Claims
import System.Text
import System.Threading
import System.Threading.Tasks
import Xunit

open class SessionTests : IDisposable {
    private let sessionPair SessionPair
    private let clientSession SshClientSession
    private let serverSession SshServerSession
    private var clientClosedSemaphore SemaphoreSlim = SemaphoreSlim(0)
    private var serverClosedSemaphore SemaphoreSlim = SemaphoreSlim(0)
    private var clientClosedEvent SshSessionClosedEventArgs? = nil
    private var serverClosedEvent SshSessionClosedEventArgs? = nil

    init() {
        let config = SshSessionConfiguration()
        if SshAlgorithms.Encryption.Aes256Gcm.IsAvailable {
            config.EncryptionAlgorithms.Clear()
            config.EncryptionAlgorithms.Add(SshAlgorithms.Encryption.Aes256Gcm)
        }
        this.sessionPair = SessionPair(config)
        this.clientSession = sessionPair.ClientSession
        this.serverSession = sessionPair.ServerSession
        this.clientSession.Closed += (sender object?, e SshSessionClosedEventArgs) -> {
            this.clientClosedEvent = e
            this.clientClosedSemaphore.Release()
            return
        }
        this.serverSession.Closed += (sender object?, e SshSessionClosedEventArgs) -> {
            this.serverClosedEvent = e
            this.serverClosedSemaphore.Release()
            return
        }
    }

    func Dispose() {
        this.clientSession.Dispose()
        this.serverSession.Dispose()
    }

    @Fact
    async func PreferEcdsaHostKeyOverRsa() {
        let ecdsa = SshAlgorithms.PublicKey.ECDsaSha2Nistp384
        if !ecdsa.IsAvailable {
            return
        }
        using let rsa = SshAlgorithms.PublicKey.RsaWithSha512.GenerateKeyPair()
        this.serverSession.Credentials = []IKeyPair{rsa, this.sessionPair.ServerKey}
        var selectedKey IKeyPair? = nil
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            selectedKey = e.PublicKey
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        Assert.True(await this.clientSession.AuthenticateServerAsync().WithTimeout(SessionTests.Timeout))
        Assert.NotNull(selectedKey)
        Assert.Equal(this.sessionPair.ServerKey.GetPublicKeyBytes(), selectedKey!!.GetPublicKeyBytes())
    }

    @Fact
    async func ConcurrentDisposeTearsDownOnce() {
        let blockingStream = CloseBlockingStream(this.sessionPair.ServerStream)
        this.sessionPair.ServerStream = blockingStream
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        // The first Dispose blocks while closing the stream, in the middle of the teardown.
        let firstDispose = Task.Run(
            () -> {
                this.serverSession.Dispose()
            }
        )
        await blockingStream.CloseStarted.Task.WithTimeout(SessionTests.Timeout)
        // A concurrent Dispose must not repeat the teardown, which disposes the protocol again.
        await Task
            .Run(
                () -> {
                    blockingStream.InTrackedCall.Value = true
                    try {
                        this.serverSession.Dispose()
                    } finally {
                        blockingStream.InTrackedCall.Value = false
                    }
                }
            )
            .WithTimeout(SessionTests.Timeout)
        Assert.Equal(0, blockingStream.TrackedCloseCount)
        blockingStream.AllowClose.Set()
        await firstDispose.WithTimeout(SessionTests.Timeout)
    }

    @Fact
    async func CloseSessionStream() {
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        this.sessionPair.ServerStream.Close()
        this.sessionPair.ClientStream.Close()
        await Task
            .WhenAll(this.serverClosedSemaphore.WaitAsync(), this.clientClosedSemaphore.WaitAsync())
            .WithTimeout(SessionTests.Timeout)
        Assert.NotNull(this.serverClosedEvent)
        Assert.Equal(SshDisconnectReason.ConnectionLost, this.serverClosedEvent!!.Reason)
        Assert.IsType[SshConnectionException](this.serverClosedEvent!!.Exception)
        Assert.Equal(
            SshDisconnectReason.ConnectionLost,
            (cast[SshConnectionException](this.serverClosedEvent!!.Exception)).DisconnectReason
        )
        Assert.NotNull(this.clientClosedEvent)
        Assert.Equal(SshDisconnectReason.ConnectionLost, this.clientClosedEvent!!.Reason)
        Assert.IsType[SshConnectionException](this.clientClosedEvent!!.Exception)
        Assert.Equal(
            SshDisconnectReason.ConnectionLost,
            (cast[SshConnectionException](this.clientClosedEvent!!.Exception)).DisconnectReason
        )
    }

    @Fact
    async func CloseServerSession() {
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        await this.serverSession.CloseAsync(TestDisconnectReason)
        await Task
            .WhenAll(this.serverClosedSemaphore.WaitAsync(), this.clientClosedSemaphore.WaitAsync())
            .WithTimeout(SessionTests.Timeout)
        Assert.NotNull(this.clientClosedEvent)
        Assert.Equal(TestDisconnectReason, this.clientClosedEvent!!.Reason)
        Assert.IsType[SshConnectionException](this.clientClosedEvent!!.Exception)
        Assert.Equal(
            TestDisconnectReason,
            (cast[SshConnectionException](this.clientClosedEvent!!.Exception)).DisconnectReason
        )
    }

    @Fact
    async func CloseClientSession() {
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        await this.clientSession.CloseAsync(TestDisconnectReason)
        await Task
            .WhenAll(this.serverClosedSemaphore.WaitAsync(), this.clientClosedSemaphore.WaitAsync())
            .WithTimeout(SessionTests.Timeout)
        Assert.NotNull(this.serverClosedEvent)
        Assert.Equal(TestDisconnectReason, this.serverClosedEvent!!.Reason)
        Assert.IsType[SshConnectionException](this.clientClosedEvent!!.Exception)
        Assert.Equal(
            TestDisconnectReason,
            (cast[SshConnectionException](this.clientClosedEvent!!.Exception)).DisconnectReason
        )
    }

    private func OnSessionAuthenticating(
        sender object,
        e SshAuthenticatingEventArgs
    ) -> e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func NegotiateNoKeyExchange(clientForce bool) {
        let clientConfig = SshSessionConfiguration()
        let serverConfig = SshSessionConfiguration()
        if clientForce {
            // Clear all the client algorithms except for kex:none; support kex:none on the server.
            clientConfig.KeyExchangeAlgorithms.Clear()
            clientConfig.KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.None)
            clientConfig.PublicKeyAlgorithms.Clear()
            clientConfig.EncryptionAlgorithms.Clear()
            clientConfig.HmacAlgorithms.Clear()
            serverConfig.KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.None)
        } else {
            // Clear all the server algorithms except for kex:none; support kex:none on the client.
            serverConfig.KeyExchangeAlgorithms.Clear()
            serverConfig.KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.None)
            serverConfig.PublicKeyAlgorithms.Clear()
            serverConfig.EncryptionAlgorithms.Clear()
            serverConfig.HmacAlgorithms.Clear()
            clientConfig.KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.None)
        }
        let sessionPair2 = SessionPair(serverConfig, clientConfig)
        await sessionPair2.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
    }

    @Fact
    async func AuthenticateClientWithNoCredentials() {
        var authenticationType = default(SshAuthenticationType)
        var authenticatedClientUsername string? = nil
        var authenticatedClientPassword string? = nil
        var authenticatedClientKey IKeyPair? = nil
        let clientPrincipal = ClaimsPrincipal()
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            authenticationType = e.AuthenticationType
            if e.PublicKey != nil {
                e.AuthenticationTask = nil
            } else {
                authenticatedClientUsername = e.Username
                authenticatedClientPassword = e.Password
                authenticatedClientKey = e.PublicKey
                e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](clientPrincipal)
            }
            return
        }
        let clientAuthenticatedCompletion = TaskCompletionSource[bool]()
        this.serverSession.ClientAuthenticated += (sender object?, e EventArgs) -> {
            clientAuthenticatedCompletion.TrySetResult(true)
            return
        }
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        let authenticated = await this.clientSession.AuthenticateAsync(SshClientCredentials(TestUsername))
        Assert.True(authenticated)
        await clientAuthenticatedCompletion.Task.WithTimeout(SessionTests.Timeout)
        Assert.Equal(SshAuthenticationType.ClientNone, authenticationType)
        Assert.Equal(TestUsername, authenticatedClientUsername)
        Assert.Null(authenticatedClientPassword)
        Assert.Null(authenticatedClientKey)
        Assert.Same(clientPrincipal, this.serverSession.Principal)
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    async func AuthenticateClientPublicKeyQuery(result bool) {
        let queryEventCompletion = TaskCompletionSource[SshAuthenticatingEventArgs]()
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](
                if result { ClaimsPrincipal() } else { default(ClaimsPrincipal?) }
            )
            queryEventCompletion.SetResult(e)
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        let keyAlgorithm = SshAlgorithms.PublicKey.ECDsaSha2Nistp384
        let keyPair = keyAlgorithm.GenerateKeyPair()
        let publicKeyQueryMessage = PublicKeyRequestMessage(
            serviceName: "ssh-connection",
            username: "test",
            keyAlgorithm,
            keyPair,
            signature: GeeSsh.Buffer.Empty
        )
        // The library doesn't have a public API for sending a PublicKeyQuery message.
        // Use the protected SendMessageAsync method.
        let bindingFlags = BindingFlags.NonPublic | BindingFlags.Instance
        let sendMessageAsync MethodInfo? = typeof(SshSession).GetMethod("SendMessageAsync", bindingFlags)
        let serviceRequestMessage = ServiceRequestMessage{ServiceName: "ssh-userauth"}
        await cast[Task](
            sendMessageAsync!!.Invoke(this.clientSession, []object? {serviceRequestMessage, CancellationToken.None})
        )
        await cast[Task](
            sendMessageAsync!!.Invoke(this.clientSession, []object? {publicKeyQueryMessage, CancellationToken.None})
        )
        let args = await queryEventCompletion.Task.WithTimeout(SessionTests.Timeout)
        Assert.Equal("test", args.Username)
        Assert.NotNull(args.PublicKey)
        Assert.False(args.PublicKey!!.HasPrivateKey)
        Assert.True(args.PublicKey!!.GetPublicKeyBytes().Equals(keyPair.GetPublicKeyBytes()))
        // A public-key query message should not have set a principal.
        Assert.Null(this.serverSession.Principal)
        // The session should not be disconnected after a (successful or failed) PK query.
        Assert.True(this.serverSession.IsConnected)
    }

    @Theory
    @InlineData("ecdsa-sha2-nistp256")
    @InlineData("ecdsa-sha2-nistp384")
    @InlineData("rsa-sha2-256", int32(2048))
    @InlineData("rsa-sha2-512", int32(4096))
    async func AuthenticateClientWithPublicKey(pkAlgorithmName string, keySize int32? = nil) {
        let pkAlg = GetAlgorithmByName[PublicKeyAlgorithm](typeof(SshAlgorithms.PublicKey), pkAlgorithmName)
        let clientKey = pkAlg.GenerateKeyPair(keySize)
        var authenticationType = default(SshAuthenticationType)
        var authenticatedClientUsername string? = nil
        var authenticatedClientPassword string? = nil
        var authenticatedClientKey IKeyPair? = nil
        let clientPrincipal = ClaimsPrincipal()
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            authenticationType = e.AuthenticationType
            authenticatedClientUsername = e.Username
            authenticatedClientPassword = e.Password
            authenticatedClientKey = e.PublicKey
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](clientPrincipal)
            return
        }
        let clientAuthenticatedCompletion = TaskCompletionSource[bool]()
        this.serverSession.ClientAuthenticated += (sender object?, e EventArgs) -> {
            clientAuthenticatedCompletion.TrySetResult(true)
            return
        }
        var authenticatedServerKey IKeyPair? = nil
        let serverPrincipal = ClaimsPrincipal()
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            authenticatedServerKey = e.PublicKey
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](serverPrincipal)
            return
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        let authenticated = await this.clientSession.AuthenticateAsync((TestUsername, clientKey))
        Assert.True(authenticated)
        await clientAuthenticatedCompletion.Task.WithTimeout(SessionTests.Timeout)
        Assert.Equal(SshAuthenticationType.ClientPublicKey, authenticationType)
        Assert.Equal(TestUsername, authenticatedClientUsername)
        Assert.Null(authenticatedClientPassword)
        Assert.Equal(clientKey.GetPublicKeyBytes(), authenticatedClientKey!!.GetPublicKeyBytes())
        Assert.Equal(clientKey.KeyAlgorithmName, authenticatedClientKey!!.KeyAlgorithmName)
        Assert.Same(clientPrincipal, this.serverSession.Principal)
        Assert.Equal(this.sessionPair.ServerKey.GetPublicKeyBytes(), authenticatedServerKey!!.GetPublicKeyBytes())
        Assert.Equal(this.sessionPair.ServerKey.KeyAlgorithmName, authenticatedServerKey!!.KeyAlgorithmName)
        Assert.Same(serverPrincipal, this.clientSession.Principal)
    }

    @Fact
    async func AuthenticateServerFail() {
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            // Client fails to authenticate the server.
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](nil)
            return
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        let authenticated = await this.clientSession.AuthenticateAsync(SshClientCredentials())
        Assert.False(authenticated)
        await this.clientSession.CloseAsync(SshDisconnectReason.NoMoreAuthMethodsAvailable)
    }

    @Fact
    async func AuthenticateClientWithPublicKeyFail() {
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            // Server fails to authenticate the client.
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](nil)
            return
        }
        var serverRaisedClientAuthenticated = false
        this.serverSession.ClientAuthenticated += (sender object?, e EventArgs) -> {
            serverRaisedClientAuthenticated = true
            return
        }
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        let authenticated = await this.clientSession.AuthenticateAsync((TestUsername, this.sessionPair.ClientKey))
        Assert.False(authenticated)
        Assert.False(serverRaisedClientAuthenticated)
        await this.clientSession.CloseAsync(SshDisconnectReason.NoMoreAuthMethodsAvailable)
    }

    /// Verifies that a public-key authentication request with a signature that does not match
    /// the presented public key never reaches the application's Authenticating event handler,
    /// and never results in an authenticated session.
    @Theory
    @InlineData("ecdsa-sha2-nistp256")
    @InlineData("ecdsa-sha2-nistp384")
    @InlineData("rsa-sha2-256", int32(2048))
    @InlineData("rsa-sha2-512", int32(2048))
    async func AuthenticateClientWithPublicKeyInvalidSignature(pkAlgorithmName string, keySize int32? = nil) {
        let pkAlg = GetAlgorithmByName[PublicKeyAlgorithm](typeof(SshAlgorithms.PublicKey), pkAlgorithmName)
        let presentedKey = pkAlg.GenerateKeyPair(keySize)
        let signingKey = pkAlg.GenerateKeyPair(keySize)
        let authenticationTypes = List[SshAuthenticationType]()
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            authenticationTypes.Add(e.AuthenticationType)
            // Approve anything that reaches the application callback, so that the assertions
            // below fail if the callback is reached for a request with an invalid signature.
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        var serverRaisedClientAuthenticated = false
        this.serverSession.ClientAuthenticated += (sender object?, e EventArgs) -> {
            serverRaisedClientAuthenticated = true
            return
        }
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        // The request presents one public key, but the signature over the transcript that the
        // server verifies is produced with a different key.
        let request = PublicKeyRequestMessage(
            serviceName: "ssh-connection",
            username: TestUsername,
            pkAlg,
            presentedKey
        ){
            Signature = CreateMismatchedSignature(
                pkAlg,
                signingKey,
                this.clientSession.SessionId,
                TestUsername,
                presentedKey.GetPublicKeyBytes(pkAlg.Name)
            )
        }
        let bindingFlags = BindingFlags.NonPublic | BindingFlags.Instance
        let sendMessageAsync MethodInfo? = typeof(SshSession).GetMethod("SendMessageAsync", bindingFlags)
        await cast[Task](
            sendMessageAsync!!.Invoke(
                this.clientSession,
                []object? {ServiceRequestMessage{ServiceName: "ssh-userauth"}, default(CancellationToken)}
            )
        )
        await cast[Task](sendMessageAsync!!.Invoke(this.clientSession, []object? {request, default(CancellationToken)}))
        // Allow ample time for the server to process the request before asserting that it
        // did not authenticate the session.
        for var i = 0; i < 100 && this.serverSession.Principal == nil; i++ {
            await Task.Delay(20)
        }
        Assert.Null(this.serverSession.Principal)
        Assert.False(serverRaisedClientAuthenticated)
        Assert.DoesNotContain(SshAuthenticationType.ClientPublicKey, authenticationTypes)
        Assert.Empty(authenticationTypes)
        await this.clientSession.CloseAsync(SshDisconnectReason.NoMoreAuthMethodsAvailable)
    }

    /// Verifies that a host-based authentication request with a signature that does not match
    /// the presented host public key never results in an authenticated session.
    /// (RFC 4252 Section 9)
    /// @remarks Host-based authentication is opt-in, and the C# server currently rejects host-based
    /// requests during message deserialization
    /// (see (cref:PublicKeyRequestMessage).OnRead), so today this test passes by way
    /// of that earlier rejection rather than by exercising signature verification. It is
    /// retained as a fail-closed guard: if host-based deserialization is ever enabled, this
    /// test will then exercise the signature check in AuthenticationService and fail if that
    /// check is missing.
    @Fact
    async func AuthenticateClientHostBasedInvalidSignature() {
        let pkAlg = SshAlgorithms.PublicKey.ECDsaSha2Nistp384
        let presentedHostKey = pkAlg.GenerateKeyPair()
        let signingKey = pkAlg.GenerateKeyPair()
        this.serverSession.Config.AuthenticationMethods.Add(AuthenticationMethods.HostBased)
        let authenticationTypes = List[SshAuthenticationType]()
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            authenticationTypes.Add(e.AuthenticationType)
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        var serverRaisedClientAuthenticated = false
        this.serverSession.ClientAuthenticated += (sender object?, e EventArgs) -> {
            serverRaisedClientAuthenticated = true
            return
        }
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        const clientHostname = "client-host.example.com"
        let presentedPublicKey = presentedHostKey.GetPublicKeyBytes(pkAlg.Name)
        var writer = SshDataWriter()
        writer.WriteBinary(this.clientSession.SessionId!!)
        writer.Write(AuthenticationRequestMessage.MessageNumber)
        writer.Write(TestUsername, Encoding.UTF8)
        writer.Write("ssh-connection", Encoding.ASCII)
        writer.Write(AuthenticationMethods.HostBased, Encoding.ASCII)
        writer.Write(pkAlg.Name, Encoding.ASCII)
        writer.WriteBinary(presentedPublicKey)
        writer.Write(clientHostname, Encoding.ASCII)
        writer.Write(TestUsername, Encoding.UTF8)
        // Sign the transcript with a key that does not match the presented host public key.
        let signer = pkAlg.CreateSigner(signingKey)
        let rawSignature = GeeSsh.Buffer(signer.DigestLength)
        signer.Sign(writer.ToBuffer(), rawSignature)
        let request = PublicKeyRequestMessage(
            serviceName: "ssh-connection",
            username: TestUsername,
            pkAlg,
            presentedHostKey,
            signature: pkAlg.CreateSignatureData(rawSignature),
            clientHostname: clientHostname,
            clientUsername: TestUsername
        )
        let bindingFlags = BindingFlags.NonPublic | BindingFlags.Instance
        let sendMessageAsync MethodInfo? = typeof(SshSession).GetMethod("SendMessageAsync", bindingFlags)
        try {
            await cast[Task](
                sendMessageAsync!!.Invoke(
                    this.clientSession,
                    []object? {ServiceRequestMessage{ServiceName: "ssh-userauth"}, default(CancellationToken)}
                )
            )
            await cast[Task](
                sendMessageAsync!!.Invoke(this.clientSession, []object? {request, default(CancellationToken)})
            )
        } catch (Exception) {
            // The session may already be torn down; the assertions below still apply.
        }
        for var i = 0; i < 100 && this.serverSession.Principal == nil; i++ {
            await Task.Delay(20)
        }
        Assert.Null(this.serverSession.Principal)
        Assert.False(serverRaisedClientAuthenticated)
        Assert.DoesNotContain(SshAuthenticationType.ClientHostBased, authenticationTypes)
    }

    @Fact
    async func AuthenticateCallbackException() {
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            // Client throws exception while authenticating the server
            e.AuthenticationTask = Task.FromException[ClaimsPrincipal?](ArgumentException())
            return
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        await Assert.ThrowsAsync[ArgumentException](
            async () -> await this.clientSession.AuthenticateAsync(SshClientCredentials())
        )
        await this.clientSession.CloseAsync(SshDisconnectReason.NoMoreAuthMethodsAvailable)
    }

    @Fact
    async func AuthenticateConnectionException() {
        this.clientSession.Authenticating += OnSessionAuthenticating
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            // Lost connection while authenticating.
            this.sessionPair.ServerStream.Close()
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        await Assert.ThrowsAsync[SshConnectionException](
            async () -> await this.clientSession.AuthenticateAsync((TestUsername, this.sessionPair.ClientKey))
        )
    }

    @Fact
    async func AuthenticateClientWithPassword() {
        var authenticationType = default(SshAuthenticationType)
        var authenticatedClientUsername string? = nil
        var authenticatedClientPassword string? = nil
        var authenticatedClientKey IKeyPair? = nil
        let clientPrincipal = ClaimsPrincipal()
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            authenticationType = e.AuthenticationType
            if e.PublicKey != nil {
                e.AuthenticationTask = nil
            } else {
                authenticatedClientUsername = e.Username
                authenticatedClientPassword = e.Password
                authenticatedClientKey = e.PublicKey
                e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](clientPrincipal)
            }
            return
        }
        let clientAuthenticatedCompletion = TaskCompletionSource[bool]()
        this.serverSession.ClientAuthenticated += (sender object?, e EventArgs) -> {
            clientAuthenticatedCompletion.TrySetResult(true)
            return
        }
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        let authenticated = await this.clientSession.AuthenticateAsync((TestUsername, TestPassword))
        Assert.True(authenticated)
        await clientAuthenticatedCompletion.Task.WithTimeout(SessionTests.Timeout)
        Assert.Equal(SshAuthenticationType.ClientPassword, authenticationType)
        Assert.Equal(TestUsername, authenticatedClientUsername)
        Assert.Equal(TestPassword, authenticatedClientPassword)
        Assert.Null(authenticatedClientKey)
        Assert.Same(clientPrincipal, this.serverSession.Principal)
    }

    @Fact
    async func AuthenticateClientWithPasswordFail() {
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            // Server fails to authenticate the client.
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](nil)
            return
        }
        var serverRaisedClientAuthenticated = false
        this.serverSession.ClientAuthenticated += (sender object?, e EventArgs) -> {
            serverRaisedClientAuthenticated = true
            return
        }
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        let authenticated = await this.clientSession.AuthenticateAsync((TestUsername, TestPassword))
        Assert.False(authenticated)
        Assert.False(serverRaisedClientAuthenticated)
    }

    @Fact
    async func AuthenticateInteractive() {
        this.serverSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            if e.AuthenticationType != SshAuthenticationType.ClientInteractive {
                e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](nil)
            } else if e.InfoResponse == nil {
                e.InfoRequest = AuthenticationInfoRequestMessage("TEST")
                e.InfoRequest!!.AddPrompt("One", echo: true)
                e.InfoRequest!!.AddPrompt("Two", echo: false)
                e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](nil)
            } else {
                Assert.Collection(
                    e.InfoResponse!!.Responses,
                    (r string) -> Assert.Equal("1", r),
                    (r string) -> Assert.Equal("2", r)
                )
                e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            }
            return
        }
        this.clientSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            if e.AuthenticationType == SshAuthenticationType.ServerPublicKey {
                e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            } else if e.AuthenticationType == SshAuthenticationType.ClientInteractive {
                Assert.NotNull(e.InfoRequest)
                Assert.Equal("TEST", e.InfoRequest!!.Name)
                Assert.Collection(
                    e.InfoRequest!!.Prompts,
                    (p(Prompt string, Echo bool)) -> Assert.Equal(("One", true), p),
                    (p(Prompt string, Echo bool)) -> Assert.Equal(("Two", false), p)
                )
                e.InfoResponse = AuthenticationInfoResponseMessage()
                e.InfoResponse!!.Responses.Add("1")
                e.InfoResponse!!.Responses.Add("2")
                e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](nil)
            }
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        let authenticated = await this.clientSession.AuthenticateAsync(SshClientCredentials(TestUsername))
        Assert.True(authenticated)
    }

    @Fact
    async func SendWhileDisconnected() {
        var clientDisconnectedEvent = false
        var serverDisconnectedEvent = false
        this.clientSession.Disconnected += (sender object?, e EventArgs) -> {
            clientDisconnectedEvent = true
        }
        this.serverSession.Disconnected += (sender object?, e EventArgs) -> {
            serverDisconnectedEvent = true
        }
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        this.sessionPair.Disconnect()
        // Attempts to send messages should throw connection exceptions
        // or disposed exceptions, depending on timing.
        let testRequest = SessionRequestMessage{RequestType: "test"}
        var ex = await Assert
            .ThrowsAnyAsync[Exception](
                func() Task {
                    return this.clientSession.RequestAsync(testRequest)
                }
            )
            .WithTimeout(SessionTests.Timeout)
        Assert.True(ex is SshConnectionException || ex is ObjectDisposedException)
        ex = await Assert
            .ThrowsAnyAsync[Exception](
                func() Task {
                    return this.serverSession.RequestAsync(testRequest)
                }
            )
            .WithTimeout(SessionTests.Timeout)
        Assert.True(ex is SshConnectionException || ex is ObjectDisposedException)
        // The sessions should both be closed (not merely disconnected).
        await TestTaskExtensions
            .WaitUntil(
                () -> !this.clientSession.IsConnected &&
                    this.clientSession.IsClosed &&
                    !this.serverSession.IsConnected &&
                    this.serverSession.IsClosed
            )
            .WithTimeout(SessionTests.Timeout)
        // Disconnection events should not be raised when reconnect is not enabled.
        Assert.False(clientDisconnectedEvent)
        Assert.False(serverDisconnectedEvent)
        // Attempts to send messages should now throw disposed exceptions.
        await Assert
            .ThrowsAsync[ObjectDisposedException](
                func() Task {
                    return this.clientSession.RequestAsync(testRequest)
                }
            )
            .WithTimeout(SessionTests.Timeout)
        await Assert
            .ThrowsAsync[ObjectDisposedException](
                func() Task {
                    return this.serverSession.RequestAsync(testRequest)
                }
            )
            .WithTimeout(SessionTests.Timeout)
    }

    @Fact
    async func OverlappingSessionRequests() {
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        Assert.True(await this.clientSession.AuthenticateAsync((TestUsername, TestPassword)))
        let AsyncResponse = async func(delay TimeSpan, success bool) SshMessage {
            await Task.Delay(delay)
            return if success {
                cast[SshMessage](SessionRequestSuccessMessage())
            } else {
                cast[SshMessage](SessionRequestFailureMessage())
            }
        }
        this.serverSession.Request += (_ object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            let success = e.RequestType == "2" || e.RequestType == "4"
            // Use a longer delay for the first message, so it completes after the second one.
            let delay = if success { TimeSpan.Zero } else { TimeSpan.FromSeconds(1) }
            e.ResponseTask = AsyncResponse(delay, success)
            return
        }
        let request1Task = this
            .clientSession
            .RequestAsync(SessionRequestMessage{RequestType: "1", WantReply: true})
            .WithTimeout(SessionTests.Timeout)
        let request2Task = this
            .clientSession
            .RequestAsync(SessionRequestMessage{RequestType: "2", WantReply: true})
            .WithTimeout(SessionTests.Timeout)
        Assert.False(await request1Task)
        Assert.True(await request2Task)
        let request3Task = this
            .clientSession
            .RequestAsync(SessionRequestMessage{RequestType: "3", WantReply: true})
            .WithTimeout(SessionTests.Timeout)
        let request4Task = this
            .clientSession
            .RequestAsync(SessionRequestMessage{RequestType: "4", WantReply: true})
            .WithTimeout(SessionTests.Timeout)
        Assert.False(await request3Task)
        Assert.True(await request4Task)
    }

    @Fact
    async func SessionRequestUnauthenticated() {
        await this.sessionPair.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        var requestArgs SshRequestEventArgs[SessionRequestMessage]? = nil
        this.serverSession.Request += (sender object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            requestArgs = e
            return
        }
        let request = SessionRequestMessage{RequestType: "Test", WantReply: true}
        let result = await this.clientSession.RequestAsync(request)
        Assert.False(result)
        Assert.Null(requestArgs)
    }

    @Fact
    async func OpenSessionWithMultipleRequests() {
        await this.sessionPair.ConnectAsync().WithTimeout(SessionTests.Timeout)
        let secondMessageCompletion = TaskCompletionSource[bool]()
        let firstMessageCompletion = TaskCompletionSource[bool]()
        let firstRequest = SessionRequestMessage{RequestType: "first", WantReply: true}
        let secondRequest = SessionRequestMessage{RequestType: "second", WantReply: true}
        let responseTask = async (e SshRequestEventArgs[SessionRequestMessage]) -> {
            if e.Request.RequestType == "second" {
                secondMessageCompletion.SetResult(true)
            } else {
                firstMessageCompletion.SetResult(true)
                await secondMessageCompletion.Task
            }
            return cast[SshMessage](SessionRequestSuccessMessage())
        }
        this.serverSession.Request += (sender object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.ResponseTask = responseTask(e)
            return
        }
        let firstTask = this.clientSession.RequestAsync(firstRequest).WithTimeout(SessionTests.Timeout)
        let secondTask = this.clientSession.RequestAsync(secondRequest).WithTimeout(SessionTests.Timeout)
        Task.WaitAll(firstTask, secondTask)
        Assert.True(await secondMessageCompletion.Task)
        Assert.True(await firstMessageCompletion.Task)
    }

    @Fact
    async func ReportProgress() {
        let progressEvents = List[SshReportProgressEventArgs]()
        this.clientSession.ReportProgress += (sender object?, e SshReportProgressEventArgs) -> {
            progressEvents.Add(e)
        }
        await this.sessionPair.ConnectAsync(authenticate: true).WithTimeout(SessionTests.Timeout)
        let lastEvent = progressEvents.Last()
        Assert.NotNull(lastEvent.SessionNumber)
        Assert.True(lastEvent.Progress == Progress.CompletedSessionAuthentication)
    }

    @Fact
    async func TestKeepAliveOneMessage() {
        let clientConfig = SshSessionConfiguration()
        clientConfig.KeepAliveTimeoutInSeconds = 1
        let serverConfig = SshSessionConfiguration()
        let traceListener = TestTraceListener()
        traceListener.EventIds.Add(SshTraceEventIds.KeepAliveRequestReceived)
        let sessionPair2 = SessionPair(serverConfig, clientConfig)
        sessionPair2.ServerTrace.Listeners.Add(traceListener)
        await sessionPair2.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        sessionPair2.ServerSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        let authenticatedServer = await sessionPair2.ClientSession.AuthenticateServerAsync()
        let authenticated = await sessionPair2
            .ClientSession
            .AuthenticateClientAsync(SshClientCredentials(TestUsername, TestPassword))
            .WithTimeout(SessionTests.Timeout)
        Assert.True(authenticated)
        var keepAliveCount = 0
        sessionPair2.ClientSession.KeepAliveSucceeded += (sender object?, e SshKeepAliveEventArgs) -> {
            keepAliveCount++
            return
        }
        // Wait for the keep-alive to be sent.
        await Task.Delay(TimeSpan.FromMilliseconds(1500)).WithTimeout(SessionTests.Timeout)
        Assert.Collection(
            traceListener.Events,
            (item KeyValuePair[int32, string]) -> {
                Assert.Equal(SshTraceEventIds.KeepAliveRequestReceived, item.Key)
            }
        )
        Assert.Equal(1, keepAliveCount)
    }

    @Fact
    async func TestNoKeepAliveWhenActive() {
        let clientConfig = SshSessionConfiguration()
        clientConfig.KeepAliveTimeoutInSeconds = 1
        let serverConfig = SshSessionConfiguration()
        let traceListener = TestTraceListener()
        traceListener.EventIds.Add(SshTraceEventIds.KeepAliveRequestReceived)
        let sessionPair2 = SessionPair(serverConfig, clientConfig)
        sessionPair2.ServerTrace.Listeners.Add(traceListener)
        await sessionPair2.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        sessionPair2.ServerSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        let authenticatedServer = await sessionPair2.ClientSession.AuthenticateServerAsync()
        let authenticated = await sessionPair2
            .ClientSession
            .AuthenticateClientAsync(SshClientCredentials(TestUsername, TestPassword))
            .WithTimeout(SessionTests.Timeout)
        Assert.True(authenticated)
        // Send messages to keep the session alive.
        for var i = 0; i < 5; i++ {
            await sessionPair2
                .ServerSession
                .RequestAsync(SessionRequestMessage{RequestType: "test"})
                .WithTimeout(SessionTests.Timeout)
            await Task.Delay(TimeSpan.FromMilliseconds(500)).WithTimeout(SessionTests.Timeout)
        }
        Assert.Empty(traceListener.Events)
    }

    @Fact
    async func TestKeepAliveFailureEvent() {
        let clientConfig = SshSessionConfiguration()
        clientConfig.KeepAliveTimeoutInSeconds = 1
        let serverConfig = SshSessionConfiguration()
        let sessionPair2 = SessionPair(serverConfig, clientConfig)
        await sessionPair2.ConnectAsync(authenticate: false).WithTimeout(SessionTests.Timeout)
        sessionPair2.ServerSession.Authenticating += (sender object?, e SshAuthenticatingEventArgs) -> {
            e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
            return
        }
        let authenticatedServer = await sessionPair2.ClientSession.AuthenticateServerAsync()
        let authenticated = await sessionPair2
            .ClientSession
            .AuthenticateClientAsync(SshClientCredentials(TestUsername, TestPassword))
            .WithTimeout(SessionTests.Timeout)
        Assert.True(authenticated)
        var keepAliveFailedCount = 0
        let firstRequest = SessionRequestMessage{RequestType: "first", WantReply: true}
        sessionPair2.ClientSession.KeepAliveFailed += (sender object?, e SshKeepAliveEventArgs) -> {
            keepAliveFailedCount = e.Count
            return
        }
        let responseTask = async (e SshRequestEventArgs[SessionRequestMessage]) -> {
            if e.Request.RequestType == "first" {
                await Task.Delay(TimeSpan.FromMilliseconds(3500)).WithTimeout(SessionTests.Timeout)
            }
            return cast[SshMessage](SessionRequestSuccessMessage())
        }
        sessionPair2.ServerSession.Request += (sender object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
            e.ResponseTask = responseTask(e)
            return
        }
        await sessionPair2.ClientSession.RequestAsync(firstRequest).WithTimeout(SessionTests.Timeout)
        Assert.Equal(2, keepAliveFailedCount)
    }

    shared {
        private const TestUsername string = "test"
        private const TestPassword string = "password"
        private const TestDisconnectReason SshDisconnectReason = SshDisconnectReason((9999))
        private let Timeout TimeSpan = TimeSpan.FromSeconds(20)

        /// Signs the public-key authentication transcript
        /// (sessionId || type || username || service || method || true || algorithm || publicKey)
        /// using a key that does NOT match the public key included in the transcript.
        private func CreateMismatchedSignature(
            algorithm PublicKeyAlgorithm,
            signingKey IKeyPair,
            sessionId []?uint8,
            username string,
            claimedPublicKey GeeSsh.Buffer
        ) GeeSsh
            .Buffer {
            var writer = SshDataWriter()
            writer.WriteBinary(sessionId!!)
            writer.Write(AuthenticationRequestMessage.MessageNumber)
            writer.Write(username, Encoding.UTF8)
            writer.Write("ssh-connection", Encoding.ASCII)
            writer.Write(AuthenticationMethods.PublicKey, Encoding.ASCII)
            writer.Write(true)
            writer.Write(algorithm.Name, Encoding.ASCII)
            writer.WriteBinary(claimedPublicKey)
            let signer = algorithm.CreateSigner(signingKey)
            let signature = GeeSsh.Buffer(signer.DigestLength)
            signer.Sign(writer.ToBuffer(), signature)
            return algorithm.CreateSignatureData(signature)
        }

        private func GetAlgorithmByName[T SshAlgorithm](algorithmClass Type, name string) T {
            return algorithmClass
                .GetProperties(BindingFlags.Public | BindingFlags.Static)
                .Select((p PropertyInfo) -> p.GetValue(nil))
                .Cast[T]()
                .FirstOrDefault((a T) -> a?.Name == name) ??
                throw ArgumentException("Algorithm not found: $name")
        }
    }

    /// A stream whose first close blocks until (cref:AllowClose) is set.
    private class CloseBlockingStream : MockNetworkStream {
        init(underlyingStream System.IO.Stream) : base(underlyingStream) { }

        let CloseStarted TaskCompletionSource[bool] = TaskCompletionSource[bool](
            TaskCreationOptions.RunContinuationsAsynchronously
        )
        let AllowClose ManualResetEventSlim = ManualResetEventSlim(false)
        /// Set during a call whose stream closes are counted in (cref:TrackedCloseCount).
        let InTrackedCall ThreadLocal[bool] = ThreadLocal[bool]()
        private var closeCount int32
        private var trackedCloseCount int32

        prop TrackedCloseCount int32 -> Volatile.Read(&this.trackedCloseCount)

        protected override func Dispose(disposing bool) {
            if disposing && InTrackedCall.Value {
                Interlocked.Increment(&this.trackedCloseCount)
            }
            if disposing && Interlocked.Increment(&this.closeCount) == 1 {
                CloseStarted.TrySetResult(true)
                AllowClose.Wait(SessionTests.Timeout)
            }
            base.Dispose(disposing)
        }
    }
}
