// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Services

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.Events
import Microsoft.DevTunnels.Ssh.IO
import Microsoft.DevTunnels.Ssh.Messages
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Security.Claims
import System.Text
import System.Threading
import System.Threading.Tasks

@file: DefineSymbol("TRACE")

/// Handles SSH protocol messages related to client authentication.
@ServiceActivation(ServiceRequest = "ssh-userauth")
internal open class AuthenticationService : SshService {
    private var clientAuthenticationMethods Queue[(Method string, Handler async (CancellationToken) -> void)]?
    private var currentRequestMessage AuthenticationRequestMessage?
    private var authenticationFailureCount int32 = 0
    private let disposeCancellationSource CancellationTokenSource = CancellationTokenSource()

    init(session SshSession) : base(session) {
        let algorithmName string? = session.Algorithms?.PublicKeyAlgorithmName
        if algorithmName == nil {
            throw InvalidOperationException("Algorithms not initialized.")
        }
        PublicKeyAlgorithmName = algorithmName
    }

    prop PublicKeyAlgorithmName string {
        get;
    }

    internal func HandleMessageAsync(message AuthenticationMessage, cancellation CancellationToken) Task {
        return switch message {
            case m is AuthenticationRequestMessage: HandleMessageAsync(m, cancellation)
            case m is AuthenticationSuccessMessage: HandleMessageAsync(m, cancellation)
            case m is AuthenticationFailureMessage: HandleMessageAsync(m, cancellation)
            case m is AuthenticationInfoRequestMessage: HandleMessageAsync(m, cancellation)
            case m is AuthenticationInfoResponseMessage: HandleMessageAsync(m, cancellation)
            case m is PublicKeyOkMessage: Task.CompletedTask
            default: Task.CompletedTask
        }
    }

    private async func HandleMessageAsync(message AuthenticationRequestMessage, cancellation CancellationToken) {
        var methodName string? = message.MethodName!!
        if !Session.Config.AuthenticationMethods.Contains(methodName!!) {
            // A failure message with enabled auth methods will be sent below.
            methodName = nil
        }
        switch methodName {
            case AuthenticationMethods.HostBased, AuthenticationMethods.PublicKey {
                let publicKeyMessage = message.ConvertTo[PublicKeyRequestMessage]()
                SetCurrentRequest(publicKeyMessage)
                await HandleMessageAsync(publicKeyMessage, cancellation).ConfigureAwait(false)
            }
            case AuthenticationMethods.Password {
                let passwordMessage = message.ConvertTo[PasswordRequestMessage]()
                SetCurrentRequest(passwordMessage)
                await HandleMessageAsync(passwordMessage, cancellation).ConfigureAwait(false)
            }
            case AuthenticationMethods.KeyboardInteractive {
                SetCurrentRequest(message)
                await BeginInteractiveAuthenticationAsync(message, cancellation).ConfigureAwait(false)
            }
            case AuthenticationMethods.None {
                SetCurrentRequest(message)
                await HandleAuthenticatingAsync(
                    SshAuthenticatingEventArgs(SshAuthenticationType.ClientNone, message.Username),
                    cancellation
                ).ConfigureAwait(false)
            }
            default {
                SetCurrentRequest(nil)
                await Session.SendMessageAsync(
                    AuthenticationFailureMessage{MethodNames: Session.Config.AuthenticationMethods.ToArray()},
                    cancellation
                )
                    .ConfigureAwait(false)
            }
        }
    }

    /// Sets the current authentication request state for the session, which affects how following
    /// authentication messages are interpreted.
    /// @param message The message that began the current authentication request, or null
    /// to clear the state because the current request completed with success or failure.
    private func SetCurrentRequest(message AuthenticationRequestMessage?) {
        this.currentRequestMessage = message
        // Setting the message context on the protocol allows it to deserialize message numbers
        // for which the message type depends on the current authentication method.
        let protocol SshProtocol? = Session.Protocol
        if protocol != nil {
            protocol.MessageContext = message?.MethodName
        }
    }

    private async func HandleMessageAsync(message PublicKeyRequestMessage, cancellation CancellationToken) {
        let algorithm PublicKeyAlgorithm? = Session.Config.GetPublicKeyAlgorithm(message.KeyAlgorithmName)
        if algorithm == nil {
            await HandleAuthenticationFailureAsync(
                "Public key algorithm not supported: ${message.KeyAlgorithmName}",
                cancellation
            ).ConfigureAwait(false)
            return
        }
        let publicKey = algorithm.CreateKeyPair()
        publicKey.SetPublicKeyBytes(message.PublicKey)
        var args SshAuthenticatingEventArgs
        if message.MethodName == AuthenticationMethods.HostBased {
            // Verify the client host signature before allowing the application to authorize
            // the request. (RFC 4252 Section 9)
            if !await VerifySignatureAsync(message, algorithm, publicKey, cancellation).ConfigureAwait(false) {
                return
            }
            args = SshAuthenticatingEventArgs(
                SshAuthenticationType.ClientHostBased,
                username: message.Username,
                publicKey: publicKey,
                clientHostname: message.ClientHostname,
                clientUsername: message.ClientUsername
            )
        } else if !message.HasSignature {
            args = SshAuthenticatingEventArgs(
                SshAuthenticationType.ClientPublicKeyQuery,
                username: message.Username,
                publicKey: publicKey
            )
        } else {
            // Verify that the signature matches the public key, proving that the client
            // possesses the corresponding private key.
            if !await VerifySignatureAsync(message, algorithm, publicKey, cancellation).ConfigureAwait(false) {
                return
            }
            args = SshAuthenticatingEventArgs(
                SshAuthenticationType.ClientPublicKey,
                username: message.Username,
                publicKey: publicKey
            )
        }
        // Raise an Authenticating event that allows handlers to do additional verification
        // of the client's username and public key. Then send a response.
        await HandleAuthenticatingAsync(args, cancellation).ConfigureAwait(false)
    }

    /// Verifies the signature on a public-key or host-based authentication request, proving
    /// that the sender possesses the private key corresponding to the presented public key.
    /// @returns True if the signature is valid. False if it is missing or invalid, in which
    /// case an authentication failure has already been sent and the caller MUST NOT proceed
    /// to raise the (cref:SshSession.Authenticating) event.
    private async func VerifySignatureAsync(
        message PublicKeyRequestMessage,
        algorithm PublicKeyAlgorithm,
        publicKey IKeyPair,
        cancellation CancellationToken
    ) bool {
        if !message.HasSignature {
            await HandleAuthenticationFailureAsync(
                "Client authentication failed due to missing signature.",
                cancellation
            ).ConfigureAwait(false)
            return false
        }
        let sessionId[]?uint8 = Session.SessionId
        if sessionId == nil {
            throw InvalidOperationException("Session ID not initialized.")
        }
        let signature = algorithm.ReadSignatureData(message.Signature)
        var writer = SshDataWriter{}
        writer.WriteBinary(sessionId)
        writer.Write(message.PayloadWithoutSignature)
        let signedData = writer.ToBuffer()
        let verifier = algorithm.CreateVerifier(publicKey)
        if !verifier.Verify(signedData, signature) {
            await HandleAuthenticationFailureAsync(
                "Client authentication failed due to invalid signature.",
                cancellation
            ).ConfigureAwait(false)
            return false
        }
        return true
    }

    private async func HandleMessageAsync(message PasswordRequestMessage, cancellation CancellationToken) {
        // Raise an Authenticating event that allows handlers to do verification
        // of the client's username and password.
        let args = SshAuthenticatingEventArgs(
            SshAuthenticationType.ClientPassword,
            username: message.Username,
            password: message.Password ?? string.Empty
        )
        await HandleAuthenticatingAsync(args, cancellation).ConfigureAwait(false)
    }

    private async func BeginInteractiveAuthenticationAsync(
        message AuthenticationRequestMessage,
        cancellation CancellationToken
    ) {
        // Raise an Authenticating event that allows the server to interactively prompt for
        // information from the client.
        let args = SshAuthenticatingEventArgs(
            SshAuthenticationType.ClientInteractive,
            username: message.Username,
            infoRequest: nil,
            infoResponse: nil
        )
        await HandleAuthenticatingAsync(args, cancellation).ConfigureAwait(false)
    }

    private async func HandleMessageAsync(message AuthenticationInfoRequestMessage, cancellation CancellationToken) {
        // Raise an Authenticating event that allows the client to respond to interactive prompts
        // and provide requested information to the server.
        let args = SshAuthenticatingEventArgs(
            SshAuthenticationType.ClientInteractive,
            username: nil,
            infoRequest: message,
            infoResponse: nil
        )
        await HandleAuthenticatingAsync(args, cancellation).ConfigureAwait(false)
    }

    private async func HandleMessageAsync(message AuthenticationInfoResponseMessage, cancellation CancellationToken) {
        // Raise an Authenticating event that allows the server to process the client's responses
        // to interactive prompts, and request further info if necessary.
        let args = SshAuthenticatingEventArgs(
            SshAuthenticationType.ClientInteractive,
            this.currentRequestMessage?.Username,
            infoRequest: nil,
            infoResponse: message,
            cancellation
        )
        await HandleAuthenticatingAsync(args, cancellation).ConfigureAwait(false)
    }

    private async func HandleAuthenticatingAsync(args SshAuthenticatingEventArgs, cancellation CancellationToken) {
        if this.currentRequestMessage == nil {
            throw SshConnectionException("No current authentication request.", SshDisconnectReason.ProtocolError)
        }
        args.Cancellation = this.disposeCancellationSource.Token
        var authenticatedPrincipal ClaimsPrincipal?
        try {
            authenticatedPrincipal = await Session.HandleAuthenticatingAsync(args, cancellation).ConfigureAwait(false)
        } catch (ex Exception) {
            Session.Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.AuthenticationException, ex.ToString())
            authenticatedPrincipal = nil
        }
        if authenticatedPrincipal != nil {
            if args.AuthenticationType == SshAuthenticationType.ClientPublicKeyQuery {
                let publicKeyRequest = cast[PublicKeyRequestMessage](this.currentRequestMessage!!)
                let okMessage = PublicKeyOkMessage{
                    KeyAlgorithmName: publicKeyRequest.KeyAlgorithmName,
                    PublicKey: publicKeyRequest.PublicKey
                }
                SetCurrentRequest(nil)
                await Session.SendMessageAsync(okMessage, cancellation).ConfigureAwait(false)
            } else {
                this.Session.Principal = authenticatedPrincipal
                let serviceName = this.currentRequestMessage!!.ServiceName
                if !string.IsNullOrEmpty(serviceName) {
                    Session.ActivateService(serviceName)
                }
                Session.Trace.TraceEvent(
                    TraceEventType.Verbose,
                    SshTraceEventIds.SessionAuthenticated,
                    "${args.AuthenticationType} authentication succeeded."
                )
                SetCurrentRequest(nil)
                await Session.SendMessageAsync(AuthenticationSuccessMessage(), cancellation).ConfigureAwait(false)
                (Session as SshServerSession)?.HandleClientAuthenticated()
            }
        } else if args.AuthenticationType == SshAuthenticationType.ClientInteractive &&
            Session is SshServerSession &&
            args.InfoRequest != nil {
            // Server authenticating event-handler supplied an info request.
            await Session.SendMessageAsync(args.InfoRequest, cancellation).ConfigureAwait(false)
        } else if args.AuthenticationType == SshAuthenticationType.ClientInteractive &&
            Session is SshClientSession &&
            args.InfoResponse != nil {
            // Client authenticating event-handler supplied an info response.
            await Session.SendMessageAsync(args.InfoResponse, cancellation).ConfigureAwait(false)
        } else {
            SetCurrentRequest(nil)
            await HandleAuthenticationFailureAsync(
                "${args.AuthenticationType} authentication failed.",
                cancellation
            ).ConfigureAwait(false)
        }
    }

    /// Called when the rejects the client public key or password credentials.
    private async func HandleAuthenticationFailureAsync(message string, cancellation CancellationToken) {
        // TODO: Move this up and skip for PK query
        this.authenticationFailureCount++
        Session.Trace.TraceEvent(TraceEventType.Warning, SshTraceEventIds.ClientAuthenticationFailed, message)
        await Session.SendMessageAsync(
            AuthenticationFailureMessage{MethodNames: Session.Config.AuthenticationMethods.ToArray()},
            cancellation
        )
            .ConfigureAwait(false)
        // Allow trying again with another authentication method. But prevent unlimited tries.
        if this.authenticationFailureCount >= Session.Config.MaxClientAuthenticationAttempts {
            await Session.CloseAsync(SshDisconnectReason.NoMoreAuthMethodsAvailable, "Authentication failed.")
                .ConfigureAwait(false)
        }
    }

    internal async func AuthenticateClientAsync(credentials SshClientCredentials, cancellation CancellationToken) {
        this.clientAuthenticationMethods = Queue[(string, async (CancellationToken) -> void)]()
        let configuredMethods = Session.Config.AuthenticationMethods
        if configuredMethods.Contains(AuthenticationMethods.PublicKey) {
            for publicKey in credentials.PublicKeys ?? Enumerable.Empty[IKeyPair]() {
                if publicKey == nil {
                    continue
                }
                let username = credentials.Username ?? string.Empty
                var privateKey IKeyPair? = publicKey
                let privateKeyProvider PrivateKeyProvider? = credentials.PrivateKeyProvider
                this.clientAuthenticationMethods!!.Enqueue(
                    (
                        AuthenticationMethods.PublicKey,
                        async (cancellation CancellationToken) -> {
                            if !privateKey!!.HasPrivateKey {
                                if privateKeyProvider == nil {
                                    throw InvalidOperationException("A private key provider is required.")
                                }
                                privateKey = await privateKeyProvider(privateKey!!, cancellation).ConfigureAwait(false)
                            }
                            if privateKey != nil {
                                await RequestAuthenticationAsync(username, privateKey, cancellation).ConfigureAwait(
                                    false
                                )
                            } else {
                                await Session.CloseAsync(SshDisconnectReason.AuthCancelledByUser).ConfigureAwait(false)
                            }
                        }
                    )
                )
            }
        }
        if configuredMethods.Contains(AuthenticationMethods.Password) {
            let passwordCredentialProvider PasswordCredentialProvider? = credentials.PasswordProvider
            if passwordCredentialProvider != nil {
                this.clientAuthenticationMethods!!.Enqueue(
                    (
                        AuthenticationMethods.Password,
                        async (cancellation CancellationToken) -> {
                            let passwordCredentialTask Task[(string, string?)?]? = passwordCredentialProvider(
                                cancellation
                            )
                            let passwordCredential = if passwordCredentialTask != nil {
                                await passwordCredentialTask.ConfigureAwait(false)
                            } else {
                                nil
                            }
                            if passwordCredential != nil {
                                await RequestAuthenticationAsync(
                                    passwordCredential.Item1 ?? string.Empty,
                                    passwordCredential.Item2,
                                    cancellation
                                ).ConfigureAwait(false)
                            } else {
                                await Session.CloseAsync(SshDisconnectReason.AuthCancelledByUser).ConfigureAwait(false)
                            }
                        }
                    )
                )
            } else if credentials.Password != nil {
                let username = credentials.Username ?? string.Empty
                let password = credentials.Password
                this.clientAuthenticationMethods!!.Enqueue(
                    (
                        AuthenticationMethods.Password,
                        async (cancellation CancellationToken) -> {
                            await RequestAuthenticationAsync(username, password, cancellation).ConfigureAwait(false)
                        }
                    )
                )
            }
        }
        // Only add None or Interactive methods if no client credentials were supplied.
        if this.clientAuthenticationMethods!!.Count == 0 {
            let username = credentials.Username ?? string.Empty
            if configuredMethods.Contains(AuthenticationMethods.None) {
                this.clientAuthenticationMethods!!.Enqueue(
                    (
                        AuthenticationMethods.None,
                        async (cancellation CancellationToken) -> {
                            await RequestAuthenticationAsync(username, cancellation).ConfigureAwait(false)
                        }
                    )
                )
            }
            if configuredMethods.Contains(AuthenticationMethods.KeyboardInteractive) {
                this.clientAuthenticationMethods!!.Enqueue(
                    (
                        AuthenticationMethods.KeyboardInteractive,
                        async (cancellation CancellationToken) -> {
                            await RequestInteractiveAuthenticationAsync(username, cancellation).ConfigureAwait(false)
                        }
                    )
                )
            }
            if this.clientAuthenticationMethods!!.Count == 0 {
                throw InvalidOperationException(
                    "Could not prepare request for authentication method(s): " + string.Join(", ", configuredMethods) +
                        ". Supply client credentials or enable None or Interactive authentication methods."
                )
            }
        }
        // Auth request messages all include a request the for the server to activate the connection
        // service . Go ahead and activate it on the client side too; if authentication fails then
        // a following channel open request will fail anyway.
        Session.ActivateService[ConnectionService]()
        let firstAuthMethod = this.clientAuthenticationMethods!!.Dequeue()
        await firstAuthMethod.Handler(cancellation).ConfigureAwait(false)
    }

    private async func RequestAuthenticationAsync(username string, cancellation CancellationToken) {
        let authMessage = AuthenticationRequestMessage(ConnectionService.Name, AuthenticationMethods.None, username)
        SetCurrentRequest(authMessage)
        await Session.SendMessageAsync(authMessage, cancellation).ConfigureAwait(false)
    }

    private async func RequestAuthenticationAsync(username string, key IKeyPair, cancellation CancellationToken) {
        let algorithm PublicKeyAlgorithm? = Session
            .Config
            .PublicKeyAlgorithms
            .FirstOrDefault((a PublicKeyAlgorithm?) -> a?.KeyAlgorithmName == key.KeyAlgorithmName)
        if algorithm == nil {
            throw InvalidOperationException("Public key algorithm '${key.KeyAlgorithmName}' is not in session config.")
        }
        let authMessage = PublicKeyRequestMessage(ConnectionService.Name, username, algorithm, key)
        authMessage.Signature = CreateAuthenticationSignature(authMessage, algorithm, key)
        SetCurrentRequest(authMessage)
        await Session.SendMessageAsync(authMessage, cancellation).ConfigureAwait(false)
    }

    private async func RequestAuthenticationAsync(username string, password string?, cancellation CancellationToken) {
        let authMessage = PasswordRequestMessage(ConnectionService.Name, username, password)
        SetCurrentRequest(authMessage)
        await Session.SendMessageAsync(authMessage, cancellation).ConfigureAwait(false)
    }

    private async func RequestInteractiveAuthenticationAsync(username string, cancellation CancellationToken) {
        let authMessage = AuthenticationRequestMessage(
            ConnectionService.Name,
            AuthenticationMethods.KeyboardInteractive,
            username
        )
        SetCurrentRequest(authMessage)
        await Session.SendMessageAsync(authMessage, cancellation).ConfigureAwait(false)
    }

    private async func HandleMessageAsync(message AuthenticationFailureMessage, cancellation CancellationToken) {
        SetCurrentRequest(nil)
        while this.clientAuthenticationMethods!!.Count > 0 {
            let nextAuthMethod = this.clientAuthenticationMethods!!.Dequeue()
            // Skip client auth methods that the server did not suggest.
            if message.MethodNames?.Contains(nextAuthMethod.Method) == true {
                await nextAuthMethod.Handler(cancellation).ConfigureAwait(false)
                return
            }
        }
        // Revert the optimistic service registration.
        Session.UnregisterService[ConnectionService]()
        (cast[SshClientSession](Session)).OnAuthenticationComplete(false)
    }

    private func HandleMessageAsync(message AuthenticationSuccessMessage, cancellation CancellationToken) Task {
        SetCurrentRequest(nil)
        (cast[SshClientSession](Session)).OnAuthenticationComplete(true)
        return Task.CompletedTask
    }

    private func CreateAuthenticationSignature(
        requestMessage PublicKeyRequestMessage,
        algorithm PublicKeyAlgorithm,
        key IKeyPair
    ) Microsoft
        .DevTunnels
        .Ssh
        .Buffer {
        let sessionId[]?uint8 = Session.SessionId
        if sessionId == nil {
            throw InvalidOperationException("Session ID not initialized.")
        }
        var writer = SshDataWriter{}
        writer.WriteBinary(sessionId)
        writer.Write(AuthenticationRequestMessage.MessageNumber)
        writer.Write(requestMessage.Username ?? string.Empty, Encoding.UTF8)
        writer.Write(requestMessage.ServiceName ?? string.Empty, Encoding.ASCII)
        writer.Write(AuthenticationMethods.PublicKey, Encoding.ASCII)
        writer.Write(true)
        writer.Write(requestMessage.KeyAlgorithmName!!, Encoding.ASCII)
        writer.WriteBinary(requestMessage.PublicKey)
        let signer = algorithm.CreateSigner(key)
        let signature = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
        signer.Sign(writer.ToBuffer(), signature)
        return algorithm.CreateSignatureData(signature)
    }

    protected open override func Dispose(disposing bool) {
        if disposing {
            try {
                disposeCancellationSource.Cancel()
                disposeCancellationSource.Dispose()
            } catch (ObjectDisposedException) { }
        }
        base.Dispose(disposing)
    }

    shared {
        const Name string = "ssh-userauth"
    }
}
