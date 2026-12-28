// Copyright (c) Microsoft. All rights reserved.

package GeeSsh

import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Linq
import System.Threading
import System.Threading.Tasks
import GeeSsh.Events
import GeeSsh.Messages
import GeeSsh.Services
import GeeSsh.Algorithms
import GeeSsh.IO

@file: DefineSymbol("TRACE")

/// The client side of an SSH session. Extends the base `SshSession` class
/// to support client authentication.
open class SshClientSession : SshSession {
    private var clientAuthCompletionSource TaskCompletionSource[bool]?
    private let serviceRequests Dictionary[string, TaskCompletionSource[bool]]

    init(config SshSessionConfiguration, trace TraceSource) : base(config, trace) {
        this.serviceRequests = Dictionary[string, TaskCompletionSource[bool]]()
    }

    /// Attempts to authenticate both the server and client.
    /// @returns True if authentication succeeded, false if it failed.
    /// @remarks This method must be called only after encrypting the session. It is equivalent
    /// to calling both (cref:AuthenticateServerAsync(CancellationToken)) and
    /// (cref:AuthenticateClientAsync(SshClientCredentials, CancellationToken)),
    /// and waiting on both results.
    async func AuthenticateAsync(
        clientCredentials SshClientCredentials,
        cancellation CancellationToken = default(CancellationToken)
    ) bool {
        let serverAuthenticated = await AuthenticateServerAsync(cancellation).ConfigureAwait(false)
        if !serverAuthenticated {
            return false
        }
        let clientAuthenticated = await AuthenticateClientAsync(clientCredentials, cancellation).ConfigureAwait(false)
        if !clientAuthenticated {
            return false
        }
        return true
    }

    /// Triggers server authentication by invoking the (cref:SshSession.Authenticating)
    /// event with the verified server host key.
    /// @returns True if server host key was validated by an event listener, else false.
    /// @remarks This method must be called only after encrypting the session. It does not wait for any
    /// further message exchange with the server, since the server host key would have already
    /// been obtained during the key-exchange.
    async func AuthenticateServerAsync(cancellation CancellationToken = default(CancellationToken)) bool {
        let kexService = GetService[KeyExchangeService]()
        if kexService?.HostKey == nil {
            throw InvalidOperationException("Encrypt the session first.")
        }
        try {
            // Raise an Authenticating event that allows handlers to do verification
            // of the host key and return a principal for the server.
            Principal = await HandleAuthenticatingAsync(
                SshAuthenticatingEventArgs(SshAuthenticationType.ServerPublicKey, publicKey: kexService.HostKey),
                cancellation
            ).ConfigureAwait(false)
        } catch (ex Exception) {
            Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.AuthenticationException, ex.ToString())
            rethrow
        }
        if Principal == nil {
            await CloseAsync(SshDisconnectReason.HostKeyNotVerifiable).ConfigureAwait(false)
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.ServerAuthenticationFailed,
                "${this} server authentication failed."
            )
            return false
        }
        Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.SessionAuthenticated, "${this} server authenticated.")
        return true
    }

    /// Performs client authentication by sending the configured public key or
    /// password credential to the server and waiting for a response.
    /// @returns True if authentication was successful, else false.
    /// @remarks This method must be called only after encrypting the session.
    async func AuthenticateClientAsync(
        clientCredentials SshClientCredentials,
        cancellation CancellationToken = default(CancellationToken)
    ) bool {
        let completionSource = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        await AuthenticateClientAsync(clientCredentials, completionSource, cancellation).ConfigureAwait(false)
        return await completionSource.Task.WaitAsync(cancellation).ConfigureAwait(false)
    }

    /// Performs client authentication by sending the configured public key or
    /// password credential to the server. Returns the result later via a completion source.
    /// @param clientCredentials Client credentials and/or credential callbacks.
    /// @param completion Optional completion source that will be completed with the
    /// result of the client authentication, or with an exception if the session is disconnected
    /// before authentication completed.
    /// @param cancellation Optional cancellation token.
    /// @remarks This method must be called only after encrypting the session. It waits for the
    /// authentication request message to be sent, but does not directly wait for a response.
    /// In scenarios when client authentication is non-interactive, only a single credential
    /// is used, and it is expected to be always successful in non-exceptional conditions,
    /// then this method may reduce the time required to establish a secure session by not
    /// blocking on the authentication result before sending additional messages such as
    /// channel open requests. If the authentication fails then those additional requests
    /// would likely fail also, and in that case waiting on the authentication completion
    /// may reveal the reason.
    async func AuthenticateClientAsync(
        clientCredentials SshClientCredentials?,
        completion TaskCompletionSource[bool]?,
        cancellation CancellationToken = default(CancellationToken)
    ) {
        if clientCredentials == nil {
            throw ArgumentNullException("clientCredentials")
        }
        this.clientAuthCompletionSource = completion
        var authService AuthenticationService? = GetService[AuthenticationService]()
        if authService == nil {
            let serviceRequestMessage = ServiceRequestMessage{ServiceName: AuthenticationService.Name}
            await SendMessageAsync(serviceRequestMessage, cancellation).ConfigureAwait(false)
            // Assume the service request is accepted, without waiting for an accept message.
            // (If not, the following auth requests will fail anyway.)
            authService = ActivateService[AuthenticationService]()
        }
        await authService.AuthenticateClientAsync(clientCredentials, cancellation).ConfigureAwait(false)
    }

    /// Sends a request for a service and waits for a response.
    /// @param serviceName Name of the service to be requested.
    /// @param cancellation Optional cancellation token.
    /// @returns A task that completes when the service request has been accepted.
    /// @remarks If the server does not accept the service request, it will disconnect the session.
    async func RequestServiceAsync(serviceName string, cancellation CancellationToken = default(CancellationToken)) {
        var completion TaskCompletionSource[bool]
        var sendRequest = false
        lock this.serviceRequests {
            if !this.serviceRequests.TryGetValue(serviceName, out completion) {
                completion = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
                this.serviceRequests.Add(serviceName, completion)
                sendRequest = true
            }
        }
        if sendRequest {
            try {
                await SendMessageAsync(ServiceRequestMessage{ServiceName: serviceName}, cancellation).ConfigureAwait(
                    false
                )
            } catch (ex Exception) {
                // Allow a later request for the same service to retry sending.
                lock this.serviceRequests {
                    this.serviceRequests.Remove(serviceName)
                }
                completion.TrySetException(ex)
                rethrow
            }
        }
        await completion.Task.WaitAsync(cancellation).ConfigureAwait(false)
    }

    internal open override func OnClosed(ex Exception) {
        FailServiceRequests(ex)
        base.OnClosed(ex)
    }

    private func FailServiceRequests(ex Exception) {
        var pendingRequests[]TaskCompletionSource[bool]
        lock this.serviceRequests {
            pendingRequests = this.serviceRequests.Values.ToArray()
            this.serviceRequests.Clear()
        }
        for completion in pendingRequests {
            completion.TrySetException(ex)
        }
    }

    internal func HandleMessageAsync(message ServiceAcceptMessage, cancellation CancellationToken) Task {
        var completion TaskCompletionSource[bool]? = nil
        lock this.serviceRequests {
            this.serviceRequests.TryGetValue(message.ServiceName ?? string.Empty, out completion)
        }
        completion?.TrySetResult(true)
        return Task.CompletedTask
    }

    /// Handles an incoming message. Can be overridden by subclasses to handle additional
    /// message types that are registered via (cref:SshSessionConfiguration.Messages).
    protected open override func HandleMessageAsync(message SshMessage, cancellation CancellationToken) Task {
        return switch message {
            case m is ServiceAcceptMessage: HandleMessageAsync(m, cancellation)
            default: base.HandleMessageAsync(message, cancellation)
        }
    }

    internal func OnAuthenticationComplete(isSuccess bool) {
        if isSuccess {
            Trace.TraceEvent(
                TraceEventType.Verbose,
                SshTraceEventIds.SessionAuthenticated,
                "${this} client authenticated."
            )
        } else {
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.ClientAuthenticationFailed,
                "${this} client authentication failed"
            )
        }
        this.clientAuthCompletionSource?.TrySetResult(isSuccess)
        this.clientAuthCompletionSource = nil
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    open override async func OpenChannelAsync(
        openMessage ChannelOpenMessage,
        initialRequest ChannelRequestMessage?,
        cancellation CancellationToken = default(CancellationToken)
    ) SshChannel {
        let connectionService ConnectionService? = GetService[ConnectionService]()
        if connectionService == nil {
            // Authentication must have been skipped, meaning there was no
            // connection service request sent yet. Send it now, and assume
            // it is accepted without waiting for a response.
            await SendMessageAsync(
                ServiceRequestMessage{ServiceName: ConnectionService.Name},
                cancellation
            ).ConfigureAwait(false)
        }
        return await base.OpenChannelAsync(openMessage, initialRequest, cancellation).ConfigureAwait(false)
    }

    internal open override func OnDisconnected() bool {
        if Reconnecting {
            Reconnecting = false
            return false
        }
        return base.OnDisconnected()
    }

    /// Call instead of (cref:SshSession.ConnectAsync) to reconnect to a prior session
    /// instead of connecting a new session.
    /// @exception InvalidOperationException Reconnect was not enabled
    /// for the session.
    /// @exception SshConnectionException There was a problem connecting to or
    /// communicating with the server; retrying may still succeed if connectivity is
    /// restored.
    /// @exception SshReconnectException Reconnect failed for some reason other than a
    /// communication issue: see the (cref:SshReconnectException.FailureReason) property
    /// of the exception. Retrying is unlikely to succeed, unless the specific error condition
    /// can be addressed.
    async func ReconnectAsync(stream Stream, cancellation CancellationToken = default(CancellationToken)) {
        Trace.TraceEvent(
            TraceEventType.Verbose,
            SshTraceEventIds.ClientSessionStartReconnecting,
            "${this} attempting to reconnect..."
        )
        if this.IsClosed {
            throw ObjectDisposedException("SshClientSession")
        } else if this.IsConnected {
            throw InvalidOperationException("${this} already connected.")
        }
        let protocol = Protocol ?? throw ObjectDisposedException("SshClientSession")
        lock protocol {
            if Reconnecting {
                throw InvalidOperationException("${this} already reconnecting.")
            }
            Reconnecting = true
        }
        try {
            await this.ReconnectInternalAsync(stream, cancellation).ConfigureAwait(false)
        } catch (Exception) {
            // Send any messages queued during the failed attempt on the restored protocol, which
            // keeps them in order with later messages to be re-sent after a later reconnect.
            await ContinueSendBlockedMessagesAfterReconnectAsync(CancellationToken.None).ConfigureAwait(false)
            rethrow
        } finally {
            Reconnecting = false
        }
    }

    private async func ReconnectInternalAsync(stream Stream, cancellation CancellationToken) {
        let previousSessionId[]?uint8 = SessionId
        let previousProtocolInstance SshProtocol? = this.Protocol
        let kexService KeyExchangeService? = GetService[KeyExchangeService]()
        let previousHostKey IKeyPair? = kexService?.HostKey
        if previousSessionId == nil ||
            previousProtocolInstance == nil ||
            kexService == nil ||
            previousHostKey == nil ||
            previousProtocolInstance.Extensions?.ContainsKey(SshProtocolExtensionNames.SessionReconnect) != true {
            throw InvalidOperationException("Reconnect was not enabled for this session.")
        }
        var newSessionId[]uint8
        var reconnectToken Buffer
        try {
            // Reconnecting will temporarily create a new session ID.
            SessionId = nil
            await ConnectAsync(stream, cancellation).ConfigureAwait(false)
            let algorithms SshSessionAlgorithms? = Algorithms
            if SessionId == nil || algorithms == nil || algorithms.Signer == nil {
                throw SshConnectionException(
                    if IsClosed {
                        "Connection lost while encrypting."
                    } else {
                        "Session is not encrypted."
                    }
                )
            }
            // Ensure the client is not reconnecting to a different server.
            let newHostKey IKeyPair? = kexService.HostKey
            if newHostKey == nil || !newHostKey.GetPublicKeyBytes().Equals(previousHostKey.GetPublicKeyBytes()) {
                let message = "The server host key is different."
                Trace.TraceEvent(
                    TraceEventType.Warning,
                    SshTraceEventIds.ClientSessionReconnectFailed,
                    "${this} reconnection failed: " + message
                )
                throw SshReconnectException(message, SshReconnectFailureReason.DifferentServerHostKey)
            }
            newSessionId = SessionId!!
            reconnectToken = CreateReconnectToken(previousSessionId, newSessionId)
        } catch (Exception) {
            // Restore the previous protocol instance so reconnect may be attempted again.
            Protocol = previousProtocolInstance
            base.OnDisconnected()
            rethrow
        } finally {
            // Restore the previous session ID and host key for the reconnected session.
            SessionId = previousSessionId
            kexService.HostKey = previousHostKey
        }
        let successOrFailure = await RequestAsync[SessionReconnectResponseMessage, SessionReconnectFailureMessage](
            SessionReconnectRequestMessage{
                RequestType: SshSession.ExtensionRequestTypes.SessionReconnect,
                ClientReconnectToken: reconnectToken,
                LastReceivedSequenceNumber: previousProtocolInstance.LastIncomingSequence,
                WantReply: true
            },
            cancellation
        ).ConfigureAwait(false)
        if successOrFailure.Success == nil {
            let failure = successOrFailure.Failure
            let reason = failure?.ReasonCode ?? SshReconnectFailureReason.UnknownServerFailure
            let message = failure?.Description ?? "The server rejected the reconnect request."
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.ClientSessionReconnectFailed,
                "${this} reconnection failed: " + message
            )
            // Restore the previous protocol instance so reconnect may be attempted again.
            Protocol = previousProtocolInstance
            throw SshReconnectException(message, reason)
        }
        let response = successOrFailure.Success
        if !VerifyReconnectToken(previousSessionId, newSessionId, response!!.ServerReconnectToken) {
            let message = "Server's reconnect token is invalid."
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.ClientSessionReconnectFailed,
                "${this} reconnection failed: " + message
            )
            throw SshReconnectException(message, SshReconnectFailureReason.InvalidServerReconnectToken)
        }
        Trace.TraceEvent(
            TraceEventType.Information,
            SshTraceEventIds.ClientSessionReconnecting,
            "${this} reconnect request was accepted by the server."
        )
        // Re-send lost messages.
        let messagesToResend IList[SshMessage]? = previousProtocolInstance.GetSentMessages(
            response!!.LastReceivedSequenceNumber + uint64(1)
        )
        if messagesToResend == nil {
            let message = "Client is unable to re-send messages requested by the server."
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.ClientSessionReconnectFailed,
                "${this} reconnection failed: " + message
            )
            throw SshReconnectException(message, SshReconnectFailureReason.ClientDroppedMessages)
        }
        let protocol = Protocol ?? throw ObjectDisposedException("SshClientSession")
        var count = 0
        for message in messagesToResend {
            await protocol.SendMessageAsync(message, cancellation).ConfigureAwait(false)
            count++
        }
        await ContinueSendBlockedMessagesAfterReconnectAsync(cancellation).ConfigureAwait(false)
        // Now the session is fully reconnected!
        previousProtocolInstance.Dispose()
        Metrics.AddReconnection()
        Trace.TraceEvent(
            TraceEventType.Information,
            SshTraceEventIds.ClientSessionReconnecting,
            "${this} reconnected. Re-sent $count dropped messages."
        )
    }

    protected open override func Dispose(disposing bool) {
        if disposing {
            this.clientAuthCompletionSource?.TrySetException(SshConnectionException("Connection closed."))
            this.clientAuthCompletionSource = nil
            FailServiceRequests(
                ClosedException as SshConnectionException ??
                    SshConnectionException("${GetType().Name} disposed.", ClosedException)
            )
        }
        base.Dispose(disposing)
    }
}
