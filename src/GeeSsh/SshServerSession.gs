// Copyright (c) Microsoft. All rights reserved.

package GeeSsh

import GeeSsh.Messages
import GeeSsh.Services
import System
import System.Collections.Generic
import System.Diagnostics
import System.Threading
import System.Threading.Tasks

@file: DefineSymbol("TRACE")

/// The server side of an SSH session. Extends the base `SshSession` class
/// to support host authentication.
open class SshServerSession : SshSession {
    private let reconnectableSessions ICollection[SshServerSession]?

    /// Constructs a new server session.
    /// @param config Session configuration.
    /// @param trace Trace source for the session.
    convenience init(config SshSessionConfiguration, trace TraceSource) {
        init(config, nil, trace)
    }

    /// Constructs a new server session that is optionally capable of reconnecting.
    /// @param config Session configuration.
    /// @param reconnectableSessions Collection that tracks server sessions
    /// available for reconnection.
    /// @param trace Trace source for the session.
    init(
        config SshSessionConfiguration?,
        reconnectableSessions ICollection[SshServerSession]?,
        trace TraceSource
    ) : base(config, trace) {
        if config == nil {
            throw ArgumentNullException("config")
        }
        let enableReconnect = config.ProtocolExtensions.Contains(SshProtocolExtensionNames.SessionReconnect)
        if enableReconnect && reconnectableSessions == nil {
            throw ArgumentException(
                "When reconnect is enabled, server sessions require a reference to a " +
                    "shared collection to track reconnectable sessions.",
                "reconnectableSessions"
            )
        } else if !enableReconnect && reconnectableSessions != nil {
            throw ArgumentException(
                "When reconnect is not enabled, the reconnectable sessions collection " + "is not applicable.",
                "reconnectableSessions"
            )
        }
        this.reconnectableSessions = reconnectableSessions
    }

    /// Gets or sets credentials and/or credential callbacks for authenticating the session.
    private var _credentials SshServerCredentials = SshServerCredentials()

    prop Credentials SshServerCredentials {
        get {
            return _credentials
        }
        set {
            _credentials = value
        }
    }

    /// Event raised after the server has successfully authenticated the client.
    /// @remarks This event may be used to trigger a server-initiated action after the client
    /// has authenticated.
    event ClientAuthenticated EventHandler[EventArgs]

    /// Event raised when the server session is reconnected.
    event Reconnected EventHandler[EventArgs]

    private func RaiseReconnected() {
        Reconnected?(this, EventArgs.Empty)
    }

    /// Handles an incoming message. Can be overridden by subclasses to handle additional
    /// message types that are registered via (cref:SshSessionConfiguration.Messages).
    protected open override func HandleMessageAsync(message SshMessage, cancellation CancellationToken) Task {
        return switch message {
            case m is ServiceRequestMessage: HandleMessageAsync(m, cancellation)
            case m is SessionRequestMessage: HandleMessageAsync(m, cancellation)
            default: base.HandleMessageAsync(message, cancellation)
        }
    }

    private async func HandleMessageAsync(message ServiceRequestMessage, cancellation CancellationToken) {
        let service SshService? = ActivateService(message.ServiceName ?? string.Empty)
        if service != nil {
            await SendMessageAsync(ServiceAcceptMessage{ServiceName: message.ServiceName}, cancellation).ConfigureAwait(
                false
            )
        } else {
            throw SshConnectionException(
                "Service \"${message.ServiceName}\" not available.",
                SshDisconnectReason.ServiceNotAvailable
            )
        }
    }

    /// Handles server-specific session requests.
    internal open override async func HandleMessageAsync(
        message SessionRequestMessage,
        cancellation CancellationToken
    ) {
        if message.RequestType == SshSession.ExtensionRequestTypes.SessionReconnect &&
            this.Config.ProtocolExtensions.Contains(SshProtocolExtensionNames.SessionReconnect) {
            let reconnectRequest = message.ConvertTo[SessionReconnectRequestMessage]()
            await this.ReconnectAsync(reconnectRequest, cancellation).ConfigureAwait(false)
            // ReconnectAsync() handles sending the response message.
            return
        }
        await base.HandleMessageAsync(message, cancellation).ConfigureAwait(false)
    }

    /// Raises the ClientAuthenticated event.
    internal func HandleClientAuthenticated() {
        ClientAuthenticated?(this, EventArgs.Empty)
    }

    /// Adds this session to the list of server sessions that are available
    /// for reconnection.
    internal open override async func EnableReconnectAsync(cancellation CancellationToken) {
        await base.EnableReconnectAsync(cancellation).ConfigureAwait(false)
        lock this.reconnectableSessions!! {
            if !this.reconnectableSessions!!.Contains(this) {
                this.reconnectableSessions!!.Add(this)
            }
        }
    }

    internal open override func OnDisconnected() bool {
        if Reconnecting {
            // Prevent closing the session while reconnecting.
            return true
        }
        return base.OnDisconnected()
    }

    /// Attempts to reconnect the client to a disconnected server session.
    /// @remarks If reconnection is successful, the current server session is disposed because the client
    /// gets reconnected to a different server session.
    internal async func ReconnectAsync(
        reconnectRequest SessionReconnectRequestMessage,
        cancellation CancellationToken
    ) {
        if this.reconnectableSessions == nil {
            throw InvalidOperationException(
                "Disconnected sessions collection " + "should have been initialized when reconnect is enabled."
            )
        }
        let reconnectableSessions = this.reconnectableSessions
        // Try to find the requested server session in the list of available disconnected
        // server sessions, by validating the reconnect token.
        var reconnectSession SshServerSession? = nil
        lock reconnectableSessions {
            for reconnectableSession in reconnectableSessions {
                if reconnectableSession != this &&
                    VerifyReconnectToken(
                    reconnectableSession.SessionId!!,
                    SessionId!!,
                    reconnectRequest.ClientReconnectToken
                ) {
                    reconnectSession = reconnectableSession
                    reconnectableSessions.Remove(reconnectSession)
                    break
                }
            }
        }
        if reconnectSession == nil || reconnectSession.IsClosed {
            let message = "Requested reconnect session was not found " + "or the client's reconnect token was invalid."
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.ServerSessionReconnectFailed,
                "${this} reconnect rejected: " + message
            )
            await SendMessageAsync(
                SessionReconnectFailureMessage{
                    ReasonCode: SshReconnectFailureReason.SessionNotFound,
                    Description: message
                },
                cancellation
            ).ConfigureAwait(false)
            return
        }
        // Block new sends on the old session before capturing the messages to re-send, so that
        // any message sent during the handover is queued and sent after reconnecting.
        await reconnectSession.SetReconnectingAsync(true, cancellation).ConfigureAwait(false)
        let messagesToResend IList[SshMessage]? = reconnectSession.Protocol!!.GetSentMessages(
            reconnectRequest.LastReceivedSequenceNumber + uint64(1)
        )
        if messagesToResend == nil {
            // Messages are not available from requested sequence number.
            // Restore the current session protocol and put the old session back in the collection.
            // Messages queued since reconnecting started go to the old protocol, which keeps them
            // in order with later messages to be re-sent after a later reconnect.
            await reconnectSession.ContinueSendBlockedMessagesAfterReconnectAsync(CancellationToken.None)
                .ConfigureAwait(false)
            lock reconnectableSessions {
                reconnectableSessions.Add(reconnectSession)
            }
            let message = "Server is unable to re-send messages requested by the client."
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.ServerSessionReconnectFailed,
                "${this} reconnect rejected: " + message
            )
            await SendMessageAsync(
                SessionReconnectFailureMessage{
                    ReasonCode: SshReconnectFailureReason.ServerDroppedMessages,
                    Description: message
                },
                cancellation
            ).ConfigureAwait(false)
            return
        }
        try {
            let reconnectToken = CreateReconnectToken(reconnectSession.SessionId!!, SessionId!!)
            await SendMessageAsync(
                SessionReconnectResponseMessage{
                    ServerReconnectToken: reconnectToken,
                    LastReceivedSequenceNumber: reconnectSession.Protocol!!.LastIncomingSequence
                },
                cancellation
            ).ConfigureAwait(false)
            // Ensure the old connection is disconnected before switching over to the new one.
            reconnectSession.Protocol!!.Dispose()
            while reconnectSession.IsConnected {
                await Task.Delay(5, cancellation).ConfigureAwait(false)
            }
            // Move this session's protocol instance over to the reconnected session.
            reconnectSession.Protocol = Protocol
            reconnectSession.Protocol!!.KeyExchangeService = reconnectSession.GetService[KeyExchangeService]()
            reconnectSession.Protocol!!.TraceChannelData = reconnectSession.Config.TraceChannelData
            Protocol = nil
            // Re-send the lost messages that the client requested.
            for message in messagesToResend {
                await reconnectSession.Protocol!!.SendMessageAsync(message, cancellation).ConfigureAwait(false)
            }
            // Send any messages that were queued while reconnecting, then clear the flag.
            await reconnectSession.ContinueSendBlockedMessagesAfterReconnectAsync(cancellation).ConfigureAwait(false)
            // Now this server session is invalid because the client reconnected to another one.
            Dispose(SshConnectionException("Reconnected.", SshDisconnectReason.None))
        } finally {
            reconnectSession.Reconnecting = false
        }
        lock reconnectableSessions {
            reconnectableSessions.Add(reconnectSession)
        }
        reconnectSession.Metrics.AddReconnection()
        // Restart the message loop for the reconnected session.
        reconnectSession.ProcessMessages()
        Trace.TraceEvent(
            TraceEventType.Information,
            SshTraceEventIds.ServerSessionReconnecting,
            "${this} reconnected $reconnectSession. Re-sent ${messagesToResend.Count} dropped messages."
        )
        // Notify event listeners about the successful reconnection.
        reconnectSession.RaiseReconnected()
    }

    protected open override func Dispose(disposing bool) {
        if disposing {
            if this.reconnectableSessions != nil {
                lock this.reconnectableSessions {
                    this.reconnectableSessions.Remove(this)
                }
            }
        }
        base.Dispose(disposing)
    }
}
