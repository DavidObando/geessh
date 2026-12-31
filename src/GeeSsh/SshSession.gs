package GeeSsh

import System
import System.Collections.Concurrent
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Linq
import System.Security.Claims
import System.Threading
import System.Threading.Tasks
import GeeSsh.Events
import GeeSsh.IO
import GeeSsh.Messages
import GeeSsh.Metrics
import GeeSsh.Services
import GeeSsh.Algorithms

@file: DefineSymbol("TRACE")

/// Base class for an SSH server or client connection; coordinates high-level SSH
/// protocol details and dispatches messages to registered internal services.
/// Enables opening and accepting `SshChannel` instances.
@DebuggerDisplay("{ToString(),nq}")
open class SshSession : IDisposable {
    private let blockedMessages ConcurrentQueue[SshMessage] = ConcurrentQueue[SshMessage]()
    private let blockedMessagesSemaphore SemaphoreSlim = SemaphoreSlim(1)
    private let sessionRequestSemaphore SemaphoreSlim = SemaphoreSlim(1)
    private let services ConcurrentDictionary[Type, SshService] = ConcurrentDictionary[Type, SshService]()
    private var kexService KeyExchangeService?
    private var connectCompletionSource TaskCompletionSource[bool]?
    private let disposeCancellationSource CancellationTokenSource = CancellationTokenSource()
    private let requestHandlers ConcurrentQueue[IRequestHandler] = ConcurrentQueue[IRequestHandler]()
    private let taskChain TaskChain
    private var versionExchangeTask Task?
    private var closedException Exception?
    internal prop ClosedException Exception? -> this.closedException
    private var sessionNumber int32
    private var keepAliveTimer Timer?
    private var keepAliveResponseReceived bool = false
    private var keepAliveFailureCount int32
    private var keepAliveSuccessCount int32

    /// Constructs a new SSH session.
    /// @remarks This is internal because consumers of the API should be constructing
    /// `SshServerSession`/`SshClientSession` or `MultiChannelStream` instead.
    internal init(config SshSessionConfiguration?, trace TraceSource?) {
        Metrics = SessionMetrics()
        if config == nil {
            throw ArgumentNullException("config")
        }
        if trace == nil {
            throw ArgumentNullException("trace")
        }
        Config = config
        Trace = trace
        this.taskChain = TaskChain(Trace)
        this.sessionNumber = (SshSession.sessionCounter += 1)
        if !Config.KeyExchangeAlgorithms.Any((a KeyExchangeAlgorithm?) -> a != nil) {
            if Config.EncryptionAlgorithms.Count > 0 && !Config.EncryptionAlgorithms.Contains(nil) {
                throw InvalidOperationException("Encryption requires a key-exchange algorithm to be configured.")
            } else if Config.HmacAlgorithms.Count > 0 && !Config.HmacAlgorithms.Contains(nil) {
                throw InvalidOperationException("HMAC requires a key-exchange algorithm to be configured.")
            } else if Config.PublicKeyAlgorithms.Count > 0 && !Config.PublicKeyAlgorithms.Contains(nil) {
                throw InvalidOperationException(
                    "Host authentication requires a key-exchange algorithm to be configured."
                )
            }
            // No key exchange, no encryption, no HMAC.
            this.kexService = nil
            ActivateService[ConnectionService]()
        } else {
            this.kexService = ActivateService[KeyExchangeService]()
        }
        this.Config.ConfigurationChanged += OnConfigurationChanged
    }

    prop Config SshSessionConfiguration {
        get;
    }

    prop Services IEnumerable[SshService] -> this.services.Values
    prop Channels ICollection[SshChannel] -> GetService[ConnectionService]()?.Channels ?? Array.Empty[SshChannel]()

    prop IsConnected bool {
        get;
        private set;
    }

    prop IsClosed bool {
        get;
        private set;
    }

    prop Trace TraceSource {
        get;
    }

    /// Gets an object that reports current and cumulative measurements about the session.
    prop Metrics SessionMetrics {
        get;
    }

    prop RemoteVersion SshVersionInfo? {
        get;
        private set;
    }

    prop SessionId []?uint8 {
        get;
        internal set;
    }

    /// Event that is raised when a client or server is requesting authentication.
    /// @remarks See (cref:SshAuthenticationType) for a description of the different authentication
    /// methods and how they map to the event-args object.
    ///
    /// After validating the credentials, the event handler must set the
    /// (cref:SshAuthenticatingEventArgs.AuthenticationTask) property to a task that
    /// resolves to a principal object to indicate successful authentication. That principal will
    /// then be associated with the session as the (cref:Principal) property.
    event Authenticating EventHandler[SshAuthenticatingEventArgs]

    event Request EventHandler[SshRequestEventArgs[SessionRequestMessage]]
    event ChannelOpening EventHandler[SshChannelOpeningEventArgs]
    event Closed EventHandler[SshSessionClosedEventArgs]

    /// Event raised when one of the (cref:SshService) types from
    /// (cref:SshSessionConfiguration.Services) is instantiated.
    event ServiceActivated EventHandler[SshService]

    /// Event raised to report connection progress.
    event ReportProgress EventHandler[SshReportProgressEventArgs]

    /// Event raised when a reconnectable session is disconnected but not closed.
    /// @remarks When reconnect is enabled, a disconnected session does not get automatically closed
    /// (disposed).
    /// This event is NOT raised when a session is permanently closed (either because reconnect
    /// is not enabled or the connection failed too early for reconnection to be set up).
    event Disconnected EventHandler[EventArgs]

    /// Event is raised when a keep-alive request is sent but no response is received
    event KeepAliveFailed EventHandler[SshKeepAliveEventArgs]

    /// Event is raised when a keep-alive response is received
    event KeepAliveSucceeded EventHandler[SshKeepAliveEventArgs]

    /// Gets the set of protocol extensions (and their values) enabled for the current session.
    /// @remarks Populated only after an (optional) ExtensionInfoMessage is received from the other side.
    prop ProtocolExtensions IReadOnlyDictionary[string, string]? -> Protocol?.Extensions

    /// Gets a principal containing claims about the server or client on the
    /// other end of the session, or null if the session is not authenticated.
    /// @remarks This property is initially null for an unauthenticated session. On
    /// successful authentication, the session Authenticating event handler
    /// provides a Task that returns a principal that is stored here.
    prop Principal ClaimsPrincipal? {
        get;
        internal set;
    }

    internal prop Protocol SshProtocol?
    private var disposed int32
    internal prop Reconnecting bool
    internal prop Algorithms SshSessionAlgorithms? -> Protocol?.Algorithms

    private func OnConfigurationChanged(sender object?, e EventArgs) {
        let protocol SshProtocol? = Protocol
        if protocol != nil {
            protocol.TraceChannelData = Config.TraceChannelData
        }
    }

    /// Gets a session service by type, or null if the service is not configured or activated.
    /// @typeparam T A subclass of (cref:SshService).
    func GetService[T SshService]() T? {
        this.services.TryGetValue(typeof(T), out var service)
        return cast[T?](service)
    }

    /// Gets a session service by type, activating it if necessary.
    /// @typeparam T A subclass of (cref:SshService).
    /// @exception KeyNotFoundException The service type is not configured.
    func ActivateService[T SshService]() T {
        let serviceConfig = Config.Services[typeof(T)]
        return cast[T](ActivateService(typeof(T), serviceConfig))
    }

    internal func ActivateService(serviceName string?) SshService? {
        if serviceName == nil {
            throw ArgumentNullException("serviceName")
        }
        if IsClosed {
            throw ObjectDisposedException("SshSession")
        }
        let (serviceType, serviceConfig) = ServiceActivationAttribute.FindService(
            Config.Services,
            (a ServiceActivationAttribute) -> a.ServiceRequest == serviceName
        )
        if serviceType == cast[Type?](nil) {
            return nil
        }
        return ActivateService(serviceType!!, serviceConfig)
    }

    internal func ActivateService(serviceType Type, serviceConfig object?) SshService {
        var service SshService
        var activated = false
        lock this.disposeCancellationSource {
            if IsClosed {
                throw ObjectDisposedException("SshSession")
            }
            service = this.services.GetOrAdd(
                serviceType,
                (t Type) -> {
                    activated = true
                    return SshService.Activate(this, t, serviceConfig)
                }
            )
        }
        if activated {
            ServiceActivated?(this, service)
        }
        return service
    }

    internal func UnregisterService[T SshService]() bool {
        if this.services.TryRemove(typeof(T), out var service) {
            service?.Dispose()
            return true
        } else {
            return false
        }
    }

    /// Called immediately after the connection is opened. Sends the local SSH protocol
    /// version, and reads the remote version.
    private async func ExchangeVersionsAsync(cancellation CancellationToken) {
        this.OnReportProgress(Progress.StartingProtocolVersionExchange)
        let writeTask = Protocol!!.WriteProtocolVersionAsync(LocalVersion.ToString(), cancellation)
        let readTask = Protocol!!.ReadProtocolVersionAsync(cancellation)
        // Don't wait for and verify the other side's version info yet.
        // Instead create a task that can be awaited later.
        this.versionExchangeTask = Task.Run(
            async () -> {
                let remoteVersion = await readTask.ConfigureAwait(false)
                Trace.TraceEvent(
                    TraceEventType.Verbose,
                    SshTraceEventIds.ProtocolVersion,
                    "Local version: $LocalVersion, remote version: $remoteVersion"
                )
                var errorMessage string
                if SshVersionInfo.TryParse(remoteVersion, out var remoteVersionInfo) {
                    RemoteVersion = remoteVersionInfo
                    if remoteVersionInfo!!.ProtocolVersion.Major == 2 &&
                        remoteVersionInfo!!.ProtocolVersion.Minor == 0 {
                        return
                    }
                    errorMessage = "Remote SSH version ${remoteVersionInfo!!.ProtocolVersion} is " +
                        "not supported. This library only supports SSH v2.0."
                } else {
                    errorMessage = "Could not parse remote SSH version: $remoteVersion"
                }
                await this
                    .CloseAsync(
                        SshDisconnectReason.ProtocolVersionNotSupported,
                        SshConnectionException(errorMessage, SshDisconnectReason.ProtocolVersionNotSupported)
                    )
                    .ConfigureAwait(false)
            },
            this.disposeCancellationSource.Token
        )
        await writeTask.ConfigureAwait(false)
    }

    /// Called immediately after version exchange. Starts the key exchange,
    /// then processes messages until new keys are established. If there's an error
    /// setting up the encryption, it will be thrown as an exception.
    private async func EncryptAsync(cancellation CancellationToken) {
        let protocol SshProtocol? = Protocol
        if protocol == nil {
            throw ObjectDisposedException("SshSession")
        }
        await protocol.ConsiderReExchangeAsync(initial: true, cancellation).ConfigureAwait(false)
        // Ensure the protocol version has been received before receiving any messages.
        await this.versionExchangeTask!!.WaitAsync(cancellation).ConfigureAwait(false)
        this.OnReportProgress(Progress.CompletedProtocolVersionExchange)
        IsConnected = true
        this.OnReportProgress(Progress.StartingKeyExchange)
        var message SshMessage? = nil
        while !IsClosed && Protocol?.Algorithms == nil && !(message is DisconnectMessage) {
            message = await ReceiveAndHandleOneMessageAsync(cancellation).ConfigureAwait(false)
            if message == nil {
                break
            }
        }
        if Protocol?.Algorithms == nil {
            let connectionException = this.closedException as SshConnectionException
            throw SshConnectionException(
                "Session closed while encrypting.",
                connectionException?.DisconnectReason ?? SshDisconnectReason.ConnectionLost,
                this.closedException
            )
        } else if Protocol!!.Algorithms!!.Cipher != nil {
            Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.SessionEncrypted, "${this} encrypted")
        }
        this.OnReportProgress(Progress.CompletedKeyExchange)
    }

    /// Limits the amount of time that ConnectAsync() may wait for the initial
    /// session handshake (version exchange).
    prop ConnectTimeout TimeSpan?

    /// Call after constructing an SshSession instance to bind to a stream and exchange
    /// initial messages with the remote peer. Waits for the protocol version exchange and
    /// key exchange; additional message processing is kicked off as a background task chain.
    /// ```xmldoc
    /// <throws>SshConnectionException if the connection failed due to a protocol
    /// error.</throws>
    /// ```
    /// ```xmldoc
    /// <throws>TimeoutException if the ConnectTimeout property is set and the initial
    /// version exchange could not be completed within the timeout.</throws>
    /// ```
    async func ConnectAsync(stream Stream?, cancellation CancellationToken = default(CancellationToken)) {
        if stream == nil {
            throw ArgumentNullException("stream")
        }
        var startConnecting = false
        lock this.disposeCancellationSource {
            if IsClosed {
                throw ObjectDisposedException("SshSession")
            }
            if this.connectCompletionSource == nil {
                this.connectCompletionSource = TaskCompletionSource[bool](
                    TaskCreationOptions.RunContinuationsAsynchronously
                )
                startConnecting = true
            }
        }
        if !startConnecting {
            await this.connectCompletionSource!!.Task.WaitAsync(cancellation).ConfigureAwait(false)
            return
        }
        Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.SessionConnecting, "${this} ConnectAsync")
        this.OnReportProgress(Progress.OpeningSshSessionConnection)
        this.closedException = nil
        Protocol = SshProtocol(stream, Config, Metrics, Trace)
        this.Protocol!!.KeyExchangeService = this.kexService
        this.Protocol!!.TraceChannelData = Config.TraceChannelData
        try {
            {
                using let connectCts = CancellationTokenSource.CreateLinkedTokenSource(
                    cancellation,
                    this.disposeCancellationSource.Token
                )
                if (ConnectTimeout != nil) {
                    {
                        using let timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(connectCts.Token)
                        timeoutCts.CancelAfter(ConnectTimeout!!)
                        try {
                            await ExchangeVersionsAsync(timeoutCts.Token).ConfigureAwait(false)
                        } catch (OperationCanceledException) when !cancellation.IsCancellationRequested {
                            throw TimeoutException()
                        }
                    }
                } else {
                    await ExchangeVersionsAsync(connectCts.Token).ConfigureAwait(false)
                }
                if this.kexService != nil {
                    // Also sends extension info immediately after encrypting.
                    await EncryptAsync(connectCts.Token).ConfigureAwait(false)
                } else {
                    // When there's no key-exchange service configured, send a key-exchange init message
                    // that specifies "none" for all algorithms.
                    await SendMessageAsync(KeyExchangeInitMessage.None, connectCts.Token).ConfigureAwait(false)
                    // When encrypting, the key-exchange step will wait on the version-exchange.
                    // When not encrypting, it must be directly awaited.
                    await this.versionExchangeTask!!.WaitAsync(connectCts.Token).ConfigureAwait(false)
                    this.OnReportProgress(Progress.CompletedProtocolVersionExchange)
                    IsConnected = true
                }
                // Implement KeepAlive
                StartKeepAliveTimer(this.disposeCancellationSource.Token)
            }
            this.connectCompletionSource!!.TrySetResult(true)
            this.OnReportProgress(Progress.OpenedSshSessionConnection)
        } catch (ocex OperationCanceledException) {
            this.connectCompletionSource?.TrySetCanceled(ocex.CancellationToken)
            rethrow
        } catch (ex Exception) {
            this.connectCompletionSource?.TrySetException(ex)
            rethrow
        }
        ProcessMessages()
        // Await the completion source in case it got set to an exception by Dispose().
        await this.connectCompletionSource!!.Task.ConfigureAwait(false)
    }

    internal func StartKeepAliveTimer(cancellation CancellationToken) {
        if Config.KeepAliveTimeoutInSeconds > 0 {
            keepAliveTimer = Timer(
                async func(state object?) void {
                    try {
                        if this.CanAcceptRequests {
                            if !this.keepAliveResponseReceived {
                                keepAliveSuccessCount = 0
                                keepAliveFailureCount++
                                Trace.TraceEvent(
                                    TraceEventType.Warning,
                                    SshTraceEventIds.KeepAliveResponseNotReceived,
                                    "Keep alive response not received."
                                )
                                KeepAliveFailed?(this, SshKeepAliveEventArgs(keepAliveFailureCount))
                            } else {
                                keepAliveFailureCount = 0
                                keepAliveSuccessCount++
                                KeepAliveSucceeded?(this, SshKeepAliveEventArgs(keepAliveSuccessCount))
                            }
                            this.keepAliveResponseReceived = false
                            let requestHandler = RequestHandler[
                                SessionRequestSuccessMessage,
                                SessionRequestFailureMessage
                            ]()
                            await sessionRequestSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
                            try {
                                this.requestHandlers.Enqueue(requestHandler)
                                await SendMessageAsync(
                                    SessionRequestMessage{
                                        RequestType: ExtensionRequestTypes.KeepAliveRequest,
                                        WantReply: true
                                    },
                                    cancellation
                                ).ConfigureAwait(false)
                            } finally {
                                sessionRequestSemaphore.TryRelease()
                            }
                        }
                    } catch (ex Exception) {
                        Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.KeepAliveFailed, ex.ToString())
                    } finally {
                        keepAliveTimer?.Change(
                            TimeSpan.FromSeconds(Config.KeepAliveTimeoutInSeconds),
                            Timeout.InfiniteTimeSpan
                        )
                    }
                },
                nil,
                TimeSpan.FromSeconds(Config.KeepAliveTimeoutInSeconds),
                Timeout.InfiniteTimeSpan
            )
        }
    }

    /// Checks whether the session is in a state that allows requests, such as session requests
    /// and open-channel requests.
    /// @remarks A session with disabled crypto (no key-exchange service) always allows requests. A
    /// session with enabled crypto does not allow requests until the first key-exchange has
    /// completed (algorithms are negotiated). If the negotiated algorithms enabled encryption,
    /// then the session must be authenticated (have a principal) before allowing requests.
    internal prop CanAcceptRequests bool -> this.kexService == nil ||
        (Protocol?.Algorithms != nil && (Protocol!!.Algorithms!!.Cipher == nil || Principal != nil))

    /// Called after the session encryption and authentication is established.
    /// Processes additional messages on the session until it closes.
    internal func ProcessMessages() {
        IsConnected = true
        let processMessagesTask = Task.Run(
            async () -> {
                while !IsClosed {
                    // ReceiveAndHandleOneMessageAsync() should not throw:
                    // it catches any exceptions, traces them, and closes the sesssion.
                    let message SshMessage? = await ReceiveAndHandleOneMessageAsync(
                        this.disposeCancellationSource.Token
                    ).ConfigureAwait(false)
                    if message == nil {
                        break
                    }
                    // Reset the keepAlive timer on any message received.
                    try {
                        keepAliveTimer?.Change(
                            TimeSpan.FromSeconds(Config.KeepAliveTimeoutInSeconds),
                            Timeout.InfiniteTimeSpan
                        )
                    } catch (ObjectDisposedException) {
                        // ignore if the timer is disposed
                    }
                    this.keepAliveResponseReceived = true
                }
                IsConnected = false
                return
            }
        )
    }

    protected async func ReceiveAndHandleOneMessageAsync(cancellation CancellationToken) SshMessage? {
        let protocol SshProtocol? = Protocol
        if protocol == nil {
            return nil
        }
        var message SshMessage?
        try {
            message = await protocol.ReceiveMessageAsync(cancellation).ConfigureAwait(false)
            if message == nil {
                await CloseAsync(SshDisconnectReason.ConnectionLost, "Connection lost.").ConfigureAwait(false)
                return nil
            }
        } catch (scex SshConnectionException) {
            if scex.DisconnectReason != SshDisconnectReason.ConnectionLost {
                Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.ReceiveMessageFailed, scex.ToString())
            }
            await CloseAsync(scex.DisconnectReason, scex).ConfigureAwait(false)
            return nil
        } catch (ex Exception) {
            Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.ReceiveMessageFailed, ex.ToString())
            await CloseAsync(SshDisconnectReason.ProtocolError, ex).ConfigureAwait(false)
            return nil
        }
        try {
            await HandleMessageAsync(message, cancellation).ConfigureAwait(false)
            return message
        } catch (scex SshConnectionException) {
            if scex.DisconnectReason != SshDisconnectReason.ConnectionLost {
                Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.HandleMessageFailed, scex.ToString())
            }
            await CloseAsync(scex.DisconnectReason, scex).ConfigureAwait(false)
            return nil
        } catch (ex Exception) {
            Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.HandleMessageFailed, ex.ToString())
            await CloseAsync(SshDisconnectReason.ProtocolError, ex).ConfigureAwait(false)
            return nil
        }
    }

    /// Sends a disconnect message to the other side with the given reason and message,
    /// then closes the session.
    async func CloseAsync(reason SshDisconnectReason, message string? = nil) {
        await CloseAsync(reason, message ?? string.Empty, nil).ConfigureAwait(false)
    }

    /// Sends a disconnect message to the other side with the given reason and
    /// exception message, then closes the session.
    async func CloseAsync(reason SshDisconnectReason, ex Exception?) {
        if ex == nil {
            throw ArgumentNullException("ex")
        }
        await CloseAsync(reason, ex.Message, ex).ConfigureAwait(false)
    }

    private async func CloseAsync(reason SshDisconnectReason, message string, ex Exception?) {
        var ex = ex
        // Capture the protocol reference atomically with IsConnected = false
        // to prevent a race where a concurrent reconnect replaces Protocol
        // before the old CloseAsync can disconnect it.
        var protocolToDisconnect SshProtocol?
        lock this.disposeCancellationSource {
            if IsClosed || !IsConnected {
                return
            }
            IsConnected = false
            protocolToDisconnect = Protocol
        }
        Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.SessionClosing, "${this} Close($reason, $message)")
        if reason != SshDisconnectReason.ConnectionLost {
            await TrySendDisconnectMessageAsync(DisconnectMessage(reason, message)).ConfigureAwait(false)
        } else if OnDisconnected() {
            // Keep the session in a disconnected (but not closed) state.
            protocolToDisconnect?.Disconnect()
            this.Trace.TraceEvent(
                TraceEventType.Information,
                SshTraceEventIds.SessionDisconnected,
                "${this} Disconnected."
            )
            Disconnected?(this, EventArgs.Empty)
            return
        }
        var closing bool
        lock this.disposeCancellationSource {
            this.closedException = ex
            closing = !IsClosed
            IsClosed = true
        }
        if closing {
            this.disposeCancellationSource.Cancel()
            ex ??= SshConnectionException(message, reason)
            this.GetService[ConnectionService]()?.Close(ex)
            OnClosed(ex)
            Closed?(this, SshSessionClosedEventArgs(reason, message, ex))
        }
        Dispose(true)
    }

    /// Invoked when the session is closed by `CloseAsync()` (or a received disconnect message),
    /// before the (cref:Closed) event is raised.
    internal open func OnClosed(ex Exception) { }

    /// Invoked when the session is closed because the connection was lost.
    /// (Not invoked when the session is closed for any other reason such as a protocol error
    /// or an intentional close by the application.)
    /// @returns True if the session may remain in a disconnected state, false if
    /// the session should be permanently closed.
    internal open func OnDisconnected() bool {
        this.connectCompletionSource = nil
        this.kexService?.AbortKeyExchange()
        if this.ProtocolExtensions?.ContainsKey(SshProtocolExtensionNames.SessionReconnect) != true {
            return false
        }
        return true
    }

    /// Immediately disposes the SSH session and the underlying transport stream.
    /// @remarks For graceful shutdown, call `CloseAsync()`, which sends a disconnect message
    /// to the other side before closing.
    func Dispose() {
        Dispose(true)
        GC.SuppressFinalize(this)
    }

    internal func Dispose(ex Exception) {
        this.closedException = ex
        Dispose()
    }

    protected open func Dispose(disposing bool) {
        let closedEx = this.closedException as SshConnectionException ??
            SshConnectionException("${GetType().Name} disposed.", this.closedException)
        if disposing {
            if !IsClosed {
                var closing bool
                lock this.disposeCancellationSource {
                    closing = !IsClosed
                    IsConnected = false
                    IsClosed = true
                }
                if closing {
                    this.disposeCancellationSource.Cancel()
                    Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.SessionClosing, "${this} Close()")
                    Closed?(this, SshSessionClosedEventArgs(closedEx.DisconnectReason, closedEx.Message, closedEx))
                }
            }
            // Run the teardown once. Dispose can be called concurrently, for example by the
            // application while the receive loop closes the session after a disconnection.
            if Interlocked.Exchange(&this.disposed, 1) != 0 {
                return
            }
            InvokeRequestHandler(nil, nil, closedEx)
            this.connectCompletionSource?.TrySetException(closedEx)
            if this.disposeCancellationSource.IsCancellationRequested {
                this.disposeCancellationSource.Dispose()
            }
            Metrics.Close()
            lock this.services {
                // Dispose the connection service before other services, to ensure
                // channels are disposed before services that work with them.
                for service in this.services.Values.OrderByDescending((s SshService) -> s is ConnectionService) {
                    service?.Dispose()
                }
                this.services.Clear()
            }
            this.kexService?.Dispose()
            this.keepAliveTimer?.Dispose()
            Protocol?.Dispose()
            Protocol = nil
            // SemaphoreSlim.Dispose() is not thread-safe and may cause WaitAsync(CancellationToken) not being cancelled
            // when SemaphoreSlim.Dispose is invoked immediately after CancellationTokenSource.Cancel.
            // See https://github.com/dotnet/runtime/issues/59639
            // SemaphoreSlim.Dispose() only disposes it's wait handle, which is not initialized unless its AvailableWaitHandle
            // property is read, which we don't use.
            // this.blockedMessagesSemaphore.Dispose();
            // this.sessionRequestSemaphore.Dispose();
            this.taskChain.Dispose()
            this.Config.ConfigurationChanged -= OnConfigurationChanged
        }
    }

    /// Sends a message.
    /// @exception InvalidOperationException The session was never connected.
    /// @exception SshConnectionException The message could not be sent because
    /// the connection was lost.
    internal async func SendMessageAsync(message SshMessage?, cancellation CancellationToken) {
        if message == nil {
            throw ArgumentNullException("message")
        }
        if IsClosed {
            throw ObjectDisposedException("SshSession")
        }
        let initialProtocol SshProtocol? = Protocol
        if initialProtocol == nil {
            throw InvalidOperationException("Not connected.")
        }
        var protocol SshProtocol = initialProtocol
        // Wait for blocked messages to clear before sending.
        await this.blockedMessagesSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        var result bool
        try {
            // The protocol may have been replaced by a reconnection while waiting.
            protocol = Protocol ?? protocol
            // Defer sending messages if in the middle of a key (re-)exchange or reconnecting.
            // But do not defer messages that are part of the key exchange or reconnect protocol.
            if (this.kexService?.Exchanging == true || Reconnecting) &&
                message.MessageType > uint8(4) &&
                (message.MessageType < uint8(20) || message.MessageType > uint8(49)) &&
                !(
                    Reconnecting &&
                        (message is SessionReconnectRequestMessage || message is SessionReconnectResponseMessage)
                ) {
                this.blockedMessages.Enqueue(message)
                this.blockedMessagesSemaphore.TryRelease()
                return
            }
            result = await protocol.SendMessageAsync(message, cancellation).ConfigureAwait(false)
            this.blockedMessagesSemaphore.TryRelease()
        } catch (ex SshConnectionException) {
            this.blockedMessagesSemaphore.TryRelease()
            Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.SendMessageFailed, ex.ToString())
            await CloseAsync(ex.DisconnectReason, ex).ConfigureAwait(false)
            if ex.DisconnectReason == SshDisconnectReason.ConnectionLost &&
                protocol.Extensions?.ContainsKey(SshProtocolExtensionNames.SessionReconnect) == true {
                // Connection-lost exception when reconnect is enabled. Don't throw an exception;
                // the message will remain in the reconnect message cache and will be re-sent
                // upon reconnection.
                return
            } else {
                rethrow
            }
        } catch (ex Exception) {
            this.blockedMessagesSemaphore.TryRelease()
            Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.SendMessageFailed, ex.ToString())
            rethrow
        }
        if !result {
            // Sending failed due to a closed stream, but don't throw when reconnect is enabled.
            // In that case the sent message is buffered and will be re-sent after reconnecting.
            if protocol.Extensions?.ContainsKey(SshProtocolExtensionNames.SessionReconnect) != true {
                throw SshConnectionException("Session is disconnected.", SshDisconnectReason.ConnectionLost)
            }
        }
    }

    private async func ContinueSendBlockedMessagesAsync(cancellation CancellationToken) {
        try {
            var message SshMessage
            while this.blockedMessages.TryDequeue(out message) {
                let protocol SshProtocol? = Protocol
                if protocol == nil {
                    throw ObjectDisposedException("SshSession")
                }
                await protocol.SendMessageAsync(message, cancellation).ConfigureAwait(false)
            }
        } catch (ex Exception) {
            Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.SendMessageFailed, ex.ToString())
            await CloseAsync(SshDisconnectReason.ProtocolError, ex).ConfigureAwait(false)
        }
    }

    /// Sets the reconnecting state while holding the send semaphore, so that no send
    /// is in progress on the current protocol when the state changes.
    internal async func SetReconnectingAsync(reconnecting bool, cancellation CancellationToken) {
        await this.blockedMessagesSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        Reconnecting = reconnecting
        this.blockedMessagesSemaphore.TryRelease()
    }

    internal async func ContinueSendBlockedMessagesAfterReconnectAsync(cancellation CancellationToken) {
        await this.blockedMessagesSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            await ContinueSendBlockedMessagesAsync(cancellation).ConfigureAwait(false)
            Reconnecting = false
        } finally {
            this.blockedMessagesSemaphore.TryRelease()
        }
    }

    private async func TrySendDisconnectMessageAsync(message DisconnectMessage?) {
        if message == nil {
            throw ArgumentNullException("message")
        }
        // Don't wait for too long trying to send the disconnect message.
        let timeout = TimeSpan.FromMilliseconds(100)
        {
            using let cancellationSource = CancellationTokenSource(timeout)
            try {
                let protocol SshProtocol? = Protocol
                if protocol != nil {
                    await protocol.SendMessageAsync(message, cancellationSource.Token).ConfigureAwait(false)
                }
            } catch (ex Exception) {
                Trace.TraceEvent(TraceEventType.Warning, SshTraceEventIds.SendMessageFailed, ex.ToString())
            }
        }
    }

    /// Handles an incoming message. Can be overridden by subclasses to handle additional
    /// message types that are registered via (cref:SshSessionConfiguration.AddMessage).
    protected open func HandleMessageAsync(message SshMessage?, cancellation CancellationToken) Task {
        return switch message {
            case m is SessionRequestMessage: HandleMessageAsync(m, cancellation)
            case m is SessionRequestSuccessMessage: HandleMessageAsync(m, cancellation)
            case m is SessionRequestFailureMessage: HandleMessageAsync(m, cancellation)
            case m is ExtensionInfoMessage: HandleMessageAsync(m, cancellation)
            case m is DisconnectMessage: HandleMessageAsync(m, cancellation)
            case m is NewKeysMessage: HandleMessageAsync(m, cancellation)
            case m is KeyExchangeMessage: HandleMessageAsync(m, cancellation)
            case m is AuthenticationMessage: HandleMessageAsync(m, cancellation)
            case m is ConnectionMessage: HandleMessageAsync(m, cancellation)
            case m is DebugMessage: HandleMessageAsync(m, cancellation)
            case m is IgnoreMessage: HandleMessageAsync(m, cancellation)
            case m is UnimplementedMessage: HandleMessageAsync(m, cancellation)
            default: throw (
                if message == nil {
                    cast[ArgumentException](ArgumentNullException("message"))
                } else {
                    ArgumentException("Unhandled message type: ${message.GetType().Name}", "message")
                }
            )
        }
    }

    private async func HandleMessageAsync(message DisconnectMessage, cancellation CancellationToken) {
        cancellation.ThrowIfCancellationRequested()
        let description = if !string.IsNullOrEmpty(message.Description) {
            message.Description!!
        } else {
            "Received disconnect message."
        }
        await CloseAsync(message.ReasonCode, description).ConfigureAwait(false)
    }

    private async func HandleMessageAsync(message KeyExchangeMessage, cancellation CancellationToken) {
        if this.kexService != nil {
            await this.kexService!!.HandleMessageAsync(message, cancellation).ConfigureAwait(false)
        } else if !(message is KeyExchangeInitMessage initMessage && initMessage.AllowsNone) {
            // The other side required some security, but it's not configured here.
            await CloseAsync(SshDisconnectReason.KeyExchangeFailed, "Encryption is disabled.").ConfigureAwait(false)
        }
    }

    internal async func HandleMessageAsync(message NewKeysMessage, cancellation CancellationToken) {
        if this.kexService == nil {
            await CloseAsync(SshDisconnectReason.KeyExchangeFailed).ConfigureAwait(false)
            return
        }
        await this.blockedMessagesSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            await Protocol!!.HandleNewKeysMessageAsync(cancellation).ConfigureAwait(false)
            if Algorithms!!.IsExtensionInfoRequested {
                await SendExtensionInfoAsync(cancellation).ConfigureAwait(false)
            }
            if !Reconnecting {
                await ContinueSendBlockedMessagesAsync(cancellation).ConfigureAwait(false)
            }
        } finally {
            this.blockedMessagesSemaphore.TryRelease()
        }
        this.connectCompletionSource?.TrySetResult(true)
    }

    private async func HandleMessageAsync(message AuthenticationMessage, cancellation CancellationToken) {
        let service AuthenticationService? = GetService[AuthenticationService]()
        if service != nil {
            await service.HandleMessageAsync(message, cancellation).ConfigureAwait(false)
        }
    }

    private async func HandleMessageAsync(message ConnectionMessage, cancellation CancellationToken) {
        let service ConnectionService? = GetService[ConnectionService]()
        if service != nil {
            await service.HandleMessageAsync(message, cancellation).ConfigureAwait(false)
        }
    }

    private async func HandleMessageAsync(message UnimplementedMessage, cancellation CancellationToken) {
        if message.UnimplementedMessageType != nil {
            // Received a message type that is unimplemented by this side.
            // Send a reply to inform the other side.
            await SendMessageAsync(message, cancellation).ConfigureAwait(false)
        } else {
            // This is a reply indicating this side previously sent a message type
            // that is not implemented by the other side. It has already been traced.
        }
    }

    private func HandleMessageAsync(message DebugMessage, cancellation CancellationToken) Task {
        Trace.TraceEvent(
            if message.AlwaysDisplay { TraceEventType.Information } else { TraceEventType.Verbose },
            SshTraceEventIds.DebugMessage,
            message.Message
        )
        return Task.CompletedTask
    }

    private func HandleMessageAsync(message IgnoreMessage, cancellation CancellationToken) Task {
        return Task.CompletedTask
    }

    /// Raises an Authenticating event and returns the ClaimsPrincipal provided
    /// (asynchronously) by the event-handler, if any.
    /// @remarks Callers should be prepared for exceptions thrown by event handlers.
    internal async func HandleAuthenticatingAsync(
        args SshAuthenticatingEventArgs,
        cancellation CancellationToken
    ) ClaimsPrincipal? {
        Trace.TraceEvent(
            TraceEventType.Verbose,
            SshTraceEventIds.SessionAuthenticating,
            "${this} ${"Authenticating"}($args)"
        )
        this.OnReportProgress(Progress.StartingSessionAuthentication)
        Authenticating?(this, args)
        if args.AuthenticationTask == nil {
            return nil
        }
        // An event-handler filled in a task on the event. Await the task to get
        // the principal that is the result of authenticating.
        let principal = await args.AuthenticationTask!!.WaitAsync(cancellation).ConfigureAwait(false)
        this.OnReportProgress(Progress.CompletedSessionAuthentication)
        return principal
    }

    /// Sends a session request and waits for a response.
    /// @param request Request details.
    /// @param cancellation Optional cancellation token.
    /// @returns The authorization status of the response; if false, the other side denied the
    /// request.
    /// @remarks Note if (cref:SessionRequestMessage.WantReply) is false, this method returns
    /// true immediately after sending the request, without waiting for a response.
    async func RequestAsync(
        request SessionRequestMessage?,
        cancellation CancellationToken = default(CancellationToken)
    ) bool {
        if request == nil {
            throw ArgumentNullException("request")
        }
        if !request.WantReply {
            await SendMessageAsync(request, cancellation).ConfigureAwait(false)
            return true
        }
        let response SessionRequestSuccessMessage? = await RequestAsync[SessionRequestSuccessMessage](
            request,
            cancellation
        ).ConfigureAwait(false)
        return response != nil
    }

    /// Sends a session request and waits for a specific type of response message.
    /// @typeparam T Type of response message expected.
    /// @param request Request details.
    /// @param cancellation Optional cancellation token.
    /// @returns The response message, or null if the request failed beause the
    /// other side denied the request.
    async func RequestAsync[T SessionRequestSuccessMessage init()](
        request SessionRequestMessage,
        cancellation CancellationToken
    ) T? {
        let successOrFailure = await RequestAsync[T, SessionRequestFailureMessage](
            request,
            cancellation
        ).ConfigureAwait(false)
        return successOrFailure.Success
    }

    /// Sends a session request and waits for a specific type of success or failure message.
    /// @typeparam TSuccess Type of successful response message expected.
    /// @typeparam TFailure Type of failure response message expected.
    /// @param request Request details.
    /// @param cancellation Optional cancellation token.
    /// @returns A tuple containing either the success message or failure message returned
    /// by the other side.
    async func RequestAsync[TSuccess SessionRequestSuccessMessage init(), TFailure SessionRequestFailureMessage init()](
        request SessionRequestMessage?,
        cancellation CancellationToken
    )(Success TSuccess?, Failure TFailure?) {
        if request == nil {
            throw ArgumentNullException("request")
        }
        request.WantReply = true
        let requestHandler = RequestHandler[TSuccess, TFailure]()
        await sessionRequestSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            this.requestHandlers.Enqueue(requestHandler)
            await SendMessageAsync(request, cancellation).ConfigureAwait(false)
        } finally {
            sessionRequestSemaphore.TryRelease()
        }
        return await requestHandler.WaitForCompletionAsync(cancellation).ConfigureAwait(false)
    }

    internal func HandleMessageAsync(message SessionRequestSuccessMessage, cancellation CancellationToken) Task {
        cancellation.ThrowIfCancellationRequested()
        InvokeRequestHandler(message, nil, nil)
        return Task.CompletedTask
    }

    internal func HandleMessageAsync(message SessionRequestFailureMessage, cancellation CancellationToken) Task {
        cancellation.ThrowIfCancellationRequested()
        InvokeRequestHandler(nil, message, nil)
        return Task.CompletedTask
    }

    /// Asynchronously waits for the other side to open a channel.
    /// @param cancellation Optional cancellation token.
    /// @returns The accepted channel.
    /// @exception SshConnectionException The connection was lost while accepting
    /// the channel.
    func AcceptChannelAsync(cancellation CancellationToken = default(CancellationToken)) Task[SshChannel] {
        return AcceptChannelAsync(nil, cancellation)
    }

    /// Asynchronously waits for the other side to open a channel.
    /// @param channelType Channel type to accept. If null, defaults to the
    /// standard "session" channel type. (Other channel types will not be accepted.)
    /// @param cancellation Optional cancellation token.
    /// @returns The accepted channel.
    /// @exception SshConnectionException The connection was lost while accepting
    /// the channel.
    async func AcceptChannelAsync(
        channelType string?,
        cancellation CancellationToken = default(CancellationToken)
    ) SshChannel {
        let connectionService = ActivateService[ConnectionService]()
        // Prepare to accept the channel before connecting. This ensures that if the channel
        // open request comes in immediately after connecting then the channel won't be missed
        // in case of a task scheduling delay.
        let acceptTask = connectionService.AcceptChannelAsync(
            channelType ?? SshChannel.SessionChannelType,
            cancellation
        )
        return await acceptTask.ConfigureAwait(false)
    }

    /// Opens a channel and asynchronously waits for the other side to accept it.
    /// @param cancellation Optional cancellation token.
    /// @returns The opened channel.
    /// @exception SshChannelException The other side blocked the channel
    /// from opening.
    /// @exception SshConnectionException The connection was lost while opening
    /// the channel.
    func OpenChannelAsync(cancellation CancellationToken = default(CancellationToken)) Task[SshChannel] {
        return OpenChannelAsync(nil, cancellation)
    }

    /// Opens a channel and asynchronously waits for the other side to accept it.
    /// @param channelType Channel type to open. If null, defaults to the
    /// standard "session" channel type.
    /// @param cancellation Optional cancellation token.
    /// @returns The opened channel.
    /// @exception SshChannelException The other side blocked the channel
    /// from opening.
    /// @exception SshConnectionException The connection was lost while opening
    /// the channel.
    func OpenChannelAsync(channelType string?, cancellation CancellationToken = default(CancellationToken)) Task[
        SshChannel
    ] {
        let openMessage = ChannelOpenMessage{ChannelType: channelType}
        return OpenChannelAsync(openMessage, nil, cancellation)
    }

    /// Opens a channel and asynchronously waits for the other side to accept it.
    /// Optionally sends an initial request and also waits for a response to that request.
    /// @param openMessage Open message to be sent, including channel type. May be a
    /// subclass of (cref:ChannelOpenMessage).
    /// @param initialRequest Optional initial request sent over the channel, often used
    /// to establish the purpose of the channel.
    /// @param cancellation Optional cancellation token.
    /// @returns The opened channel.
    /// @exception SshChannelException The other side blocked the channel
    /// from opening.
    /// @exception SshConnectionException The connection was lost while opening
    /// the channel.
    /// @remarks This uses a private extension to the SSH protocol to avoid an extra round-trip when
    /// opening a channel and sending the first channel request. If the other side doesn't
    /// support the extension, then the standard protocol is used as a fallback.
    open async func OpenChannelAsync(
        openMessage ChannelOpenMessage?,
        initialRequest ChannelRequestMessage?,
        cancellation CancellationToken = default(CancellationToken)
    ) SshChannel {
        if openMessage == nil {
            throw ArgumentNullException("openMessage")
        }
        openMessage.ChannelType ??= SshChannel.SessionChannelType
        await this.taskChain.WaitForAllCurrentTasks(cancellation).ConfigureAwait(false)
        if initialRequest != nil {
            return await OpenChannelWithInitialRequestAsync(openMessage, initialRequest, cancellation).ConfigureAwait(
                false
            )
        }
        let connectionService = ActivateService[ConnectionService]()
        let completionSource = TaskCompletionSource[SshChannel](TaskCreationOptions.RunContinuationsAsynchronously)
        let channelId = await connectionService
            .OpenChannelAsync(openMessage, completionSource, cancellation)
            .ConfigureAwait(false)
        return await completionSource.Task.ConfigureAwait(false)
    }

    /// Uses a protocol extension (if enabled) to send an initial channel request
    /// at the same time as opening a channel.
    private async func OpenChannelWithInitialRequestAsync(
        openMessage ChannelOpenMessage,
        initialRequest ChannelRequestMessage,
        cancellation CancellationToken
    ) SshChannel {
        let connectionService = ActivateService[ConnectionService]()
        let completionSource = TaskCompletionSource[SshChannel](TaskCreationOptions.RunContinuationsAsynchronously)
        let channelId = await connectionService
            .OpenChannelAsync(openMessage, completionSource, cancellation)
            .ConfigureAwait(false)
        var channel SshChannel
        var requestResult bool
        let isExtensionSupported = if Config.ProtocolExtensions.Contains(SshProtocolExtensionNames.OpenChannelRequest) {
            ProtocolExtensions?.ContainsKey(SshProtocolExtensionNames.OpenChannelRequest)
        } else {
            false
        }
        if isExtensionSupported == false {
            // The local or remote side definitely doesn't support this extension. Just send a
            // normal channel request after waiting for the channel open confirmation.
            channel = await completionSource.Task.ConfigureAwait(false)
            requestResult = await channel.RequestAsync(initialRequest, cancellation).ConfigureAwait(false)
        } else {
            // The remote side does or might support this extension. If uncertain then a reply
            // is required.
            let wantReply = initialRequest.WantReply || (isExtensionSupported == nil)
            // Send the initial channel request message BEFORE waiting for the
            // channel open confirmation.
            let sessionRequest = SessionChannelRequestMessage{
                RequestType: ExtensionRequestTypes.InitialChannelRequest,
                SenderChannelId: channelId,
                Request: initialRequest,
                WantReply: wantReply
            }
            let requestTask = RequestAsync(sessionRequest, cancellation)
            // Wait for the channel open confirmation.
            channel = await completionSource.Task.ConfigureAwait(false)
            if !wantReply {
                requestResult = true
            } else {
                // Wait for the response to the initial channel request.
                requestResult = await requestTask.ConfigureAwait(false)
                if !requestResult && (isExtensionSupported == nil) {
                    // The initial request failed. This could be because the other side doesn't
                    // support the initial-request extension or because the request was denied.
                    // Try sending the request again as a regular channel request.
                    requestResult = await channel.RequestAsync(initialRequest, cancellation).ConfigureAwait(false)
                }
            }
        }
        if !requestResult {
            // The regular request still failed, so close the channel and throw.
            await channel.CloseAsync(cancellation).ConfigureAwait(false)
            throw SshChannelException(
                "The initial channel request was denied.",
                SshChannelOpenFailureReason.AdministrativelyProhibited
            )
        }
        return channel
    }

    internal async func OnChannelOpeningAsync(
        e SshChannelOpeningEventArgs,
        cancellation CancellationToken,
        resolveService bool = true
    ) {
        if resolveService {
            let (serviceType, serviceConfig) = ServiceActivationAttribute.FindService(
                Config.Services,
                (a ServiceActivationAttribute) -> a.ChannelType == e.Channel.ChannelType && a.ChannelRequest == nil
            )
            if serviceType != cast[Type?](nil) {
                // A service was configured for activation via this channel type.
                let service = ActivateService(serviceType!!, serviceConfig)
                await service.InvokeChannelOpeningAsync(e, cancellation).ConfigureAwait(false)
                return
            }
        }
        e.Cancellation = cancellation
        ChannelOpening?(this, e)
    }

    /// Informs the other side what extensions may be enabled in this session.
    internal async func SendExtensionInfoAsync(cancellation CancellationToken) {
        if Protocol == nil {
            return
        }
        let extensionInfo = Dictionary[string, string]()
        for extensionName in Config.ProtocolExtensions {
            if extensionName == SshProtocolExtensionNames.ServerSignatureAlgorithms {
                // Send the list of enabled host key signature algorithms.
                let publicKeyAlgorithms = SshSessionConfiguration.GetAlgorithmNamesList(Config.PublicKeyAlgorithms)
                extensionInfo.Add(
                    SshProtocolExtensionNames.ServerSignatureAlgorithms,
                    string.Join(",", publicKeyAlgorithms)
                )
            } else {
                extensionInfo.Add(extensionName, string.Empty)
            }
        }
        await Protocol!!
            .SendMessageAsync(ExtensionInfoMessage{ExtensionInfo: extensionInfo}, cancellation)
            .ConfigureAwait(false)
    }

    /// Indicates what extensions are enabled by the other side.
    internal async func HandleMessageAsync(message ExtensionInfoMessage, cancellation CancellationToken) {
        if Protocol == nil {
            return
        }
        let proposedExtensions IDictionary[string, string]? = message.ExtensionInfo
        if proposedExtensions == nil {
            this.Protocol!!.Extensions = Dictionary[string, string]()
            return
        }
        // Fill the extensions dictionary with only the extensions that are enabled.
        // Assign to the Protocol.Extensions property only after it is filled to avoid a race.
        let extensions = Dictionary[string, string]()
        for extensionName in Config.ProtocolExtensions {
            if proposedExtensions.TryGetValue(extensionName, out var value) {
                extensions.Add(extensionName, value)
            }
        }
        this.Protocol!!.Extensions = extensions
        if extensions.ContainsKey(SshProtocolExtensionNames.SessionReconnect) {
            // Reconnect is not enabled until each side sends a special request message.
            await EnableReconnectAsync(cancellation).ConfigureAwait(false)
        }
    }

    /// Defines session request types that are used for implementing protocol extensions.
    internal shared class ExtensionRequestTypes {
        const InitialChannelRequest string = "initial-channel-request@microsoft.com"
        const EnableSessionReconnect string = "enable-session-reconnect@microsoft.com"
        const SessionReconnect string = "session-reconnect@microsoft.com"
        const KeepAliveRequest string = "keepalive@openssh.com"
    }

    /// Handle a session request. Some special requests deal with protocol extensions;
    /// any others are delegated to a general request event-handler.
    internal open async func HandleMessageAsync(message SessionRequestMessage, cancellation CancellationToken) {
        let result = TaskCompletionSource[SshMessage]()
        var continuation(async (SshMessage) -> void)? = nil
        if message.RequestType == ExtensionRequestTypes.InitialChannelRequest &&
            this.Config.ProtocolExtensions.Contains(SshProtocolExtensionNames.OpenChannelRequest) {
            let sessionChannelRequest = message.ConvertTo[SessionChannelRequestMessage]()
            let remoteChannelId = sessionChannelRequest.SenderChannelId
            let channel SshChannel? = Channels.FirstOrDefault((c SshChannel) -> c.RemoteChannelId == remoteChannelId)
            if channel != nil && sessionChannelRequest.Request != nil {
                sessionChannelRequest.Request!!.WantReply = false // Avoid redundant reply.
                // The channel may complete the request asynchronously (via a response task), so wait
                // for its final authorization result. The session task chain below awaits the result,
                // which keeps session request responses in order without blocking message dispatch.
                let authorizationCompletion = TaskCompletionSource[bool](
                    TaskCreationOptions.RunContinuationsAsynchronously
                )
                await channel
                    .HandleRequestAsync(sessionChannelRequest.Request!!, authorizationCompletion, cancellation)
                    .ConfigureAwait(false)
                let completeRequestAsync = async () -> {
                    let isAuthorized = await authorizationCompletion.Task.ConfigureAwait(false)
                    result.SetResult(
                        if isAuthorized {
                            cast[SshMessage](SessionRequestSuccessMessage())
                        } else {
                            cast[SshMessage](SessionRequestFailureMessage())
                        }
                    )
                }
                let _ = completeRequestAsync()
            } else {
                result.SetResult(SessionRequestFailureMessage())
            }
        } else if message.RequestType == ExtensionRequestTypes.EnableSessionReconnect &&
            this.Config.ProtocolExtensions.Contains(SshProtocolExtensionNames.SessionReconnect) {
            if !Protocol!!.IncomingMessagesHaveReconnectInfo {
                // Starting immediately after this message, all incoming messages include
                // an extra field or two after the payload.
                this.Protocol!!.IncomingMessagesHaveReconnectInfo = true
                this.Protocol!!.IncomingMessagesHaveLatencyInfo = Protocol!!.Extensions!!.ContainsKey(
                    SshProtocolExtensionNames.SessionLatency
                )
                result.SetResult(SessionRequestSuccessMessage())
            } else {
                result.SetResult(SessionRequestFailureMessage())
            }
        } else if message.RequestType == ExtensionRequestTypes.KeepAliveRequest {
            Trace.TraceEvent(
                TraceEventType.Verbose,
                SshTraceEventIds.KeepAliveRequestReceived,
                "Keep alive request received."
            )
            result.SetResult(SessionRequestFailureMessage())
        } else if !CanAcceptRequests {
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.SessionRequestFailed,
                "Session request blocked because the session is not yet authenticated."
            )
            result.SetResult(SessionRequestFailureMessage())
        } else {
            let args = SshRequestEventArgs[SessionRequestMessage](
                message.RequestType ?? string.Empty,
                message,
                Principal,
                cancellation
            )
            let (serviceType, serviceConfig) = ServiceActivationAttribute.FindService(
                Config.Services,
                (a ServiceActivationAttribute) -> a.SessionRequest == message.RequestType
            )
            if serviceType != cast[Type?](nil) {
                // A service was configured for activation via this session request type.
                let service = ActivateService(serviceType!!, serviceConfig)
                await service.InvokeSessionRequestAsync(args, cancellation).ConfigureAwait(false)
            } else {
                // Raise a Request event to let an event listener handle this request.
                try {
                    OnSessionRequest(args)
                } catch (ex Exception) {
                    Trace.TraceEvent(
                        TraceEventType.Error,
                        SshTraceEventIds.SessionRequestFailed,
                        "OnSessionRequest failed with exception $ex."
                    )
                    // Send failure message in case of exception
                    result.SetResult(SessionRequestFailureMessage())
                }
            }
            if args.ResponseTask != nil && !result.Task.IsCompleted {
                let _ = args.ResponseTask!!.ContinueWith(
                    Func[Task[SshMessage], Task](
                        (
                            async (responseTask Task[SshMessage]) -> {
                                try {
                                    let response = await responseTask.ConfigureAwait(false)
                                    result.SetResult(result: response)
                                } catch (ex Exception) {
                                    Trace.TraceEvent(
                                        TraceEventType.Error,
                                        SshTraceEventIds.SessionRequestFailed,
                                        "Session request response task failed with exception $ex."
                                    )
                                    result.SetResult(SessionRequestFailureMessage())
                                }
                            }
                        )
                    ),
                    cancellation,
                    TaskContinuationOptions.None,
                    TaskScheduler.Default
                )
            } else if !result.Task.IsCompleted {
                result.SetResult(
                    if args.IsAuthorized {
                        cast[SshMessage](SessionRequestSuccessMessage())
                    } else {
                        cast[SshMessage](SessionRequestFailureMessage())
                    }
                )
            }
            continuation = args.ResponseContinuation
        }
        await this
            .taskChain
            .RunInSequence(
                async () -> {
                    let response = await result.Task.ConfigureAwait(false)
                    if message.WantReply {
                        await SendMessageAsync(response, cancellation).ConfigureAwait(false)
                    }
                    if continuation != nil {
                        await continuation(response).ConfigureAwait(false)
                    }
                },
                (ex Exception) -> {
                    Trace.TraceEvent(
                        TraceEventType.Error,
                        SshTraceEventIds.SessionRequestFailed,
                        "OnSessionRequest send response failed with exception $ex."
                    )
                },
                cancellation
            )
            .ConfigureAwait(false)
    }

    internal func OnSessionRequest(args SshRequestEventArgs[SessionRequestMessage]) {
        Request?(this, args)
    }

    internal func OnReportProgress(progress Progress) {
        let args = SshReportProgressEventArgs(progress, this.sessionNumber)
        ReportProgress?(this, args)
    }

    /// Sends a special session request that indicates every following sent message will
    /// include the extended reconnect info.
    internal open async func EnableReconnectAsync(cancellation CancellationToken) {
        // Ensure no other messages are sent in the middle of turning this on.
        await this.blockedMessagesSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            // This should not be done during a key-exchange, however that should never
            // be the case since the EnableSessionReconnectRequest is sent in response
            // to an ExtensionInfo message which is sent in response to a NewKeys message.
            // So a key exchange just finished and won't be restarted again soon.
            if this.kexService?.Exchanging == true {
                Trace.TraceEvent(
                    TraceEventType.Warning,
                    SshTraceEventIds.SessionReconnectInitFailed,
                    "Failed to initialize session reconnect because a key-exchange was in-progress."
                )
            } else {
                // Send the message indicating reconnect message tracking is starting.
                await Protocol!!
                    .SendMessageAsync(
                        SessionRequestMessage{
                            RequestType: ExtensionRequestTypes.EnableSessionReconnect,
                            WantReply: false
                        },
                        cancellation
                    )
                    .ConfigureAwait(false)
                // Start using the protocol extensions that include an extra field or two
                // with every sent message.
                this.Protocol!!.OutgoingMessagesHaveReconnectInfo = true
                this.Protocol!!.OutgoingMessagesHaveLatencyInfo = Protocol!!.Extensions!!.ContainsKey(
                    SshProtocolExtensionNames.SessionLatency
                )
            }
            this.blockedMessagesSemaphore.TryRelease()
        } catch (ObjectDisposedException) {
            // The session was just closed.
            this.blockedMessagesSemaphore.TryRelease()
        } catch (ex Exception) {
            // This is not in a finally block because the semaphore must be released before
            // the call to CloseAsync() which tries to send a message.
            this.blockedMessagesSemaphore.TryRelease()
            Trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.SendMessageFailed, ex.ToString())
            await CloseAsync(SshDisconnectReason.ProtocolError, ex).ConfigureAwait(false)
            rethrow
        }
    }

    internal func CreateReconnectToken(previousSessionId []uint8, newSessionId []uint8) Buffer {
        // To generate the reconnect token, combine the old session ID and new (re-negotiated)
        // session ID and sign the result using the new negotiated HMAC algorithm and key. This
        // proves that the old (secret) session ID is known while not disclosing it, and also
        // prevents replay attacks.
        var writer = SshDataWriter(Buffer(previousSessionId.Length + newSessionId.Length))
        writer.Write(previousSessionId)
        writer.Write(newSessionId)
        let signer ISigner? = Algorithms?.Signer
        if signer == nil {
            throw SshConnectionException("Connection lost while reconnecting.", SshDisconnectReason.ConnectionLost)
        }
        let reconnectToken = Buffer(signer.DigestLength)
        signer.Sign(writer.ToBuffer(), reconnectToken)
        return reconnectToken
    }

    internal func VerifyReconnectToken(previousSessionId []uint8, newSessionId []uint8, reconnectToken Buffer) bool {
        var writer = SshDataWriter(Buffer(previousSessionId.Length + newSessionId.Length))
        writer.Write(previousSessionId)
        writer.Write(newSessionId)
        let verifier IVerifier? = Algorithms?.Verifier
        if verifier == nil {
            throw InvalidOperationException(
                "HMAC algorithm not available when verifying reconnection. " +
                    "The connection may have been lost before the initial key-exchange completed."
            )
        }
        let result = verifier.Verify(writer.ToBuffer(), reconnectToken)
        return result
    }

    open override func ToString() string {
        return "${GetType().Name}:${GetHashCode()}"
    }

    private interface IRequestHandler {
        func HandleRequest(success SessionRequestSuccessMessage?, failure SessionRequestFailureMessage?, ex Exception?);

        func Cancel();
    }

    private class RequestHandler[
        TSuccess SessionRequestSuccessMessage init(),
        TFailure SessionRequestFailureMessage init()
    ] : IRequestHandler {
        init() {
            CompletionSource = TaskCompletionSource[(Success TSuccess?, Failure TFailure?)](
                TaskCreationOptions.RunContinuationsAsynchronously
            )
        }

        func HandleRequest(
            success SessionRequestSuccessMessage?,
            failure SessionRequestFailureMessage?,
            ex Exception?
        ) {
            if this.IsCancelled {
                // The completion source was already cancelled.
                return
            } else if ex != nil {
                CompletionSource.TrySetException(ex)
            } else if failure != nil {
                let result = failure.ConvertTo[TFailure](copy: true)
                CompletionSource.TrySetResult((nil, result))
            } else {
                // Make a copy of the response message because the continuation may be
                // asynchronous; meanwhile the receive buffer will be re-used.
                let result = success?.ConvertTo[TSuccess](copy: true)
                CompletionSource.TrySetResult((result, nil))
            }
        }

        func Cancel() {
            this.IsCancelled = true
            CompletionSource.TrySetCanceled()
        }

        func WaitForCompletionAsync(cancellation CancellationToken) Task[
            (Success TSuccess?, Failure TFailure?)
        ] -> CompletionSource
            .Task
            .WaitAsync(cancellation)

        private prop CompletionSource TaskCompletionSource[(Success TSuccess?, Failure TFailure?)] {
            get;
        }

        private prop IsCancelled bool
    }

    private func InvokeRequestHandler(
        success SessionRequestSuccessMessage?,
        failure SessionRequestFailureMessage?,
        ex Exception?
    ) {
        while this.requestHandlers.TryDequeue(out var requestHandler) {
            requestHandler.HandleRequest(success, failure, ex)
            // An exception is provided if the session is disposing. In that case,
            // all pending requests should fail with that exception.
            if ex == nil {
                break
            }
        }
    }

    shared {
        /// Allows SSH sessions to keep track of the session number for progress reporting purposes.
        private var sessionCounter int32 = 0

        private let _localVersion SshVersionInfo = SshVersionInfo.GetLocalVersion()

        prop LocalVersion SshVersionInfo {
            get {
                return _localVersion
            }
        }
    }
}
