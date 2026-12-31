package GeeSsh

import AuthMethods = GeeSsh.Messages.AuthenticationMethods
import GeeSsh.Algorithms
import GeeSsh.Messages
import GeeSsh.Services
import System
import System.Collections.Generic
import System.Collections.ObjectModel
import System.Diagnostics.CodeAnalysis
import System.Linq
import System.Reflection

/// Specifies the sets of algorithms and other configuration for an SSH session.
/// @remarks Each collection of algorithms is in order of preference. Server and client
/// negotiate the most-preferred algorithm that is supported by both.
open class SshSessionConfiguration {
    private var locked bool
    private var enableKeyExchangeGuess bool
    private var maxClientAuthenticationAttempts int32 = 5
    private var keepAliveTimeoutInSeconds int32

    // Message factories and service constructors are looked up when a type is registered, while
    // the type's trimming annotations are still in scope. Message creation and service activation
    // then use them instead of reflecting over a type read from the public dictionaries.
    private let messageFactories Dictionary[Type, Func[SshMessage]] = Dictionary[Type, Func[SshMessage]](capacity: 40)
    private let serviceConstructors Dictionary[Type, []ConstructorInfo] = Dictionary[Type, []ConstructorInfo]()

    init(useSecurity bool = true, enableCompression bool = false, enableReconnect bool = false) {
        ProtocolExtensions = SortedSet[string]()
        ProtocolExtensions.Add(SshProtocolExtensionNames.ServerSignatureAlgorithms)
        ProtocolExtensions.Add(SshProtocolExtensionNames.OpenChannelRequest)
        if enableReconnect {
            if !useSecurity {
                throw ArgumentException("Reconnecting requires security to be enabled.", "enableReconnect")
            }
            ProtocolExtensions.Add(SshProtocolExtensionNames.SessionReconnect)
            ProtocolExtensions.Add(SshProtocolExtensionNames.SessionLatency)
        }
        Services = Dictionary[Type, object?]()
        Services.Add(typeof(KeyExchangeService), nil)
        Services.Add(typeof(ConnectionService), nil)
        Services.Add(typeof(AuthenticationService), nil)
        AuthenticationMethods = List[string]{
            AuthMethods.None,
            AuthMethods.Password,
            AuthMethods.PublicKey,
            AuthMethods.KeyboardInteractive
        }
        Messages = Dictionary[uint8, Type](capacity: 40)
        ContextualMessages = Dictionary[(uint8, string), Type](capacity: 4)
        RegisterMessages()
        KeyExchangeAlgorithms = List[KeyExchangeAlgorithm?]()
        PublicKeyAlgorithms = List[PublicKeyAlgorithm?]()
        EncryptionAlgorithms = List[EncryptionAlgorithm?]()
        HmacAlgorithms = List[HmacAlgorithm?]()
        CompressionAlgorithms = List[CompressionAlgorithm?]()
        if useSecurity {
            KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.EcdhNistp384)
            KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.EcdhNistp256)
            KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.DHGroup16Sha512)
            KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.DHGroup14Sha256)
            PublicKeyAlgorithms.Add(SshAlgorithms.PublicKey.ECDsaSha2Nistp384)
            PublicKeyAlgorithms.Add(SshAlgorithms.PublicKey.ECDsaSha2Nistp256)
            PublicKeyAlgorithms.Add(SshAlgorithms.PublicKey.RsaWithSha512)
            PublicKeyAlgorithms.Add(SshAlgorithms.PublicKey.RsaWithSha256)
            EncryptionAlgorithms.Add(SshAlgorithms.Encryption.Aes256Gcm)
            EncryptionAlgorithms.Add(SshAlgorithms.Encryption.Aes256Cbc)
            EncryptionAlgorithms.Add(SshAlgorithms.Encryption.Aes256Ctr)
            HmacAlgorithms.Add(SshAlgorithms.Hmac.HmacSha512Etm)
            HmacAlgorithms.Add(SshAlgorithms.Hmac.HmacSha256Etm)
            HmacAlgorithms.Add(SshAlgorithms.Hmac.HmacSha512)
            HmacAlgorithms.Add(SshAlgorithms.Hmac.HmacSha256)
        } else {
            KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.None)
            PublicKeyAlgorithms.Add(SshAlgorithms.PublicKey.None)
            EncryptionAlgorithms.Add(SshAlgorithms.Encryption.None)
            HmacAlgorithms.Add(SshAlgorithms.Hmac.None)
        }
        CompressionAlgorithms.Add(SshAlgorithms.Compression.None)
        if enableCompression {
            // TODO: Add compression algorithm(s).
        }
    }

    private func RegisterMessages() {
        // Adding these messages by number avoids use of reflection to retrieve the message number
        // from each type's [SshMessage] attribute, and the factories construct them without
        // reflection. Message subclasses that do not have distinct message numbers are not
        // registered here.
        AddMessage(typeof(DisconnectMessage), DisconnectMessage.MessageNumber, () -> DisconnectMessage())
        AddMessage(typeof(IgnoreMessage), IgnoreMessage.MessageNumber, () -> IgnoreMessage())
        AddMessage(typeof(UnimplementedMessage), UnimplementedMessage.MessageNumber, () -> UnimplementedMessage())
        AddMessage(typeof(DebugMessage), DebugMessage.MessageNumber, () -> DebugMessage())
        AddMessage(typeof(ServiceRequestMessage), ServiceRequestMessage.MessageNumber, () -> ServiceRequestMessage())
        AddMessage(typeof(ServiceAcceptMessage), ServiceAcceptMessage.MessageNumber, () -> ServiceAcceptMessage())
        AddMessage(typeof(ExtensionInfoMessage), ExtensionInfoMessage.MessageNumber, () -> ExtensionInfoMessage())
        AddMessage(typeof(KeyExchangeInitMessage), KeyExchangeInitMessage.MessageNumber, () -> KeyExchangeInitMessage())
        AddMessage(typeof(NewKeysMessage), NewKeysMessage.MessageNumber, () -> NewKeysMessage())
        AddMessage(
            typeof(KeyExchangeDhInitMessage),
            KeyExchangeDhInitMessage.MessageNumber,
            () -> KeyExchangeDhInitMessage()
        )
        AddMessage(
            typeof(KeyExchangeDhReplyMessage),
            KeyExchangeDhReplyMessage.MessageNumber,
            () -> KeyExchangeDhReplyMessage()
        )
        AddMessage(
            typeof(AuthenticationRequestMessage),
            AuthenticationRequestMessage.MessageNumber,
            () -> AuthenticationRequestMessage()
        )
        AddMessage(
            typeof(AuthenticationFailureMessage),
            AuthenticationFailureMessage.MessageNumber,
            () -> AuthenticationFailureMessage()
        )
        AddMessage(
            typeof(AuthenticationSuccessMessage),
            AuthenticationSuccessMessage.MessageNumber,
            () -> AuthenticationSuccessMessage()
        )
        // Some authentication message numbers (60-69) may be re-used for different message types
        // depending on the current authentication context.
        AddMessage(
            typeof(PublicKeyOkMessage),
            PublicKeyOkMessage.MessageNumber,
            AuthMethods.PublicKey,
            () -> PublicKeyOkMessage()
        )
        AddMessage(
            typeof(AuthenticationInfoRequestMessage),
            AuthenticationInfoRequestMessage.MessageNumber,
            AuthMethods.KeyboardInteractive,
            () -> AuthenticationInfoRequestMessage()
        )
        AddMessage(
            typeof(AuthenticationInfoResponseMessage),
            AuthenticationInfoResponseMessage.MessageNumber,
            AuthMethods.KeyboardInteractive,
            () -> AuthenticationInfoResponseMessage()
        )
        AddMessage(typeof(SessionRequestMessage), SessionRequestMessage.MessageNumber, () -> SessionRequestMessage())
        AddMessage(
            typeof(SessionRequestSuccessMessage),
            SessionRequestSuccessMessage.MessageNumber,
            () -> SessionRequestSuccessMessage()
        )
        AddMessage(
            typeof(SessionRequestFailureMessage),
            SessionRequestFailureMessage.MessageNumber,
            () -> SessionRequestFailureMessage()
        )
        AddMessage(typeof(ChannelOpenMessage), ChannelOpenMessage.MessageNumber, () -> ChannelOpenMessage())
        AddMessage(
            typeof(ChannelOpenConfirmationMessage),
            ChannelOpenConfirmationMessage.MessageNumber,
            () -> ChannelOpenConfirmationMessage()
        )
        AddMessage(
            typeof(ChannelOpenFailureMessage),
            ChannelOpenFailureMessage.MessageNumber,
            () -> ChannelOpenFailureMessage()
        )
        AddMessage(
            typeof(ChannelWindowAdjustMessage),
            ChannelWindowAdjustMessage.MessageNumber,
            () -> ChannelWindowAdjustMessage()
        )
        AddMessage(typeof(ChannelDataMessage), ChannelDataMessage.MessageNumber, () -> ChannelDataMessage())
        AddMessage(typeof(ChannelEofMessage), ChannelEofMessage.MessageNumber, () -> ChannelEofMessage())
        AddMessage(typeof(ChannelCloseMessage), ChannelCloseMessage.MessageNumber, () -> ChannelCloseMessage())
        AddMessage(typeof(ChannelRequestMessage), ChannelRequestMessage.MessageNumber, () -> ChannelRequestMessage())
        AddMessage(typeof(ChannelSuccessMessage), ChannelSuccessMessage.MessageNumber, () -> ChannelSuccessMessage())
        AddMessage(typeof(ChannelFailureMessage), ChannelFailureMessage.MessageNumber, () -> ChannelFailureMessage())
    }

    /// Locks this configuration instance to prevent further modifications.
    /// @returns The same instance.
    private func Lock() SshSessionConfiguration {
        ProtocolExtensions = List[string](ProtocolExtensions).AsReadOnly()
        Services = ReadOnlyDictionary[Type, object?](Services)
        KeyExchangeAlgorithms = ReadOnlyCollection[KeyExchangeAlgorithm?](
            cast[IList[KeyExchangeAlgorithm?]](KeyExchangeAlgorithms)
        )
        PublicKeyAlgorithms = ReadOnlyCollection[PublicKeyAlgorithm?](
            cast[IList[PublicKeyAlgorithm?]](PublicKeyAlgorithms)
        )
        EncryptionAlgorithms = ReadOnlyCollection[EncryptionAlgorithm?](
            cast[IList[EncryptionAlgorithm?]](EncryptionAlgorithms)
        )
        HmacAlgorithms = ReadOnlyCollection[HmacAlgorithm?](cast[IList[HmacAlgorithm?]](HmacAlgorithms))
        CompressionAlgorithms = ReadOnlyCollection[CompressionAlgorithm?](
            cast[IList[CompressionAlgorithm?]](CompressionAlgorithms)
        )
        this.locked = true
        return this
    }

    /// Throws an exception if this configuration instance is locked.
    /// @returns The same instance.
    internal func EnsureUnlocked() SshSessionConfiguration {
        if this.locked {
            throw InvalidOperationException("The configuration instance is locked.")
        }
        return this
    }

    /// Gets the protocol extensions that are enabled for the session.
    prop ProtocolExtensions ICollection[string] {
        get;
        private set;
    }

    /// Gets a dictionary that maps from service types to service configuration objects.
    /// @remarks Service types must extend the (cref:SshService) abstract class and have a
    /// public constructor that takes a (cref:SshSession) parameter and optionally
    /// a configuration parameter.
    ///
    ///
    /// The type of each service configuration object (value in the dictionary) must match the
    /// type of the service constructor's configuration parameter, or must be null if the service
    /// constructor does not accept a configuration parameter.
    ///
    ///
    /// Applications that enable member-level trimming or NativeAOT must call (cref:AddService)
    /// instead of adding directly to this dictionary. A service type that is added directly is
    /// activated with reflection, which a trimmed application may not support.
    prop Services IDictionary[Type, object?] {
        get;
        private set;
    }

    /// Adds a service type to the configuration.
    /// @param serviceType Service type that extends the (cref:SshService) abstract
    /// class and has a public constructor that takes a (cref:SshSession) parameter and
    /// optionally a configuration parameter.
    /// @param serviceConfig Configuration object passed to the service constructor on
    /// activation; must match the type of the service constructor's configuration parameter, or
    /// must be null if the service constructor does not accept a configuration parameter.
    /// @remarks Applications that enable member-level trimming or NativeAOT must use this method to
    /// add services instead of adding directly to the (cref:Services) dictionary.
    func AddService(
        @DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors) serviceType Type?,
        serviceConfig object? = nil
    ) {
        if serviceType == cast[Type?](nil) {
            throw ArgumentNullException("serviceType")
        }
        if !typeof(SshService).IsAssignableFrom(serviceType) {
            throw ArgumentException("Service type must be a subclass of SshService.", "serviceType")
        }
        Services.Add(serviceType, serviceConfig)
        this.serviceConstructors[serviceType] = SshService.GetActivationConstructors(serviceType)
    }

    /// Gets the activation constructors that were found when a service type was added with
    /// (cref:AddService).
    internal func TryGetServiceConstructors(serviceType Type, out constructors []ConstructorInfo) bool {
        return this.serviceConstructors.TryGetValue(serviceType, out constructors)
    }

    /// Gets the list of enabled authentication methods.
    /// @remarks Add or remove constants from (cref:Ssh.Messages.AuthenticationMethods) to restrict
    /// which client authentication methods the client will try or the server will allow. In any
    /// case, the client or server must handle the (cref:SshSession.Authenticating) event
    /// to perform authentication.
    prop AuthenticationMethods ICollection[string] {
        get;
        private set;
    }

    /// Gets a dictionary that maps from known message numbers to message types.
    /// @remarks Message types must extend the (cref:SshMessage) abstract class and have a
    /// public parameter-less constructor.
    ///
    ///
    /// Message subclasses that do not have a distinct message type from their base class
    /// must not be included in this dictionary.
    ///
    ///
    /// Applications that enable member-level trimming or NativeAOT must call (cref:AddMessage)
    /// instead of adding directly to this dictionary. A message type that is added directly is
    /// created with reflection, which a trimmed application may not support.
    prop Messages IDictionary[uint8, Type] {
        get;
    }

    /// Gets a dictionary that maps from message number and context tuples to message types.
    /// @remarks Services like (cref:AuthenticationService) may set the current message context
    /// to disambiguate when the same message number may be re-used in different contexts.
    ///
    ///
    /// Applications that enable member-level trimming or NativeAOT must call
    /// (cref:AddMessage(Type,string)) instead of adding directly to this dictionary. A message type
    /// that is added directly is created with reflection, which a trimmed application may not
    /// support.
    prop ContextualMessages IDictionary[(MessageType uint8, MessageContext string), Type] {
        get;
    }

    /// Adds a message to the configuration.
    /// @param messageType Message type that extends (cref:SshMessage).
    /// @remarks The message type must be decorated with a (cref:SshMessageAttribute) that
    /// specifies the message number.
    ///
    /// Applications that enable member-level trimming or NativeAOT must use this method to add
    /// messages instead of adding directly to the (cref:Messages) dictionary.
    func AddMessage(@DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors) messageType Type?) {
        let messageNumber = GetMessageNumber(messageType)
        Messages.Add(messageNumber, messageType!!)
        AddMessageFactory(messageType!!)
    }

    /// Adds a message to the configuration, for a message number that may be re-used for different
    /// message types depending on the current message context.
    /// @param messageType Message type that extends (cref:SshMessage).
    /// @param messageContext Message context in which the message number maps to the message type,
    /// for example an authentication method name.
    /// @remarks The message type must be decorated with a (cref:SshMessageAttribute) that
    /// specifies the message number.
    ///
    /// Applications that enable member-level trimming or NativeAOT must use this method to add
    /// contextual messages instead of adding directly to the (cref:ContextualMessages) dictionary.
    func AddMessage(
        @DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors) messageType Type?,
        messageContext string?
    ) {
        if messageContext == nil {
            throw ArgumentNullException("messageContext")
        }
        let messageNumber = GetMessageNumber(messageType)
        ContextualMessages.Add((messageNumber, messageContext), messageType!!)
        AddMessageFactory(messageType!!)
    }

    /// Gets the factory that creates instances of a message type that was added with
    /// (cref:AddMessage), or null if the message type was not added that way.
    internal func GetMessageFactory(messageType Type) Func[SshMessage]? {
        if this.messageFactories.TryGetValue(messageType, out var factory) {
            return factory
        }
        return nil
    }

    /// Adds a built-in message type to the configuration, with a known message number.
    private func AddMessage(messageType Type, messageNumber uint8, factory Func[SshMessage]) {
        Messages.Add(messageNumber, messageType)
        this.messageFactories[messageType] = factory
    }

    /// Adds a built-in contextual message type to the configuration, with a known message number.
    private func AddMessage(messageType Type, messageNumber uint8, messageContext string, factory Func[SshMessage]) {
        ContextualMessages.Add((messageNumber, messageContext), messageType)
        this.messageFactories[messageType] = factory
    }

    /// Looks up the public parameter-less constructor of a message type while its trimming
    /// annotation is in scope, and caches a factory that invokes it.
    private func AddMessageFactory(
        @DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors) messageType Type
    ) {
        // Without a usable constructor no factory is cached, and creating the message fails the
        // same way it always has.
        if let constructor = messageType.GetConstructor(Type.EmptyTypes) {
            this.messageFactories.TryAdd(messageType, () -> cast[SshMessage](constructor.Invoke(nil)))
        }
    }

    private func GetMessageNumber(messageType Type?) uint8 {
        if messageType == cast[Type?](nil) {
            throw ArgumentNullException("messageType")
        }
        if !typeof(SshMessage).IsAssignableFrom(messageType) {
            throw ArgumentException("Message type must be a subclass of SshMessage.", "messageType")
        }
        let messageAttribute SshMessageAttribute? = cast[SshMessageAttribute?](
            messageType.GetCustomAttributes(typeof(SshMessageAttribute), false).FirstOrDefault()
        )
        if messageAttribute == nil {
            throw ArgumentException("Message type must have an SshMessage attribute.")
        }
        return messageAttribute.Number
    }

    /// Gets the collection of algorithms that are enabled for key exchange.
    /// @remarks Client and server sides negotiate which of these algorithms will be used.
    ///
    /// If this collection includes `null`, and if negotiation selects it, then the session is
    /// allowed to skip key exchange and connect with no security of any kind: No key exchange,
    /// no authentication, no encryption, no HMAC, and no compression.
    prop KeyExchangeAlgorithms ICollection[KeyExchangeAlgorithm?] {
        get;
        private set;
    }

    /// Gets the collection of algorithms that are enabled for server (host) and client
    /// public-key authentication.
    /// @remarks Client and server sides negotiate which of these algorithms will be used.
    prop PublicKeyAlgorithms ICollection[PublicKeyAlgorithm?] {
        get;
        private set;
    }

    /// Gets the collection of algorithms that are enabled for encryption.
    /// @remarks Client and server sides negotiate which of these algorithms will be used.
    prop EncryptionAlgorithms ICollection[EncryptionAlgorithm?] {
        get;
        private set;
    }

    /// Gets the collection of algorithms that are enabled for message integrity (HMAC).
    /// @remarks Client and server sides negotiate which of these algorithms will be used.
    prop HmacAlgorithms ICollection[HmacAlgorithm?] {
        get;
        private set;
    }

    /// Gets the collection of algorithms that are enabled for message compression.
    /// @remarks Client and server sides negotiate which of these algorithms will be used.
    prop CompressionAlgorithms ICollection[CompressionAlgorithm?] {
        get;
        private set;
    }

    internal func GetKeyExchangeAlgorithm(name string?) KeyExchangeAlgorithm? -> GetAlgorithm(
        KeyExchangeAlgorithms,
        name
    )

    internal func GetPublicKeyAlgorithm(name string?) PublicKeyAlgorithm? -> GetAlgorithm(PublicKeyAlgorithms, name)

    internal func GetEncryptionAlgorithm(name string?) EncryptionAlgorithm? -> GetAlgorithm(EncryptionAlgorithms, name)

    internal func GetHmacAlgorithm(name string?) HmacAlgorithm? -> GetAlgorithm(HmacAlgorithms, name)

    internal func GetCompressionAlgorithm(name string?) CompressionAlgorithm? -> GetAlgorithm(
        CompressionAlgorithms,
        name
    )
    internal prop AvailableKeyExchangeAlgorithms IEnumerable[string] -> GetAvailableAlgorithmNames(
        KeyExchangeAlgorithms
    )
    internal prop AvailablePublicKeyAlgorithms IEnumerable[string] -> GetAvailableAlgorithmNames(PublicKeyAlgorithms)
    internal prop AvailableEncryptionAlgorithms IEnumerable[string] -> GetAvailableAlgorithmNames(EncryptionAlgorithms)
    internal prop AvailableHmacAlgorithms IEnumerable[string] -> GetAvailableAlgorithmNames(HmacAlgorithms)
    internal prop AvailableCompressionAlgorithms IEnumerable[string] -> GetAvailableAlgorithmNames(
        CompressionAlgorithms
    )

    /// Enables tracing of all channel data messages.
    /// @remarks Unlike other configuration, this option may be adjusted any time while the session
    /// is active. Channel data tracing produces a large volume of trace events, so
    /// it is primarily meant only for debugging.
    prop TraceChannelData bool {
        get -> this.traceChannelData
        set {
            if value != this.traceChannelData {
                this.traceChannelData = value
                ConfigurationChanged?(this, EventArgs.Empty)
            }
        }
    }

    private var traceChannelData bool
    internal event ConfigurationChanged EventHandler[EventArgs]

    /// Gets or sets the number of times the server will allow a client to attempt to
    /// authenticate.
    /// @remarks The default value is 5.
    ///
    /// This setting applies only to server sessions. If the client has failed to authenticate
    /// after the maximum number of atttempts, the server will close the session.
    ///
    /// The SSH protocol allows a client to make multiple attempts to authenticate with
    /// the server, e.g. to find which public key algorithm a server will support, or to
    /// retry a mis-typed password. This maximum prevents unlimited retries, which would
    /// make it easier to "guess" a password.
    ///
    /// In certain applications the server may only support a single authentication method
    /// (which is not a typed password). Then it could be appropriate to set this value to 1.
    prop MaxClientAuthenticationAttempts int32 {
        get -> this.maxClientAuthenticationAttempts
        set -> EnsureUnlocked().maxClientAuthenticationAttempts = value
    }

    /// Gets or sets whether the client sends a key-exchange "guess" message before receiving
    /// the server's key-exchange algorithm preferences, slightly reducing the time to connect.
    /// @remarks This setting only applies to client sessions. (The server always supports the option when
    /// used by a client.)
    ///
    /// The "guess" mechanism is somewhat ambiguously defined in the SSH protocol spec, and as
    /// a result is not implemented or incorrectly implemented by some server implementations,
    /// including older versions of this library. Therefore it is disabled in the default
    /// configuration, and should only be enabled when connecting to a known-good server.
    prop EnableKeyExchangeGuess bool {
        get -> this.enableKeyExchangeGuess
        set -> EnsureUnlocked().enableKeyExchangeGuess = value
    }

    /// Gets or sets the timeout duration for keeping a connection alive in seconds.
    prop KeepAliveTimeoutInSeconds int32 {
        get -> this.keepAliveTimeoutInSeconds
        set -> EnsureUnlocked().keepAliveTimeoutInSeconds = value
    }

    /// Gets or sets a value that determines how often keys will be rotated during a session.
    /// @remarks This should only be changed for testing purposes.
    private var _keyRotationThreshold int32 = 512 * 1024 * 1024

    internal prop KeyRotationThreshold int32 {
        get {
            return _keyRotationThreshold
        }
        set {
            _keyRotationThreshold = value
        }
    }

    shared {
        let Default SshSessionConfiguration = SshSessionConfiguration(useSecurity: true).Lock()
        let DefaultWithReconnect SshSessionConfiguration = SshSessionConfiguration(
            useSecurity: true,
            enableCompression: false,
            enableReconnect: true
        ).Lock()
        let NoSecurity SshSessionConfiguration = SshSessionConfiguration(useSecurity: false).Lock()

        internal func GetAlgorithmNamesList[T SshAlgorithm](algorithms IEnumerable[T?]) IEnumerable[string] {
            return algorithms.Select((a T?) -> a?.Name ?? "none").Distinct()
        }

        private func GetAlgorithm[T SshAlgorithm](algorithms ICollection[T?], name string?) T? {
            let alg T? = algorithms.FirstOrDefault((a T?) -> (a?.Name ?? "none") == name)
            if name != "none" && (alg == nil || alg?.IsAvailable == false) {
                throw NotSupportedException("${typeof(T).Name} not supported: $name")
            }
            return alg
        }

        private func GetAvailableAlgorithmNames[T SshAlgorithm](algorithms ICollection[T?]) IEnumerable[string] {
            return algorithms.Where((a T?) -> a?.IsAvailable != false).Select((a T?) -> a?.Name ?? "none")
        }
    }
}
