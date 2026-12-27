// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import AuthMethods = Microsoft.DevTunnels.Ssh.Messages.AuthenticationMethods
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.Messages
import Microsoft.DevTunnels.Ssh.Services
import System
import System.Collections.Generic
import System.Collections.ObjectModel
import System.Diagnostics.CodeAnalysis
import System.Linq

/// Specifies the sets of algorithms and other configuration for an SSH session.
/// @remarks Each collection of algorithms is in order of preference. Server and client
/// negotiate the most-preferred algorithm that is supported by both.
open class SshSessionConfiguration {
    private var locked bool
    private var enableKeyExchangeGuess bool
    private var maxClientAuthenticationAttempts int32 = 5
    private var keepAliveTimeoutInSeconds int32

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
        // from each type's [SssMessage] attribute. Message subclasses that do not have distinct
        // message numbers are not registered here.
        AddMessage(typeof(DisconnectMessage), DisconnectMessage.MessageNumber)
        AddMessage(typeof(IgnoreMessage), IgnoreMessage.MessageNumber)
        AddMessage(typeof(UnimplementedMessage), UnimplementedMessage.MessageNumber)
        AddMessage(typeof(DebugMessage), DebugMessage.MessageNumber)
        AddMessage(typeof(ServiceRequestMessage), ServiceRequestMessage.MessageNumber)
        AddMessage(typeof(ServiceAcceptMessage), ServiceAcceptMessage.MessageNumber)
        AddMessage(typeof(ExtensionInfoMessage), ExtensionInfoMessage.MessageNumber)
        AddMessage(typeof(KeyExchangeInitMessage), KeyExchangeInitMessage.MessageNumber)
        AddMessage(typeof(NewKeysMessage), NewKeysMessage.MessageNumber)
        AddMessage(typeof(KeyExchangeDhInitMessage), KeyExchangeDhInitMessage.MessageNumber)
        AddMessage(typeof(KeyExchangeDhReplyMessage), KeyExchangeDhReplyMessage.MessageNumber)
        AddMessage(typeof(AuthenticationRequestMessage), AuthenticationRequestMessage.MessageNumber)
        AddMessage(typeof(AuthenticationFailureMessage), AuthenticationFailureMessage.MessageNumber)
        AddMessage(typeof(AuthenticationSuccessMessage), AuthenticationSuccessMessage.MessageNumber)
        // Some authentication message numbers (60-69) may be re-used for different message types
        // depending on the current authentication context.
        AddMessage(typeof(PublicKeyOkMessage), PublicKeyOkMessage.MessageNumber, AuthMethods.PublicKey)
        AddMessage(
            typeof(AuthenticationInfoRequestMessage),
            AuthenticationInfoRequestMessage.MessageNumber,
            AuthMethods.KeyboardInteractive
        )
        AddMessage(
            typeof(AuthenticationInfoResponseMessage),
            AuthenticationInfoResponseMessage.MessageNumber,
            AuthMethods.KeyboardInteractive
        )
        AddMessage(typeof(SessionRequestMessage), SessionRequestMessage.MessageNumber)
        AddMessage(typeof(SessionRequestSuccessMessage), SessionRequestSuccessMessage.MessageNumber)
        AddMessage(typeof(SessionRequestFailureMessage), SessionRequestFailureMessage.MessageNumber)
        AddMessage(typeof(ChannelOpenMessage), ChannelOpenMessage.MessageNumber)
        AddMessage(typeof(ChannelOpenConfirmationMessage), ChannelOpenConfirmationMessage.MessageNumber)
        AddMessage(typeof(ChannelOpenFailureMessage), ChannelOpenFailureMessage.MessageNumber)
        AddMessage(typeof(ChannelWindowAdjustMessage), ChannelWindowAdjustMessage.MessageNumber)
        AddMessage(typeof(ChannelDataMessage), ChannelDataMessage.MessageNumber)
        AddMessage(typeof(ChannelEofMessage), ChannelEofMessage.MessageNumber)
        AddMessage(typeof(ChannelCloseMessage), ChannelCloseMessage.MessageNumber)
        AddMessage(typeof(ChannelRequestMessage), ChannelRequestMessage.MessageNumber)
        AddMessage(typeof(ChannelSuccessMessage), ChannelSuccessMessage.MessageNumber)
        AddMessage(typeof(ChannelFailureMessage), ChannelFailureMessage.MessageNumber)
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
    /// Applications that enable member-level trimming must call (cref:AddService) instead
    /// of adding directly to this dictionary.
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
    /// @remarks Applications that enable member-level trimming must use this method to add services
    /// instead of adding directly to the (cref:Services) dictionary.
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
    prop Messages IDictionary[uint8, Type] {
        get;
    }

    /// Gets a dictionary that maps from message number and context tuples to message types.
    /// @remarks Services like (cref:AuthenticationService) may set the current message context
    /// to disambiguate when the same message number may be re-used in different contexts.
    prop ContextualMessages IDictionary[(MessageType uint8, MessageContext string), Type] {
        get;
    }

    /// Adds a message to the configuration.
    /// @param messageType Message type that extends (cref:SshMessage).
    /// @remarks The message type must be decorated with a (cref:SshMessageAttribute) that
    /// specifies the message number.
    func AddMessage(@DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors) messageType Type?) {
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
        AddMessage(messageType, messageAttribute.Number)
    }

    /// Adds a message type to the configuration, with a known message number.
    private func AddMessage(
        @DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors) messageType Type,
        messageNumber uint8
    ) {
        Messages.Add(messageNumber, messageType)
    }

    private func AddMessage(
        @DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors) messageType Type,
        messageNumber uint8,
        messageContext string
    ) {
        ContextualMessages.Add((messageNumber, messageContext), messageType)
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
