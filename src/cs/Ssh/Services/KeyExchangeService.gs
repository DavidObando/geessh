// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Services

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.IO
import Microsoft.DevTunnels.Ssh.Messages
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Text
import System.Threading
import System.Threading.Tasks

@file: DefineSymbol("TRACE")

/// Handles SSH protocol messages related to key-exchange and algorithm negotiation.
@ServiceActivation(ServiceRequest = "ssh-keyexchange")
internal class KeyExchangeService : SshService {
    private var isInitialExchange bool
    private var exchangeContext ExchangeContext?

    init(session SshSession) : base(session) { }

    internal prop HostKey IKeyPair?
    internal prop Exchanging bool -> this.exchangeContext != nil

    internal func StartKeyExchange(isInitialExchange bool)(
        InitMessage KeyExchangeInitMessage,
        GuessMessage KeyExchangeDhInitMessage?
    ) {
        this.isInitialExchange = isInitialExchange
        this.exchangeContext = ExchangeContext()
        let kexInitMessage = CreateKeyExchangeInitMessage()
        var kexGuessMessage KeyExchangeDhInitMessage? = nil
        if Session is SshClientSession {
            if isInitialExchange && Session.Config.EnableKeyExchangeGuess {
                kexGuessMessage = CreateKeyExchangeGuessMessage()
                kexInitMessage.FirstKexPacketFollows = (kexGuessMessage != nil)
            }
            this.exchangeContext!!.ClientKexInitPayload = kexInitMessage.ToBuffer().ToArray()
        } else {
            this.exchangeContext!!.ServerKexInitPayload = kexInitMessage.ToBuffer().ToArray()
        }
        return (kexInitMessage, kexGuessMessage)
    }

    internal func FinishKeyExchange() SshSessionAlgorithms {
        if this.exchangeContext == nil {
            throw SshConnectionException("Key exchange not started.", SshDisconnectReason.ProtocolError)
        }
        let newAlgorithms SshSessionAlgorithms? = this.exchangeContext!!.NewAlgorithms
        if newAlgorithms == nil {
            throw SshConnectionException("Key exchange not completed.", SshDisconnectReason.ProtocolError)
        }
        newAlgorithms.IsExtensionInfoRequested = this.exchangeContext!!.IsExtensionInfoRequested
        this.exchangeContext = nil
        return newAlgorithms
    }

    internal func AbortKeyExchange() {
        this.exchangeContext = nil
    }

    internal func HandleMessageAsync(message SshMessage, cancellation CancellationToken) Task {
        return switch message {
            case m is KeyExchangeInitMessage: HandleMessageAsync(m, cancellation)
            case m is KeyExchangeDhInitMessage: HandleMessageAsync(m, cancellation)
            case m is KeyExchangeDhReplyMessage: HandleMessageAsync(m, cancellation)
            default: Task.CompletedTask
        }
    }

    private func CreateKeyExchangeInitMessage() KeyExchangeInitMessage {
        // Reference RFC 8308: Signaling of Extension Negotiation in Key Exchange.
        let extinfo = if Session is SshServerSession {
            ServerExtensionInfoSignal
        } else {
            ClientExtensionInfoSignal
        }
        let message = KeyExchangeInitMessage{
            KeyExchangeAlgorithms: Session.Config.AvailableKeyExchangeAlgorithms.Concat([]string{extinfo}).ToArray(),
            ServerHostKeyAlgorithms: GetPublicKeyAlgorithms().ToArray()
        }
        message.EncryptionAlgorithmsClientToServer = (
            message.EncryptionAlgorithmsServerToClient = Session.Config.AvailableEncryptionAlgorithms.ToArray()
        )
        message.MacAlgorithmsClientToServer = (
            message.MacAlgorithmsServerToClient = Session.Config.AvailableHmacAlgorithms.ToArray()
        )
        message.CompressionAlgorithmsClientToServer = (
            message.CompressionAlgorithmsServerToClient = Session.Config.AvailableCompressionAlgorithms.ToArray()
        )
        message.LanguagesClientToServer = []string{string.Empty}
        message.LanguagesServerToClient = []string{string.Empty}
        message.FirstKexPacketFollows = false
        message.Reserved = uint32(0)
        return message
    }

    /// Gets the list of public key algorithms that the current session can support.
    /// For a server session the list is filtered based on the available private keys.
    private func GetPublicKeyAlgorithms() IEnumerable[string] {
        var publicKeyAlgorithms IEnumerable[PublicKeyAlgorithm?] = List[PublicKeyAlgorithm?](
            Session.Config.PublicKeyAlgorithms
        )
        if Session is SshServerSession serverSession && publicKeyAlgorithms.Count() > 1 {
            let privateKeyAlgorithms IEnumerable[string?]? = serverSession
                .Credentials
                ?.PublicKeys
                ?.Select((k IKeyPair) -> k?.KeyAlgorithmName)
            if privateKeyAlgorithms != nil {
                publicKeyAlgorithms = publicKeyAlgorithms.Where(
                    (a PublicKeyAlgorithm?) -> a != nil && privateKeyAlgorithms.Contains(a.KeyAlgorithmName)
                )
            }
        }
        let publicKeyAlgorithmNames = SshSessionConfiguration.GetAlgorithmNamesList(publicKeyAlgorithms).ToArray()
        return publicKeyAlgorithmNames
    }

    private func CreateKeyExchangeGuessMessage() KeyExchangeDhInitMessage? {
        if this.exchangeContext == nil {
            throw SshConnectionException("Key exchange not started.", SshDisconnectReason.ProtocolError)
        }
        // Select the first key exchange algorithm as the "guess". (They are in preferential order.)
        let kexAlgorithm KeyExchangeAlgorithm? = Session
            .Config
            .KeyExchangeAlgorithms
            .FirstOrDefault((a KeyExchangeAlgorithm?) -> a?.IsAvailable == true)
        if kexAlgorithm == nil {
            return nil
        }
        this.exchangeContext!!.KeyExchange = kexAlgorithm.Name
        this.exchangeContext!!.Exchange = kexAlgorithm.CreateKeyExchange()
        this.exchangeContext!!.ExchangeValue = this.exchangeContext!!.Exchange!!.StartKeyExchange().ToArray()
        let guess = KeyExchangeDhInitMessage{E: this.exchangeContext!!.ExchangeValue!!}
        return guess
    }

    private async func HandleMessageAsync(message KeyExchangeInitMessage, cancellation CancellationToken) {
        if this.exchangeContext == nil {
            throw SshConnectionException("Key exchange not started.", SshDisconnectReason.ProtocolError)
        }
        this.exchangeContext!!.KeyExchange = ChooseAlgorithm(
            "KeyExchange",
            Session.Config.AvailableKeyExchangeAlgorithms,
            message.KeyExchangeAlgorithms
        )
        if this.exchangeContext!!.KeyExchange == "none" {
            Session.Trace.TraceEvent(
                TraceEventType.Verbose,
                SshTraceEventIds.AlgorithmNegotiation,
                "Client and server negotiated no security. Cancelling key-exchange."
            )
            // The connection service is normally activated after authentication. But when there is
            // no key-exchange there will be no authentication, so connections must be enabled now.
            Session.ActivateService[ConnectionService]()
            this.exchangeContext!!.NewAlgorithms = SshSessionAlgorithms()
            await Session.HandleMessageAsync(NewKeysMessage(), cancellation).ConfigureAwait(false)
            return
        } else {
            this.exchangeContext!!.PublicKey = ChooseAlgorithm(
                "PublicKey",
                GetPublicKeyAlgorithms(),
                message.ServerHostKeyAlgorithms
            )
            this.exchangeContext!!.ClientEncryption = ChooseAlgorithm(
                "ClientEncryption",
                Session.Config.AvailableEncryptionAlgorithms,
                message.EncryptionAlgorithmsClientToServer
            )
            this.exchangeContext!!.ServerEncryption = ChooseAlgorithm(
                "ServerEncryption",
                Session.Config.AvailableEncryptionAlgorithms,
                message.EncryptionAlgorithmsServerToClient
            )
            this.exchangeContext!!.ClientHmac = ChooseAlgorithm(
                "ClientHmac",
                Session.Config.AvailableHmacAlgorithms,
                message.MacAlgorithmsClientToServer
            )
            this.exchangeContext!!.ServerHmac = ChooseAlgorithm(
                "ServerHmac",
                Session.Config.AvailableHmacAlgorithms,
                message.MacAlgorithmsServerToClient
            )
            this.exchangeContext!!.ClientCompression = ChooseAlgorithm(
                "ClientCompression",
                Session.Config.AvailableCompressionAlgorithms,
                message.CompressionAlgorithmsClientToServer
            )
            this.exchangeContext!!.ServerCompression = ChooseAlgorithm(
                "ServerCompression",
                Session.Config.AvailableCompressionAlgorithms,
                message.CompressionAlgorithmsServerToClient
            )
        }
        if Session is SshClientSession {
            this.exchangeContext!!.ServerKexInitPayload = message.ToBuffer().ToArray()
            // If the exchange value is already initialized then this side sent a guess.
            let alreadySentGuess = this.exchangeContext!!.ExchangeValue != nil
            // Check if the negotiated algorithm is the one preferred by THIS side.
            // This means if there was a "guess" at kex initialization then it was correct.
            let negotiatedKexAlgorithmIsPreferred = this.exchangeContext!!.KeyExchange == Session
                .Config
                .AvailableKeyExchangeAlgorithms
                .FirstOrDefault()
            // If a guess was not sent, or the guess was wrong, send the init message now.
            if !alreadySentGuess || !negotiatedKexAlgorithmIsPreferred {
                let kexAlgorithm KeyExchangeAlgorithm? = Session.Config.GetKeyExchangeAlgorithm(
                    this.exchangeContext!!.KeyExchange
                )
                if kexAlgorithm != nil {
                    this.exchangeContext!!.Exchange = kexAlgorithm.CreateKeyExchange()
                    this.exchangeContext!!.ExchangeValue = this.exchangeContext!!.Exchange!!.StartKeyExchange()
                        .ToArray()
                    let reply = KeyExchangeDhInitMessage{E: this.exchangeContext!!.ExchangeValue!!}
                    await Session.SendMessageAsync(reply, cancellation).ConfigureAwait(false)
                }
            } else {
                Trace.TraceEvent(
                    TraceEventType.Verbose,
                    SshTraceEventIds.AlgorithmNegotiation,
                    "Already sent correct guess for key-exchange init."
                )
            }
            this.exchangeContext!!.IsExtensionInfoRequested = this.isInitialExchange &&
                message.KeyExchangeAlgorithms?.Contains(ServerExtensionInfoSignal) == true
        } else {
            if message.FirstKexPacketFollows {
                // The remote side indicated it is sending a guess immediately following.
                // Check if the negotiated algorithm is the one preferred by the OTHER side.
                // If so, the following "guess" will be correct. Otherwise it must be ignored.
                let negotiatedKexAlgorithmIsPreferred = this.exchangeContext!!.KeyExchange == message
                    .KeyExchangeAlgorithms
                    ?.FirstOrDefault()
                let guessResult = (
                    if negotiatedKexAlgorithmIsPreferred {
                        "correct"
                    } else {
                        "incorrect"
                    }
                )
                let traceMessage = "Client's ${"KeyExchange"} guess " +
                    "(${this.exchangeContext!!.KeyExchange}) was $guessResult."
                Session.Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.AlgorithmNegotiation, traceMessage)
                this.exchangeContext!!.DiscardGuessedInit = !negotiatedKexAlgorithmIsPreferred
            }
            this.exchangeContext!!.ClientKexInitPayload = message.ToBuffer().ToArray()
            this.exchangeContext!!.IsExtensionInfoRequested = this.isInitialExchange &&
                message.KeyExchangeAlgorithms?.Contains(ClientExtensionInfoSignal) == true
        }
    }

    /// Handle server side key exchange.
    /// @param message Key exchange init message sent by the client
    /// @param cancellation Cancellation token
    private async func HandleMessageAsync(message KeyExchangeDhInitMessage, cancellation CancellationToken) {
        let serverSession SshServerSession? = Session as SshServerSession
        if serverSession == nil {
            return
        }
        if this.exchangeContext == nil || this.exchangeContext!!.PublicKey == nil {
            throw SshConnectionException("Key exchange not started.", SshDisconnectReason.ProtocolError)
        }
        if this.exchangeContext!!.DiscardGuessedInit {
            // Algorithm negotiation determined that an incorrect guess would be received.
            this.exchangeContext!!.DiscardGuessedInit = false
            return
        }
        let kexAlg KeyExchangeAlgorithm? = Session.Config.GetKeyExchangeAlgorithm(this.exchangeContext!!.KeyExchange)
        if kexAlg == nil {
            throw NotSupportedException(
                "Key exchange not supported for algorithm: " + this.exchangeContext!!.KeyExchange
            )
        }
        let publicKeyAlg PublicKeyAlgorithm? = Session.Config.GetPublicKeyAlgorithm(this.exchangeContext!!.PublicKey)
        if publicKeyAlg == nil {
            throw NotSupportedException("Public key algorithm not supported: " + this.exchangeContext!!.PublicKey)
        }
        var privateKey IKeyPair? = nil
        if serverSession.Credentials?.PublicKeys != nil {
            let publicKey = serverSession
                .Credentials
                .PublicKeys
                .FirstOrDefault((k IKeyPair) -> k != nil && k.KeyAlgorithmName == publicKeyAlg.KeyAlgorithmName)
            privateKey = publicKey
            if privateKey?.HasPrivateKey == false {
                let privateKeyProvider PrivateKeyProvider? = serverSession.Credentials?.PrivateKeyProvider
                if privateKeyProvider == nil {
                    throw InvalidOperationException("A private key provider is required.")
                }
                privateKey = await privateKeyProvider(publicKey!!, cancellation).ConfigureAwait(false)
            }
        }
        if privateKey == nil {
            throw InvalidOperationException("Private key not found for algorithm: " + this.exchangeContext!!.PublicKey)
        }
        let clientEncryption = Session.Config.GetEncryptionAlgorithm(this.exchangeContext!!.ClientEncryption)
        let serverEncryption = Session.Config.GetEncryptionAlgorithm(this.exchangeContext!!.ServerEncryption)
        let serverHmac = Session.Config.GetHmacAlgorithm(this.exchangeContext!!.ServerHmac)
        let clientHmac = Session.Config.GetHmacAlgorithm(this.exchangeContext!!.ClientHmac)
        let keyExchange = kexAlg.CreateKeyExchange()
        let clientExchangeValue = message.E
        let serverExchangeValue = keyExchange.StartKeyExchange()
        let sharedSecret = keyExchange.DecryptKeyExchange(clientExchangeValue)
        // RFC 8332 §3: Host key blob MUST use "ssh-rsa", not the signature algorithm name.
        // PuTTY-based clients (FileZilla, WinSCP) reject host keys with wrong key type.
        let hostKeyAndCerts = privateKey.GetPublicKeyBytes(publicKeyAlg.KeyAlgorithmName)
        var exchangeHash = ComputeExchangeHash(
            keyExchange,
            hostKeyAndCerts,
            clientExchangeValue,
            serverExchangeValue,
            sharedSecret
        )
        if Session.SessionId == nil {
            this.Session.SessionId = exchangeHash.ToArray()
        }
        ComputeKeys(
            keyExchange,
            sharedSecret,
            exchangeHash,
            clientEncryption,
            serverEncryption,
            clientHmac,
            serverHmac,
            out var clientCipherIV,
            out var serverCipherIV,
            out var clientCipherKey,
            out var serverCipherKey,
            out var clientHmacKey,
            out var serverHmacKey
        )
        let cipher = serverEncryption?.CreateCipher(true, serverCipherKey, serverCipherIV)
        let decipher = clientEncryption?.CreateCipher(false, clientCipherKey, clientCipherIV)
        let signer = serverHmac?.CreateSigner(serverHmacKey)
        let verifier = clientHmac?.CreateVerifier(clientHmacKey)
        this.exchangeContext!!.NewAlgorithms = SshSessionAlgorithms{
            PublicKeyAlgorithmName: this.exchangeContext!!.PublicKey,
            Cipher: cipher,
            Decipher: decipher,
            Signer: signer,
            Verifier: verifier,
            MessageSigner: cipher as IMessageSigner ?? signer,
            MessageVerifier: decipher as IMessageVerifier ?? verifier,
            Compressor: Session.Config.GetCompressionAlgorithm(this.exchangeContext!!.ServerCompression),
            Decompressor: Session.Config.GetCompressionAlgorithm(this.exchangeContext!!.ClientCompression)
        }
        clientCipherIV.Clear()
        clientCipherKey.Clear()
        clientHmacKey.Clear()
        serverCipherIV.Clear()
        serverCipherKey.Clear()
        serverHmacKey.Clear()
        let exchangeSigner = publicKeyAlg.CreateSigner(privateKey)
        var signature = Microsoft.DevTunnels.Ssh.Buffer(exchangeSigner.DigestLength)
        exchangeSigner.Sign(exchangeHash, signature)
        signature = publicKeyAlg.CreateSignatureData(signature)
        let reply = KeyExchangeDhReplyMessage{HostKey: hostKeyAndCerts, F: serverExchangeValue, Signature: signature}
        await Session.SendMessageAsync(reply, cancellation).ConfigureAwait(false)
        await Session.SendMessageAsync(NewKeysMessage(), cancellation).ConfigureAwait(false)
    }

    /// Handle client side key exchange.
    /// @param message Key exchange reply sent by the server
    /// @param cancellation Cancellation token
    private async func HandleMessageAsync(message KeyExchangeDhReplyMessage, cancellation CancellationToken) {
        if !(Session is SshClientSession) {
            return
        }
        if this.exchangeContext == nil {
            throw SshConnectionException("Key exchange not started.", SshDisconnectReason.ProtocolError)
        }
        let keyExchange IKeyExchange? = this.exchangeContext!!.Exchange
        let publicKeyAlg PublicKeyAlgorithm? = Session.Config.GetPublicKeyAlgorithm(this.exchangeContext!!.PublicKey)
        let clientEncryption = Session.Config.GetEncryptionAlgorithm(this.exchangeContext!!.ClientEncryption)
        let serverEncryption = Session.Config.GetEncryptionAlgorithm(this.exchangeContext!!.ServerEncryption)
        let serverHmac = Session.Config.GetHmacAlgorithm(this.exchangeContext!!.ServerHmac)
        let clientHmac = Session.Config.GetHmacAlgorithm(this.exchangeContext!!.ClientHmac)
        let clientExchangeValue[]?uint8 = this.exchangeContext!!.ExchangeValue
        let serverExchangeValue = message.F
        if keyExchange == nil || publicKeyAlg == nil || clientExchangeValue == nil {
            throw SshConnectionException(
                "Failed to initialize crypto after key exchange.",
                SshDisconnectReason.KeyExchangeFailed
            )
        }
        // Load the server's public key bytes into a key pair object.
        HostKey = publicKeyAlg.CreateKeyPair()
        HostKey!!.SetPublicKeyBytes(message.HostKey)
        let sharedSecret = keyExchange.DecryptKeyExchange(serverExchangeValue)
        let hostKeyAndCerts = message.HostKey
        var exchangeHash = ComputeExchangeHash(
            keyExchange,
            hostKeyAndCerts,
            clientExchangeValue,
            serverExchangeValue,
            sharedSecret
        )
        let signature = publicKeyAlg.ReadSignatureData(message.Signature)
        let exchangeVerifier = publicKeyAlg.CreateVerifier(HostKey!!)
        let verified = exchangeVerifier.Verify(exchangeHash, signature)
        if !verified {
            throw SshConnectionException(
                "Host key verification failed for public-key algorithm: ${publicKeyAlg.Name}",
                SshDisconnectReason.HostKeyNotVerifiable
            )
        }
        if Session.SessionId == nil {
            this.Session.SessionId = exchangeHash.ToArray()
        }
        ComputeKeys(
            keyExchange,
            sharedSecret,
            exchangeHash,
            clientEncryption,
            serverEncryption,
            clientHmac,
            serverHmac,
            out var clientCipherIV,
            out var serverCipherIV,
            out var clientCipherKey,
            out var serverCipherKey,
            out var clientHmacKey,
            out var serverHmacKey
        )
        let cipher = clientEncryption?.CreateCipher(true, clientCipherKey, clientCipherIV)
        let decipher = serverEncryption?.CreateCipher(false, serverCipherKey, serverCipherIV)
        let signer = clientHmac?.CreateSigner(clientHmacKey)
        let verifier = serverHmac?.CreateVerifier(serverHmacKey)
        this.exchangeContext!!.NewAlgorithms = SshSessionAlgorithms{
            PublicKeyAlgorithmName: this.exchangeContext!!.PublicKey,
            Cipher: cipher,
            Decipher: decipher,
            Signer: signer,
            Verifier: verifier,
            MessageSigner: cipher as IMessageSigner ?? signer,
            MessageVerifier: decipher as IMessageVerifier ?? verifier,
            Compressor: Session.Config.GetCompressionAlgorithm(this.exchangeContext!!.ClientCompression),
            Decompressor: Session.Config.GetCompressionAlgorithm(this.exchangeContext!!.ServerCompression)
        }
        clientCipherIV.Clear()
        clientCipherKey.Clear()
        clientHmacKey.Clear()
        serverCipherIV.Clear()
        serverCipherKey.Clear()
        serverHmacKey.Clear()
        await Session.SendMessageAsync(NewKeysMessage(), cancellation).ConfigureAwait(false)
    }

    private func ChooseAlgorithm(
        label string,
        localAlgorithms IEnumerable[string],
        remoteAlgorithms IEnumerable[string]?
    ) string {
        // Ensure consistent results if the client and server list the same algorithms
        // in different order of preference.
        var serverAlgorithms IEnumerable[string]
        var clientAlgorithms IEnumerable[string]
        if Session is SshServerSession {
            serverAlgorithms = localAlgorithms
            clientAlgorithms = remoteAlgorithms ?? Array.Empty[string]()
        } else {
            serverAlgorithms = remoteAlgorithms ?? Array.Empty[string]()
            clientAlgorithms = localAlgorithms
        }
        let negotiationDetail = "$label negotiation: " +
            "Server (${string.Join(", ", serverAlgorithms)}) " +
            "Client (${string.Join(", ", clientAlgorithms)})"
        for client in clientAlgorithms {
            for server in serverAlgorithms {
                if server == client {
                    let result = server
                    Session.Trace.TraceEvent(
                        TraceEventType.Verbose,
                        SshTraceEventIds.AlgorithmNegotiation,
                        "$negotiationDetail => $result"
                    )
                    return result
                }
            }
        }
        throw SshConnectionException("Failed " + negotiationDetail, SshDisconnectReason.KeyExchangeFailed)
    }

    private func ComputeExchangeHash(
        keyExchange IKeyExchange,
        hostKeyAndCerts Microsoft.DevTunnels.Ssh.Buffer,
        clientExchangeValue Microsoft.DevTunnels.Ssh.Buffer,
        serverExchangeValue Microsoft.DevTunnels.Ssh.Buffer,
        sharedSecret Microsoft.DevTunnels.Ssh.Buffer
    ) Microsoft
        .DevTunnels
        .Ssh
        .Buffer {
        var clientExchangeValue = clientExchangeValue
        var serverExchangeValue = serverExchangeValue
        var sharedSecret = sharedSecret
        if Session.RemoteVersion == nil {
            throw InvalidOperationException("Version exchange not completed.")
        }
        var writer = SshDataWriter{}
        if Session is SshClientSession {
            writer.Write(SshSession.LocalVersion.ToString(), Encoding.ASCII)
            writer.Write(Session.RemoteVersion!!.ToString(), Encoding.ASCII)
        } else {
            writer.Write(Session.RemoteVersion!!.ToString(), Encoding.ASCII)
            writer.Write(SshSession.LocalVersion.ToString(), Encoding.ASCII)
        }
        writer.WriteBinary(this.exchangeContext?.ClientKexInitPayload ?? Array.Empty[uint8]())
        writer.WriteBinary(this.exchangeContext?.ServerKexInitPayload ?? Array.Empty[uint8]())
        writer.WriteBinary(hostKeyAndCerts)
        // These values are formatted as bigints (with leading zeroes if the first bit is high)
        // even though they might not really be bigints, depending on the key-exchange algorithm.
        writer.Write(BigInt.FromByteArray(clientExchangeValue.ToArray(), unsigned: true))
        writer.Write(BigInt.FromByteArray(serverExchangeValue.ToArray(), unsigned: true))
        writer.Write(BigInt.FromByteArray(sharedSecret.ToArray(), unsigned: true))
        let result = Microsoft.DevTunnels.Ssh.Buffer(keyExchange.DigestLength)
        keyExchange.Sign(writer.ToBuffer(), result)
        return result
    }

    private func ComputeKeys(
        keyExchange IKeyExchange,
        sharedSecret Microsoft.DevTunnels.Ssh.Buffer,
        exchangeHash Microsoft.DevTunnels.Ssh.Buffer,
        clientEncryption EncryptionAlgorithm?,
        serverEncryption EncryptionAlgorithm?,
        clientHmac HmacAlgorithm?,
        serverHmac HmacAlgorithm?,
        out clientCipherIV Microsoft.DevTunnels.Ssh.Buffer,
        out serverCipherIV Microsoft.DevTunnels.Ssh.Buffer,
        out clientCipherKey Microsoft.DevTunnels.Ssh.Buffer,
        out serverCipherKey Microsoft.DevTunnels.Ssh.Buffer,
        out clientHmacKey Microsoft.DevTunnels.Ssh.Buffer,
        out serverHmacKey Microsoft.DevTunnels.Ssh.Buffer
    ) {
        var writer = SshDataWriter(
            Microsoft
                .DevTunnels
                .Ssh
                .Buffer(
                4 + sharedSecret.Count + exchangeHash.Count + Math.Max(
                    1 + (Session.SessionId?.Length ?? 0),
                    keyExchange.DigestLength
                )
            )
        )
        writer.WriteBinary(sharedSecret)
        writer.Write(exchangeHash)
        let offset = writer.Position
        clientCipherIV = if clientEncryption == nil {
            Microsoft.DevTunnels.Ssh.Buffer.Empty
        } else {
            ComputeKey(keyExchange, writer, offset, clientEncryption.BlockLength, 'A')
        }
        serverCipherIV = if serverEncryption == nil {
            Microsoft.DevTunnels.Ssh.Buffer.Empty
        } else {
            ComputeKey(keyExchange, writer, offset, serverEncryption.BlockLength, 'B')
        }
        clientCipherKey = if clientEncryption == nil {
            Microsoft.DevTunnels.Ssh.Buffer.Empty
        } else {
            ComputeKey(keyExchange, writer, offset, clientEncryption.KeyLength, 'C')
        }
        serverCipherKey = if serverEncryption == nil {
            Microsoft.DevTunnels.Ssh.Buffer.Empty
        } else {
            ComputeKey(keyExchange, writer, offset, serverEncryption.KeyLength, 'D')
        }
        clientHmacKey = if clientHmac == nil {
            Microsoft.DevTunnels.Ssh.Buffer.Empty
        } else {
            ComputeKey(keyExchange, writer, offset, clientHmac.KeyLength, 'E')
        }
        serverHmacKey = if serverHmac == nil {
            Microsoft.DevTunnels.Ssh.Buffer.Empty
        } else {
            ComputeKey(keyExchange, writer, offset, serverHmac.KeyLength, 'F')
        }
    }

    private func ComputeKey(
        keyExchange IKeyExchange,
        writer SshDataWriter,
        writerOffset int32,
        blockSize int32,
        letter char
    ) Microsoft
        .DevTunnels
        .Ssh
        .Buffer {
        var writer = writer
        if Session.SessionId == nil {
            throw InvalidOperationException("Session ID not established.")
        }
        let keyBuffer = Microsoft.DevTunnels.Ssh.Buffer(blockSize)
        var keyBufferIndex = 0
        var currentHash = Microsoft.DevTunnels.Ssh.Buffer.Empty
        while keyBufferIndex < blockSize {
            writer.Position = writerOffset
            if currentHash.Count == 0 {
                writer.Write(uint8(letter))
                writer.Write(Session.SessionId!!)
            } else {
                writer.Write(currentHash)
            }
            currentHash = Microsoft.DevTunnels.Ssh.Buffer(keyExchange.DigestLength)
            keyExchange.Sign(writer.ToBuffer(), currentHash)
            let currentHashLength = Math.Min(currentHash.Count, blockSize - keyBufferIndex)
            currentHash.Slice(0, currentHashLength).CopyTo(keyBuffer, keyBufferIndex)
            keyBufferIndex += currentHashLength
        }
        currentHash.Clear()
        return keyBuffer
    }

    private class ExchangeContext {
        prop DiscardGuessedInit bool
        prop KeyExchange string?
        prop PublicKey string?
        prop ClientEncryption string?
        prop ServerEncryption string?
        prop ClientHmac string?
        prop ServerHmac string?
        prop ClientCompression string?
        prop ServerCompression string?
        prop ClientKexInitPayload[]?uint8
        prop ServerKexInitPayload[]?uint8
        prop ExchangeValue[]?uint8
        prop Exchange IKeyExchange?
        prop NewAlgorithms SshSessionAlgorithms?
        prop IsExtensionInfoRequested bool
    }

    shared {
        const Name string = "ssh-keyexchange"
        private const ServerExtensionInfoSignal string = "ext-info-s"
        private const ClientExtensionInfoSignal string = "ext-info-c"
    }
}
