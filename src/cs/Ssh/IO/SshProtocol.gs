// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.IO

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.Messages
import Microsoft.DevTunnels.Ssh.Metrics
import Microsoft.DevTunnels.Ssh.Services
import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Linq
import System.Security.Cryptography
import System.Text
import System.Threading
import System.Threading.Tasks

@file: DefineSymbol("TRACE")

/// Implements the base SSH protocol (sending and receiving messages) over a Stream.
internal class SshProtocol : IDisposable {
    private var stream Stream?
    private let config SshSessionConfiguration
    private let metrics SessionMetrics
    private let sessionSemaphore SemaphoreSlim
    private let trace TraceSource
    private var inboundPacketSequence uint64
    private var outboundPacketSequence uint64
    private var inboundFlow uint32
    private var outboundFlow uint32
    private var lastIncomingTimestamp int64

    private struct SequencedMessage {
        init($sequence uint64, message SshMessage) {
            Sequence = $sequence
            Message = message
            SentTime = 0
        }

        prop Sequence uint64 {
            get;
        }

        prop Message SshMessage {
            get;
        }

        prop SentTime int64
    }

    // Sent messages are kept for a short time, until the other side acknowledges
    // that they have been received. This enables re-sending lost messages on reconnect.
    private let recentSentMessages Queue[SequencedMessage] = Queue[SequencedMessage]()

    // Initialize buffers that are re-used for each sent/received message.
    // The buffers will be automatically expanded as necessary.
    private var sendWriter SshDataWriter = SshDataWriter(Microsoft.DevTunnels.Ssh.Buffer(1024))

    private var receiveReader SshDataReader = SshDataReader(Microsoft.DevTunnels.Ssh.Buffer(1024))
    private let sendHmacBuffer Microsoft.DevTunnels.Ssh.Buffer = Microsoft.DevTunnels.Ssh.Buffer(128)
    private let receiveHmacBuffer Microsoft.DevTunnels.Ssh.Buffer = Microsoft.DevTunnels.Ssh.Buffer(128)

    init(stream Stream, config SshSessionConfiguration, metrics SessionMetrics, trace TraceSource) {
        this.stream = stream ?? throw ArgumentNullException("stream")
        this.config = config ?? throw ArgumentNullException("config")
        this.metrics = metrics ?? throw ArgumentNullException("metrics")
        this.trace = trace ?? throw ArgumentNullException("trace")
        this.sessionSemaphore = SemaphoreSlim(1)
        if stream.CanTimeout {
            stream.ReadTimeout = int32(LongTimeout.TotalMilliseconds)
            stream.WriteTimeout = int32(LongTimeout.TotalMilliseconds)
        }
    }

    internal prop TraceChannelData bool
    internal prop Extensions IReadOnlyDictionary[string, string]?
    internal prop KeyExchangeService KeyExchangeService?

    internal prop Algorithms SshSessionAlgorithms? {
        get;
        private set;
    }

    internal prop MessageContext string?
    internal prop OutgoingMessagesHaveLatencyInfo bool
    internal prop IncomingMessagesHaveLatencyInfo bool
    internal prop OutgoingMessagesHaveReconnectInfo bool
    internal prop IncomingMessagesHaveReconnectInfo bool
    internal prop LastIncomingSequence uint64 -> this.inboundPacketSequence - uint64(1)

    internal func GetSentMessages(startingSequenceNumber uint64) IList[SshMessage]? {
        if startingSequenceNumber == this.outboundPacketSequence + uint64(1) {
            // The recipient is already up-to-date.
            return Array.Empty[SshMessage]()
        }
        if this.recentSentMessages.Count > 0 && startingSequenceNumber < this.recentSentMessages.Peek().Sequence {
            // The cached recent messages do not go back as far as the requested sequence number.
            // This should never happen because messages are not dropped from this list until
            // the other side acknowledges they have been received, so they should not be
            // requested again after reconnecting.
            return nil
        }
        // Return all messages starting with the requested sequence number.
        // Exclude key exchange messages because they cannot be retransmitted; a reconnected
        // session will do key exchange separately. Also exclude any disconnect messages that
        // may have been attempted when the connection was lost.
        return this
            .recentSentMessages
            .Where((m SequencedMessage) -> m.Sequence >= startingSequenceNumber)
            .Select((m SequencedMessage) -> m.Message)
            .Where((m SshMessage) -> !(m is KeyExchangeMessage || m is DisconnectMessage))
            .ToArray()
    }

    internal async func ReadProtocolVersionAsync(cancellation CancellationToken) string {
        let stream Stream? = this.stream
        if stream == nil {
            throw ObjectDisposedException("Stream")
        }
        // http://tools.ietf.org/html/rfc4253#section-4.2
        let buffer = Microsoft.DevTunnels.Ssh.Buffer(255).Array
        var lineCount = 0
        for var i = 0; i < buffer.Length; i++ {
            let len = await stream.ReadAsync(buffer.AsMemory(i, 1), cancellation).ConfigureAwait(false)
            if len == 0 {
                break
            }
            const CarriageReturn uint8 = uint8(0x0d)
            const LineFeed uint8 = uint8(0x0a)
            if i > 0 && buffer[i - 1] == CarriageReturn && buffer[i] == LineFeed {
                let line = Encoding.UTF8.GetString(buffer, 0, i - 1)
                if line.StartsWith("SSH-", StringComparison.Ordinal) {
                    this.metrics.AddMessageReceived(i + 1)
                    return line
                } else if lineCount > 20 {
                    // Give up if a version string was not found after 20 lines.
                    break
                } else {
                    // Ignore initial lines before the version line.
                    lineCount++
                    i = -1
                }
            }
        }
        throw SshConnectionException("Failed to read the protocol version", SshDisconnectReason.ProtocolError)
    }

    internal async func WriteProtocolVersionAsync(version string, cancellation CancellationToken) {
        let stream Stream? = this.stream
        if stream == nil {
            throw ObjectDisposedException("Stream")
        }
        let data = Encoding.ASCII.GetBytes(version + "\r\n")
        await stream.WriteAsync(data.AsMemory(), cancellation).ConfigureAwait(false)
        await stream.FlushAsync(cancellation).ConfigureAwait(false)
        this.metrics.AddMessageSent(data.Length)
    }

    /// Attempts to read from the stream until the buffer is full.
    /// @returns True if the read succeeded, false if the stream was disposed.
    /// @exception SshConnectionException The read failed for any other
    /// reason.
    private async func ReadAsync(buffer Microsoft.DevTunnels.Ssh.Buffer, cancellation CancellationToken) bool {
        var buffer = buffer
        let stream Stream? = this.stream
        if stream == nil {
            return false
        }
        var offset = 0
        while offset < buffer.Count {
            try {
                let count = await stream.ReadAsync(buffer.Memory.Slice(offset), cancellation).ConfigureAwait(false)
                if count == 0 {
                    return false
                }
                offset += count
            } catch (ObjectDisposedException) {
                this.stream = nil
                return false
            } catch (ex Exception) {
                stream.Dispose()
                this.stream = nil
                this.trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.StreamReadError, ex.ToString())
                throw SshConnectionException("Connection lost.", SshDisconnectReason.ConnectionLost, ex)
            }
        }
        return true
    }

    /// Attempts to write a buffer to the stream.
    /// @returns True if the write succeeded, false if the stream was disposed.
    /// @exception SshConnectionException The write failed for any other
    /// reason.
    private async func WriteAsync(
        data Microsoft.DevTunnels.Ssh.Buffer,
        flush bool,
        cancellation CancellationToken
    ) bool {
        var data = data
        let stream Stream? = this.stream
        if stream == nil {
            return false
        }
        try {
            await stream.WriteAsync(data.Memory, cancellation).ConfigureAwait(false)
            if flush {
                await stream.FlushAsync(cancellation).ConfigureAwait(false)
            }
            return true
        } catch (ObjectDisposedException) {
            this.stream = nil
            return false
        } catch (ex Exception) {
            stream.Dispose()
            this.stream = nil
            this.trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.StreamWriteError, ex.ToString())
            throw SshConnectionException("Connection lost.", SshDisconnectReason.ConnectionLost, ex)
        }
    }

    internal async func HandleNewKeysMessageAsync(cancellation CancellationToken) {
        await this.sessionSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            this.inboundFlow = uint32(0)
            this.outboundFlow = uint32(0)
            Algorithms = KeyExchangeService!!.FinishKeyExchange()
        } finally {
            this.sessionSemaphore.Release()
        }
    }

    /// Attemps to read one message from the stream.
    /// @returns The message, or null if the stream was disposed.
    /// @exception SshConnectionException Reading from the stream failed for
    /// any other reason.
    internal async func ReceiveMessageAsync(cancellation CancellationToken) SshMessage? {
        let algorithms = this.Algorithms
        let compression CompressionAlgorithm? = algorithms?.Decompressor
        let encryption ICipher? = algorithms?.Decipher
        let hmac = algorithms?.MessageVerifier
        // The packet length is not encrypted when in EtM or AEAD mode.
        // So read only the length bytes first, separate from the remaining payload.
        let isLengthEncrypted = !(hmac?.EncryptThenMac == true || hmac?.AuthenticatedEncryption == true)
        let firstBlockSize = uint8(
            (
                if !isLengthEncrypted {
                    int32(PacketLengthSize)
                } else {
                    Math.Max(8, encryption?.BlockLength ?? 8)
                }
            )
        )
        let firstBlock = this.receiveReader.Buffer.Slice(SequenceNumberSize, firstBlockSize)
        if !(await ReadAsync(firstBlock, cancellation).ConfigureAwait(false)) {
            return nil
        }
        let receivedTime = this.metrics.Time
        if encryption != nil && isLengthEncrypted {
            try {
                encryption.Transform(firstBlock, firstBlock)
            } catch (ObjectDisposedException) {
                return nil // The protocol and algorithms were disposed while receiving.

            }
        }
        this.receiveReader.Position = SequenceNumberSize
        let packetLength = this.receiveReader.ReadUInt32()
        if packetLength > MaxPacketLength {
            throw SshConnectionException("Invalid packet length.", SshDisconnectReason.ProtocolError)
        }
        var packet Microsoft.DevTunnels.Ssh.Buffer
        let packetBufferSize = int32((uint32(SequenceNumberSize + PacketLengthSize) + packetLength))
        if this.receiveReader.Buffer.Count < packetBufferSize {
            var expandedBuffer = this.receiveReader.Buffer
            Microsoft.DevTunnels.Ssh.Buffer.Expand(&expandedBuffer, packetBufferSize)
            this.receiveReader = SshDataReader(expandedBuffer)
        }
        var packetWithSequence = this.receiveReader.Buffer.Slice(0, packetBufferSize)
        packet = packetWithSequence.Slice(SequenceNumberSize, packetWithSequence.Count - int32(SequenceNumberSize))
        let followingBlocks = packet.Slice(firstBlockSize, packet.Count - int32(firstBlockSize))
        if followingBlocks.Count > 0 {
            if !(await ReadAsync(followingBlocks, cancellation).ConfigureAwait(false)) {
                return nil
            }
            if hmac?.EncryptThenMac == true {
                // In EtM mode, read and verify the MAC before decrypting.
                if !(await ReadAndVerifyHmacAsync(hmac, packetWithSequence, cancellation).ConfigureAwait(false)) {
                    return nil
                }
            }
            if encryption != nil {
                if hmac?.AuthenticatedEncryption == true {
                    // With a GCM cipher, the MAC is required for decryption.
                    let gcmTag = this.receiveHmacBuffer.Slice(0, hmac.DigestLength)
                    if !(await ReadAsync(gcmTag, cancellation).ConfigureAwait(false)) {
                        return nil
                    }
                    // This doesn't actually verify anything yet (hence the return value is not checked);
                    // it sets the tag that will be used for verification in the following Transform call.
                    hmac.Verify(followingBlocks, gcmTag)
                }
                try {
                    encryption.Transform(followingBlocks, followingBlocks)
                } catch (ex CryptographicException) when hmac?.AuthenticatedEncryption == true {
                    // GCM decryption failed to verify data + tag.
                    throw SshConnectionException("Invalid MAC", SshDisconnectReason.MacError, ex)
                } catch (ObjectDisposedException) {
                    return nil // The protocol and algorithms were disposed while receiving.

                }
            }
        }
        this.receiveReader.Position = SequenceNumberSize + PacketLengthSize
        let paddingLength = this.receiveReader.ReadByte()
        var payload = packet.Slice(
            PacketLengthSize + PaddingLengthSize,
            int32((packetLength - uint32(PaddingLengthSize) - uint32(paddingLength)))
        )
        if hmac?.EncryptThenMac == false && hmac?.AuthenticatedEncryption == false {
            if !(await ReadAndVerifyHmacAsync(hmac, packetWithSequence, cancellation).ConfigureAwait(false)) {
                return nil
            }
        }
        if compression != nil {
            payload = compression.Decompress(payload)
        }
        if IncomingMessagesHaveReconnectInfo {
            // Read the extension info from the end of the payload.
            var lastSequenceSeenByRemote uint64
            var remoteTimeSinceLastReceived uint32
            if IncomingMessagesHaveLatencyInfo {
                var reader = SshDataReader(payload.Slice(payload.Count - 12, 12))
                lastSequenceSeenByRemote = reader.ReadUInt64()
                remoteTimeSinceLastReceived = reader.ReadUInt32()
                payload = payload.Slice(0, payload.Count - 12)
            } else {
                var reader = SshDataReader(payload.Slice(payload.Count - 8, 8))
                lastSequenceSeenByRemote = reader.ReadUInt64()
                remoteTimeSinceLastReceived = uint32(0)
                payload = payload.Slice(0, payload.Count - 8)
            }
            lock this.recentSentMessages {
                // Discard any recently sent messages that were acknowledged.
                while this.recentSentMessages.Count > 0 {
                    let oldestSequenceMessage = this.recentSentMessages.Peek()
                    if oldestSequenceMessage.Sequence > lastSequenceSeenByRemote {
                        break
                    }
                    if this.stream != nil &&
                        IncomingMessagesHaveLatencyInfo &&
                        oldestSequenceMessage.Sequence == lastSequenceSeenByRemote {
                        // Compute the time since the message with the last-seen sequence was sent.
                        // Subtract the time (already in microseconds) between when the remote side
                        // received the msg with the last-seen sequence and sent the current message.
                        let timeSinceSent = receivedTime - oldestSequenceMessage.SentTime
                        let roundTripLatency = int32(
                            Math.Min(int32.MaxValue, timeSinceSent - int64(remoteTimeSinceLastReceived))
                        )
                        this.metrics.UpdateLatency(roundTripLatency, this.trace)
                    }
                    this.recentSentMessages.Dequeue()
                }
            }
        }
        let messageType = payload[0]
        var message SshMessage? = SshMessage.TryCreate(this.config, messageType, MessageContext)
        if message != nil {
            var reader = SshDataReader(payload)
            message.Read(&reader)
        } else {
            message = UnimplementedMessage{
                SequenceNumber: unchecked(uint32(this.inboundPacketSequence)),
                UnimplementedMessageType: messageType
            }
        }
        await this.sessionSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            this.lastIncomingTimestamp = receivedTime
            this.inboundPacketSequence++
            this.inboundFlow += packetLength
        } finally {
            this.sessionSemaphore.Release()
        }
        this.metrics.AddMessageReceived(int32(PacketLengthSize) + int32(packetLength) + hmac?.DigestLength ?? 0)
        if !(message is ChannelDataMessage) {
            this.trace.TraceEvent(
                TraceEventType.Verbose,
                SshTraceEventIds.ReceivingMessage,
                "Receiving #${this.inboundPacketSequence - uint64(1)} $message"
            )
        } else if TraceChannelData {
            this.trace.TraceEvent(
                TraceEventType.Verbose,
                SshTraceEventIds.ReceivingChannelData,
                "Receiving #${this.inboundPacketSequence - uint64(1)} $message"
            )
        }
        await ConsiderReExchangeAsync(initial: false, cancellation).ConfigureAwait(false)
        return message
    }

    /// Attemps to write one message to the stream.
    /// @returns True if writing succeeded, false if the stream was disposed.
    /// @exception SshConnectionException Writing to the stream failed for
    /// any other reason.
    internal async func SendMessageAsync(message SshMessage, cancellation CancellationToken) bool {
        let algorithms = this.Algorithms
        let compression CompressionAlgorithm? = algorithms?.Compressor
        let encryption ICipher? = algorithms?.Cipher
        let hmac IMessageSigner? = algorithms?.MessageSigner
        var result bool
        await this.sessionSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            let blockSize = uint8(Math.Max(8, encryption?.BlockLength ?? 8))
            // Start by writing the uncompressed payload to the buffer at the correct offset.
            let payloadOffset = SequenceNumberSize + PacketLengthSize + int32(PaddingLengthSize)
            this.sendWriter.Position = payloadOffset
            message.Write(&this.sendWriter)
            if OutgoingMessagesHaveReconnectInfo {
                // Write the sequence number of the last inbound packet processed.
                this.sendWriter.Write(LastIncomingSequence)
                if OutgoingMessagesHaveLatencyInfo {
                    // Write the time in microseconds since last packet was received.
                    let timeSinceLastReceivedMessage = uint32(
                        Math.Min(uint32.MaxValue, this.metrics.Time - this.lastIncomingTimestamp)
                    )
                    this.sendWriter.Write(timeSinceLastReceivedMessage)
                }
            }
            var payload = this.sendWriter.Buffer.Slice(payloadOffset, this.sendWriter.Position - payloadOffset)
            if compression != nil {
                payload = compression.Compress(payload)
            }
            // The packet length is not encrypted when in EtM or AEAD mode.
            let isLengthEncrypted = !(hmac?.EncryptThenMac == true || hmac?.AuthenticatedEncryption == true)
            // http://tools.ietf.org/html/rfc4253
            // 6.  Binary Packet Protocol
            // the total length of (packet_length || padding_length || payload || padding)
            // is a multiple of the cipher block size or 8,
            // padding length must between 4 and 255 bytes.
            var paddingLength = uint8(
                (
                    int32(blockSize) - (
                        (
                            (
                                if isLengthEncrypted {
                                    int32(PacketLengthSize)
                                } else {
                                    0
                                }
                            ) +
                                int32(PaddingLengthSize) +
                                payload.Count
                        ) % int32(blockSize)
                    )
                )
            )
            if paddingLength < uint8(4) {
                paddingLength += blockSize
            }
            let packetLength = uint32(PaddingLengthSize) + uint32(payload.Count) + uint32(paddingLength)
            this.sendWriter.Position = SequenceNumberSize
            this.sendWriter.Write(packetLength)
            this.sendWriter.Write(paddingLength)
            // The uncompressed payload was already written at the correct offset.
            // When compression is enabled, rewrite the compressed payload.
            if compression != nil {
                this.sendWriter.Write(payload)
            } else {
                this.sendWriter.Position += payload.Count
            }
            this.sendWriter.WriteRandom(paddingLength)
            var packetWithSequence = this.sendWriter.ToBuffer()
            var packet = packetWithSequence.Slice(
                SequenceNumberSize,
                packetWithSequence.Count - int32(SequenceNumberSize)
            )
            if !(message is ChannelDataMessage) {
                this.trace.TraceEvent(
                    TraceEventType.Verbose,
                    SshTraceEventIds.SendingMessage,
                    "Sending #${this.outboundPacketSequence} $message"
                )
            } else if TraceChannelData {
                this.trace.TraceEvent(
                    TraceEventType.Verbose,
                    SshTraceEventIds.SendingChannelData,
                    "Sending #${this.outboundPacketSequence} $message"
                )
            }
            let sequence_ = this.outboundPacketSequence
            var sequencedMessage = SequencedMessage(sequence_, message)
            this.outboundPacketSequence++
            this.outboundFlow += packetLength
            var mac = default(Microsoft.DevTunnels.Ssh.Buffer)
            try {
                if hmac?.EncryptThenMac == true && encryption != nil {
                    // In EtM mode, compute the MAC after encrypting. And don't encrypt the length.
                    let packetWithoutLength = packet.Slice(PacketLengthSize, packet.Count - int32(PacketLengthSize))
                    encryption.Transform(packetWithoutLength, packetWithoutLength)
                    mac = ComputeHmac(hmac, packetWithSequence, sequence_, this.sendHmacBuffer)
                } else if hmac?.AuthenticatedEncryption == true {
                    // With a GCM cipher, the packet length is not included in the plaintext.
                    let packetWithoutLength = packet.Slice(PacketLengthSize, packet.Count - int32(PacketLengthSize))
                    encryption!!.Transform(packetWithoutLength, packetWithoutLength)
                    // The GCM tag was already generated during the Transform call above;
                    // this just retrieves it.
                    mac = this.sendHmacBuffer.Slice(0, hmac.DigestLength)
                    hmac.Sign(packetWithoutLength, mac)
                } else {
                    if hmac != nil {
                        mac = ComputeHmac(hmac, packetWithSequence, sequence_, this.sendHmacBuffer)
                    }
                    if encryption != nil {
                        encryption.Transform(packet, packet)
                    }
                }
            } catch (ObjectDisposedException) {
                return false // The protocol and algorithms were disposed while receiving.

            }
            sequencedMessage.SentTime = this.metrics.Time
            if this.IncomingMessagesHaveReconnectInfo {
                lock this.recentSentMessages {
                    // Save sent messages in case they need to be re-sent after reconnect.
                    // They'll be discarded soon, after the other side acknowledges them.
                    this.recentSentMessages.Enqueue(sequencedMessage)
                }
            }
            if mac.Count == 0 {
                result = await WriteAsync(packet, flush: true, cancellation).ConfigureAwait(false)
            } else {
                result = await WriteAsync(packet, flush: false, cancellation).ConfigureAwait(false)
                if result {
                    result = await WriteAsync(mac, flush: true, cancellation).ConfigureAwait(false)
                }
            }
            this.metrics.AddMessageSent(int32(PacketLengthSize) + int32(packetLength) + hmac?.DigestLength ?? 0)
        } finally {
            this.sessionSemaphore.TryRelease()
        }
        await ConsiderReExchangeAsync(initial: false, cancellation).ConfigureAwait(false)
        return result
    }

    private async func ReadAndVerifyHmacAsync(
        hmac IVerifier,
        packetWithSequence Microsoft.DevTunnels.Ssh.Buffer,
        cancellation CancellationToken
    ) bool {
        let mac = this.receiveHmacBuffer.Slice(0, hmac.DigestLength)
        if !(await ReadAsync(mac, cancellation).ConfigureAwait(false)) {
            return false
        }
        try {
            let verified = VerifyHmac(hmac, packetWithSequence, this.inboundPacketSequence, mac)
            if !verified {
                throw SshConnectionException("Invalid MAC", SshDisconnectReason.MacError)
            }
        } catch (ObjectDisposedException) {
            return false // The protocol and algorithms were disposed while receiving.

        }
        return true
    }

    internal async func ConsiderReExchangeAsync(initial bool, cancellation CancellationToken) {
        let kexService KeyExchangeService? = KeyExchangeService
        if kexService == nil {
            return
        }
        var kexMessage KeyExchangeInitMessage? = nil
        var kexGuessMessage KeyExchangeDhInitMessage? = nil
        await this.sessionSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
        try {
            if !kexService.Exchanging &&
                (initial || int64((this.inboundFlow + this.outboundFlow)) > int64(this.config.KeyRotationThreshold)) {
                kexMessage, kexGuessMessage = kexService.StartKeyExchange(initial)
            }
        } finally {
            this.sessionSemaphore.Release()
        }
        if kexMessage != nil {
            await SendMessageAsync(kexMessage, cancellation).ConfigureAwait(false)
            if kexGuessMessage != nil {
                await SendMessageAsync(kexGuessMessage, cancellation).ConfigureAwait(false)
            }
        }
    }

    func Disconnect() {
        try {
            this.stream?.Close()
        } catch (ex Exception) {
            this.trace.TraceEvent(TraceEventType.Error, SshTraceEventIds.StreamCloseError, ex.ToString())
        }
        // Lock on the collection while resetting the stream and latency, to avoid
        // a timing issue that could otherwise prevent latency from being reset.
        lock this.recentSentMessages {
            this.stream = nil
            this.metrics.UpdateLatency(0)
        }
    }

    func Dispose() {
        this.Disconnect()
        Algorithms?.Dispose()
        // SemaphoreSlim.Dispose() is not thread-safe and may cause WaitAsync(CancellationToken) not being cancelled
        // when SemaphoreSlim.Dispose is invoked immediately after CancellationTokenSource.Cancel.
        // See https://github.com/dotnet/runtime/issues/59639
        // SemaphoreSlim.Dispose() only disposes it's wait handle, which is not initialized unless its AvailableWaitHandle
        // property is read, which we don't use.
        // this.sessionSemaphore.Dispose();

    }

    shared {
        private const MaxPacketLength uint32 = uint32(1024 * 1024)
        private const PacketLengthSize uint8 = uint8(4)
        private const PaddingLengthSize uint8 = uint8(1)
        private const SequenceNumberSize uint8 = uint8(4)
        private let LongTimeout TimeSpan = TimeSpan.FromDays(1)

        private func ComputeHmac(
            signer ISigner?,
            packetWithSequence Microsoft.DevTunnels.Ssh.Buffer,
            seq uint64,
            hmacBuffer Microsoft.DevTunnels.Ssh.Buffer
        ) Microsoft
            .DevTunnels
            .Ssh
            .Buffer {
            var hmacBuffer = hmacBuffer
            if signer == nil {
                return Microsoft.DevTunnels.Ssh.Buffer.Empty
            }
            var writer = SshDataWriter(packetWithSequence)
            writer.Write(unchecked(uint32(seq)))
            let mac = hmacBuffer.Slice(0, signer.DigestLength)
            signer.Sign(packetWithSequence, mac)
            return mac
        }

        private func VerifyHmac(
            verifier IVerifier?,
            packetWithSequence Microsoft.DevTunnels.Ssh.Buffer,
            seq uint64,
            signature Microsoft.DevTunnels.Ssh.Buffer
        ) bool {
            if verifier == nil {
                return true
            }
            var writer = SshDataWriter(packetWithSequence)
            writer.Write(unchecked(uint32(seq)))
            return verifier.Verify(packetWithSequence, signature)
        }
    }
}
