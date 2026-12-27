package Microsoft.DevTunnels.Ssh.Benchmark

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.IO
import Microsoft.DevTunnels.Ssh.Messages
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Text
import System.Threading.Tasks

internal open class ChannelDataSerializationBenchmark : Benchmark {
    init() : base(
        "Serialize ChannelData",
        "protocol-serialization",
        Dictionary[string, string]{"msg": "channel-data"}
    ) {
        HigherIsBetter[RoundTripTimeMeasurement] = false
    }

    protected open override func RunAsync(stopwatch Stopwatch) Task {
        const Iterations = 1000
        let data = Microsoft.DevTunnels.Ssh.Buffer(32768)
        SshAlgorithms.Random.GetBytes(data)
        let msg = ChannelDataMessage{RecipientChannel: 1, Data: data}
        stopwatch.Restart()
        for var i = 0; i < Iterations; i++ {
            let buffer = msg.ToBuffer()
            var reader = SshDataReader(buffer)
            let msg2 = ChannelDataMessage()
            msg2.Read(&reader)
        }
        stopwatch.Stop()
        AddMeasurement(RoundTripTimeMeasurement, stopwatch.Elapsed.TotalMilliseconds / float64(Iterations))
        return Task.CompletedTask
    }

    open override func VerifyAsync() Task {
        let data = Microsoft.DevTunnels.Ssh.Buffer(256)
        SshAlgorithms.Random.GetBytes(data)
        let msg = ChannelDataMessage{RecipientChannel: 42, Data: data}
        let buffer = msg.ToBuffer()
        var reader = SshDataReader(buffer)
        let msg2 = ChannelDataMessage()
        msg2.Read(&reader)
        if msg2.RecipientChannel != uint32(42) {
            throw Exception("RecipientChannel mismatch: expected 42, got ${msg2.RecipientChannel}")
        }
        if !msg2.Data.SequenceEqual(data) {
            throw Exception("Data mismatch after round-trip")
        }
        return Task.CompletedTask
    }

    open override func DisposeAsync() ValueTask {
        return ValueTask.CompletedTask
    }

    shared {
        private const RoundTripTimeMeasurement string = "Round-trip time (ms)"
    }
}

internal open class ChannelOpenSerializationBenchmark : Benchmark {
    init() : base(
        "Serialize ChannelOpen",
        "protocol-serialization",
        Dictionary[string, string]{"msg": "channel-open"}
    ) {
        HigherIsBetter[RoundTripTimeMeasurement] = false
    }

    protected open override func RunAsync(stopwatch Stopwatch) Task {
        const Iterations = 1000
        let msg = ChannelOpenMessage{
            ChannelType: "session",
            SenderChannel: 0,
            MaxWindowSize: SshChannel.DefaultMaxWindowSize,
            MaxPacketSize: SshChannel.DefaultMaxPacketSize
        }
        stopwatch.Restart()
        for var i = 0; i < Iterations; i++ {
            let buffer = msg.ToBuffer()
            var reader = SshDataReader(buffer)
            let msg2 = ChannelOpenMessage()
            msg2.Read(&reader)
        }
        stopwatch.Stop()
        AddMeasurement(RoundTripTimeMeasurement, stopwatch.Elapsed.TotalMilliseconds / float64(Iterations))
        return Task.CompletedTask
    }

    open override func VerifyAsync() Task {
        let msg = ChannelOpenMessage{
            ChannelType: "session",
            SenderChannel: 7,
            MaxWindowSize: SshChannel.DefaultMaxWindowSize,
            MaxPacketSize: SshChannel.DefaultMaxPacketSize
        }
        let buffer = msg.ToBuffer()
        var reader = SshDataReader(buffer)
        let msg2 = ChannelOpenMessage()
        msg2.Read(&reader)
        if msg2.ChannelType != "session" {
            throw Exception("ChannelType mismatch: expected 'session', got '${msg2.ChannelType}'")
        }
        if msg2.SenderChannel != uint32(7) {
            throw Exception("SenderChannel mismatch: expected 7, got ${msg2.SenderChannel}")
        }
        if msg2.MaxWindowSize != SshChannel.DefaultMaxWindowSize {
            throw Exception(
                "MaxWindowSize mismatch: expected ${SshChannel.DefaultMaxWindowSize}, got ${msg2.MaxWindowSize}"
            )
        }
        return Task.CompletedTask
    }

    open override func DisposeAsync() ValueTask {
        return ValueTask.CompletedTask
    }

    shared {
        private const RoundTripTimeMeasurement string = "Round-trip time (ms)"
    }
}

internal open class KeyExchangeInitSerializationBenchmark : Benchmark {
    init() : base(
        "Serialize KeyExchangeInit",
        "protocol-serialization",
        Dictionary[string, string]{"msg": "kex-init"}
    ) {
        HigherIsBetter[RoundTripTimeMeasurement] = false
    }

    protected open override func RunAsync(stopwatch Stopwatch) Task {
        const Iterations = 1000
        stopwatch.Restart()
        for var i = 0; i < Iterations; i++ {
            // Serialize KEXINIT format: type(1) + cookie(16) + 10 lists + bool + uint32
            var writer = SshDataWriter()
            writer.Write(uint8(20)) // SSH_MSG_KEXINIT
            writer.WriteRandom(16) // cookie
            writer.Write(KexAlgorithms, Encoding.ASCII)
            writer.Write(HostKeyAlgorithms, Encoding.ASCII)
            writer.Write(EncryptionAlgorithms, Encoding.ASCII) // client-to-server
            writer.Write(EncryptionAlgorithms, Encoding.ASCII) // server-to-client
            writer.Write(MacAlgorithms, Encoding.ASCII) // client-to-server
            writer.Write(MacAlgorithms, Encoding.ASCII) // server-to-client
            writer.Write(CompressionAlgorithms, Encoding.ASCII) // client-to-server
            writer.Write(CompressionAlgorithms, Encoding.ASCII) // server-to-client
            writer.Write(Array.Empty[string](), Encoding.ASCII) // languages c-to-s
            writer.Write(Array.Empty[string](), Encoding.ASCII) // languages s-to-c
            writer.Write(false) // first_kex_packet_follows
            writer.Write(0U) // reserved
            let buffer = writer.ToBuffer()
            // Deserialize
            var reader = SshDataReader(buffer)
            reader.ReadByte() // type
            reader.ReadBinary(16U) // cookie
            reader.ReadList(Encoding.ASCII) // kex algorithms
            reader.ReadList(Encoding.ASCII) // host key algorithms
            reader.ReadList(Encoding.ASCII) // encryption c-to-s
            reader.ReadList(Encoding.ASCII) // encryption s-to-c
            reader.ReadList(Encoding.ASCII) // mac c-to-s
            reader.ReadList(Encoding.ASCII) // mac s-to-c
            reader.ReadList(Encoding.ASCII) // compression c-to-s
            reader.ReadList(Encoding.ASCII) // compression s-to-c
            reader.ReadList(Encoding.ASCII) // languages c-to-s
            reader.ReadList(Encoding.ASCII) // languages s-to-c
            reader.ReadBoolean() // first_kex_packet_follows
            reader.ReadUInt32() // reserved

        }
        stopwatch.Stop()
        AddMeasurement(RoundTripTimeMeasurement, stopwatch.Elapsed.TotalMilliseconds / float64(Iterations))
        return Task.CompletedTask
    }

    open override func VerifyAsync() Task {
        // Serialize a KEXINIT with known algorithm lists
        var writer = SshDataWriter()
        writer.Write(uint8(20)) // SSH_MSG_KEXINIT
        writer.WriteRandom(16) // cookie
        writer.Write(KexAlgorithms, Encoding.ASCII)
        writer.Write(HostKeyAlgorithms, Encoding.ASCII)
        writer.Write(EncryptionAlgorithms, Encoding.ASCII)
        writer.Write(EncryptionAlgorithms, Encoding.ASCII)
        writer.Write(MacAlgorithms, Encoding.ASCII)
        writer.Write(MacAlgorithms, Encoding.ASCII)
        writer.Write(CompressionAlgorithms, Encoding.ASCII)
        writer.Write(CompressionAlgorithms, Encoding.ASCII)
        writer.Write(Array.Empty[string](), Encoding.ASCII)
        writer.Write(Array.Empty[string](), Encoding.ASCII)
        writer.Write(false)
        writer.Write(0U)
        let buffer = writer.ToBuffer()
        // Deserialize and verify
        var reader = SshDataReader(buffer)
        reader.ReadByte() // type
        reader.ReadBinary(16U) // cookie
        let kex = reader.ReadList(Encoding.ASCII)
        let hostKey = reader.ReadList(Encoding.ASCII)
        let encCS = reader.ReadList(Encoding.ASCII)
        if !kex.SequenceEqual(KexAlgorithms) {
            throw Exception("KEX algorithm list mismatch after round-trip")
        }
        if !hostKey.SequenceEqual(HostKeyAlgorithms) {
            throw Exception("Host key algorithm list mismatch after round-trip")
        }
        if !encCS.SequenceEqual(EncryptionAlgorithms) {
            throw Exception("Encryption algorithm list mismatch after round-trip")
        }
        return Task.CompletedTask
    }

    open override func DisposeAsync() ValueTask {
        return ValueTask.CompletedTask
    }

    shared {
        private const RoundTripTimeMeasurement string = "Round-trip time (ms)"

        // Realistic algorithm lists matching SSH defaults
        private let KexAlgorithms[]string = []string{
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group16-sha512"
        }

        private let HostKeyAlgorithms[]string = []string{
            "rsa-sha2-256",
            "rsa-sha2-512",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521"
        }
        private let EncryptionAlgorithms[]string = []string{"aes256-gcm@openssh.com", "aes256-cbc", "aes256-ctr"}
        private let MacAlgorithms[]string = []string{
            "hmac-sha2-256",
            "hmac-sha2-512",
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-512-etm@openssh.com"
        }
        private let CompressionAlgorithms[]string = []string{"none"}
    }
}

internal open class KexCycleBenchmark : Benchmark {
    init() : base(
        "KEX Cycle ECDH P-384",
        "protocol-kex-cycle",
        Dictionary[string, string]{"algo": "ecdh-sha2-nistp384"}
    ) {
        HigherIsBetter[KexCycleTimeMeasurement] = false
    }

    protected open override func RunAsync(stopwatch Stopwatch) Task {
        let kexAlgorithm = SshAlgorithms.KeyExchange.EcdhNistp384
        let hostKeyAlgorithm = SshAlgorithms.PublicKey.ECDsaSha2Nistp384
        // Pre-generate server host key (outside timed section)
        using let hostKeyPair = hostKeyAlgorithm.GenerateKeyPair(384)
        stopwatch.Restart()
        // 1. Both sides serialize KEXINIT
        SerializeKexInit()
        SerializeKexInit()
        // 2. Client starts key exchange
        using let clientKex = kexAlgorithm.CreateKeyExchange()
        let clientPublic = clientKex.StartKeyExchange()
        // 3. Serialize client's DH_INIT (E value)
        var dhInitWriter = SshDataWriter()
        dhInitWriter.Write(uint8(30)) // SSH_MSG_KEXDH_INIT
        dhInitWriter.WriteBinary(clientPublic)
        let dhInitBuffer = dhInitWriter.ToBuffer()
        // 4. Server receives DH_INIT, deserializes E
        var dhInitReader = SshDataReader(dhInitBuffer)
        dhInitReader.ReadByte() // type
        let clientE = dhInitReader.ReadBinary()
        // 5. Server does key exchange
        using let serverKex = kexAlgorithm.CreateKeyExchange()
        let serverPublic = serverKex.StartKeyExchange()
        let _ = serverKex.DecryptKeyExchange(clientE)
        // 6. Server signs exchange hash and serializes DH_REPLY
        let testData = Microsoft.DevTunnels.Ssh.Buffer(48)
        SshAlgorithms.Random.GetBytes(testData)
        using let signer = hostKeyAlgorithm.CreateSigner(hostKeyPair)
        let signature = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
        signer.Sign(testData, signature)
        var dhReplyWriter = SshDataWriter()
        dhReplyWriter.Write(uint8(31)) // SSH_MSG_KEXDH_REPLY
        dhReplyWriter.WriteBinary(hostKeyPair.GetPublicKeyBytes())
        dhReplyWriter.WriteBinary(serverPublic)
        dhReplyWriter.WriteBinary(signature)
        let dhReplyBuffer = dhReplyWriter.ToBuffer()
        // 7. Client receives DH_REPLY, deserializes
        var dhReplyReader = SshDataReader(dhReplyBuffer)
        dhReplyReader.ReadByte() // type
        let _ = dhReplyReader.ReadBinary() // hostKey
        let serverF = dhReplyReader.ReadBinary()
        let sig = dhReplyReader.ReadBinary()
        // 8. Client completes key exchange
        let _ = clientKex.DecryptKeyExchange(serverF)
        // 9. Client verifies signature
        using let verifier = hostKeyAlgorithm.CreateVerifier(hostKeyPair)
        verifier.Verify(testData, sig)
        stopwatch.Stop()
        AddMeasurement(KexCycleTimeMeasurement, stopwatch.Elapsed.TotalMilliseconds)
        return Task.CompletedTask
    }

    open override func DisposeAsync() ValueTask {
        return ValueTask.CompletedTask
    }

    shared {
        private const KexCycleTimeMeasurement string = "KEX cycle time (ms)"

        private func SerializeKexInit() {
            var writer = SshDataWriter()
            writer.Write(uint8(20)) // SSH_MSG_KEXINIT
            writer.WriteRandom(16) // cookie
            writer.Write([]string{"ecdh-sha2-nistp384"}, Encoding.ASCII)
            writer.Write([]string{"ecdsa-sha2-nistp384"}, Encoding.ASCII)
            writer.Write([]string{"aes256-gcm@openssh.com"}, Encoding.ASCII)
            writer.Write([]string{"aes256-gcm@openssh.com"}, Encoding.ASCII)
            writer.Write([]string{"hmac-sha2-256"}, Encoding.ASCII)
            writer.Write([]string{"hmac-sha2-256"}, Encoding.ASCII)
            writer.Write([]string{"none"}, Encoding.ASCII)
            writer.Write([]string{"none"}, Encoding.ASCII)
            writer.Write(Array.Empty[string](), Encoding.ASCII)
            writer.Write(Array.Empty[string](), Encoding.ASCII)
            writer.Write(false)
            writer.Write(0U)
        }
    }
}
