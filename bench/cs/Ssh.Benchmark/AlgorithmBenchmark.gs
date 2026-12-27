package Microsoft.DevTunnels.Ssh.Benchmark

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Threading.Tasks

internal open class EncryptionBenchmark : Benchmark {
    private let algorithm EncryptionAlgorithm
    private let payloadSize int32

    init(algorithm EncryptionAlgorithm, payloadSize int32) : base(
        "Encryption ${algorithm.Name} ${payloadSize}B",
        "algorithm-encryption",
        Dictionary[string, string]{"algo": algorithm.Name, "size": payloadSize.ToString()}
    ) {
        HigherIsBetter[EncryptDecryptTimeMeasurement] = false
        this.algorithm = algorithm
        this.payloadSize = payloadSize
    }

    protected open override func RunAsync(stopwatch Stopwatch) Task {
        let key = Microsoft.DevTunnels.Ssh.Buffer(algorithm.KeyLength)
        var encIv = Microsoft.DevTunnels.Ssh.Buffer(algorithm.BlockLength)
        let decIv = Microsoft.DevTunnels.Ssh.Buffer(algorithm.BlockLength)
        SshAlgorithms.Random.GetBytes(key)
        SshAlgorithms.Random.GetBytes(encIv)
        encIv.CopyTo(decIv)
        // Round payload to block length
        let blockLen = algorithm.BlockLength
        var alignedSize = (payloadSize / blockLen) * blockLen
        if alignedSize < blockLen {
            alignedSize = blockLen
        }
        let plaintext = Microsoft.DevTunnels.Ssh.Buffer(alignedSize)
        SshAlgorithms.Random.GetBytes(plaintext)
        let ciphertext = Microsoft.DevTunnels.Ssh.Buffer(alignedSize)
        let decrypted = Microsoft.DevTunnels.Ssh.Buffer(alignedSize)
        using let encCipher = algorithm.CreateCipher(true, key, encIv)
        using let decCipher = algorithm.CreateCipher(false, key, decIv)
        stopwatch.Restart()
        encCipher.Transform(plaintext, ciphertext)
        // For GCM, copy tag from encryptor to decryptor
        if encCipher is IMessageSigner signer && decCipher is IMessageVerifier verifier {
            let tag = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
            signer.Sign(plaintext, tag)
            verifier.Verify(ciphertext, tag)
        }
        decCipher.Transform(ciphertext, decrypted)
        stopwatch.Stop()
        AddMeasurement(EncryptDecryptTimeMeasurement, stopwatch.Elapsed.TotalMilliseconds)
        // Skip throughput for small payloads — sub-millisecond operations produce
        // wildly noisy MB/s values due to timer resolution limits.
        if alignedSize >= 4096 {
            let megabytes = float64(alignedSize) / float64((1024 * 1024))
            let seconds = stopwatch.Elapsed.TotalSeconds
            AddMeasurement(
                ThroughputMeasurement,
                if seconds > float64(0.0) {
                    megabytes / seconds
                } else {
                    float64(0.0)
                }
            )
        }
        return Task.CompletedTask
    }

    open override func VerifyAsync() Task {
        let key = Microsoft.DevTunnels.Ssh.Buffer(algorithm.KeyLength)
        var encIv = Microsoft.DevTunnels.Ssh.Buffer(algorithm.BlockLength)
        let decIv = Microsoft.DevTunnels.Ssh.Buffer(algorithm.BlockLength)
        SshAlgorithms.Random.GetBytes(key)
        SshAlgorithms.Random.GetBytes(encIv)
        encIv.CopyTo(decIv)
        let blockLen = algorithm.BlockLength
        var alignedSize = (payloadSize / blockLen) * blockLen
        if alignedSize < blockLen {
            alignedSize = blockLen
        }
        var plaintext = Microsoft.DevTunnels.Ssh.Buffer(alignedSize)
        SshAlgorithms.Random.GetBytes(plaintext)
        let original = plaintext.ToArray()
        let ciphertext = Microsoft.DevTunnels.Ssh.Buffer(alignedSize)
        let decrypted = Microsoft.DevTunnels.Ssh.Buffer(alignedSize)
        using let encCipher = algorithm.CreateCipher(true, key, encIv)
        using let decCipher = algorithm.CreateCipher(false, key, decIv)
        encCipher.Transform(plaintext, ciphertext)
        // Check ciphertext differs from plaintext
        if ciphertext.SequenceEqual(plaintext) {
            throw Exception("Ciphertext equals plaintext — encryption did nothing")
        }
        if encCipher is IMessageSigner signer && decCipher is IMessageVerifier verifier {
            let tag = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
            signer.Sign(plaintext, tag)
            verifier.Verify(ciphertext, tag)
        }
        decCipher.Transform(ciphertext, decrypted)
        // Check decrypted matches original
        if !decrypted.SequenceEqual(cast[Microsoft.DevTunnels.Ssh.Buffer](original)) {
            throw Exception("Decrypted data does not match original")
        }
        return Task.CompletedTask
    }

    open override func DisposeAsync() ValueTask {
        return ValueTask.CompletedTask
    }

    shared {
        private const EncryptDecryptTimeMeasurement string = "Encrypt+Decrypt time (ms)"
        private const ThroughputMeasurement string = "Throughput (MB/s)"
    }
}

internal open class HmacBenchmark : Benchmark {
    private let algorithm HmacAlgorithm

    init(algorithm HmacAlgorithm) : base(
        "HMAC ${algorithm.Name}",
        "algorithm-hmac",
        Dictionary[string, string]{"algo": algorithm.Name}
    ) {
        HigherIsBetter[SignVerifyTimeMeasurement] = false
        this.algorithm = algorithm
    }

    protected open override func RunAsync(stopwatch Stopwatch) Task {
        let key = Microsoft.DevTunnels.Ssh.Buffer(algorithm.KeyLength)
        SshAlgorithms.Random.GetBytes(key)
        using let signer = algorithm.CreateSigner(key)
        using let verifier = algorithm.CreateVerifier(key)
        let data = Microsoft.DevTunnels.Ssh.Buffer(256)
        SshAlgorithms.Random.GetBytes(data)
        let signature = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
        stopwatch.Restart()
        signer.Sign(data, signature)
        verifier.Verify(data, signature)
        stopwatch.Stop()
        AddMeasurement(SignVerifyTimeMeasurement, stopwatch.Elapsed.TotalMilliseconds)
        return Task.CompletedTask
    }

    open override func VerifyAsync() Task {
        let key = Microsoft.DevTunnels.Ssh.Buffer(algorithm.KeyLength)
        SshAlgorithms.Random.GetBytes(key)
        using let signer = algorithm.CreateSigner(key)
        using let verifier = algorithm.CreateVerifier(key)
        var data = Microsoft.DevTunnels.Ssh.Buffer(256)
        SshAlgorithms.Random.GetBytes(data)
        let signature = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
        signer.Sign(data, signature)
        if !verifier.Verify(data, signature) {
            throw Exception("Valid signature failed verification")
        }
        // Tamper with data
        let tampered = data.ToArray()
        tampered[0] ^= uint8(0xFF)
        if verifier.Verify(cast[Microsoft.DevTunnels.Ssh.Buffer](tampered), signature) {
            throw Exception("Tampered data passed verification")
        }
        return Task.CompletedTask
    }

    open override func DisposeAsync() ValueTask {
        return ValueTask.CompletedTask
    }

    shared {
        private const SignVerifyTimeMeasurement string = "Sign+Verify time (ms)"
    }
}

internal open class KeyExchangeBenchmark : Benchmark {
    private let algorithm KeyExchangeAlgorithm

    init(algorithm KeyExchangeAlgorithm) : base(
        "KEX ${algorithm.Name}",
        "algorithm-kex",
        Dictionary[string, string]{"algo": algorithm.Name}
    ) {
        HigherIsBetter[KexTimeMeasurement] = false
        this.algorithm = algorithm
    }

    protected open override func RunAsync(stopwatch Stopwatch) Task {
        using let clientKex = algorithm.CreateKeyExchange()
        using let serverKex = algorithm.CreateKeyExchange()
        stopwatch.Restart()
        let clientPublic = clientKex.StartKeyExchange()
        let serverPublic = serverKex.StartKeyExchange()
        let clientSecret = clientKex.DecryptKeyExchange(serverPublic)
        let serverSecret = serverKex.DecryptKeyExchange(clientPublic)
        stopwatch.Stop()
        AddMeasurement(KexTimeMeasurement, stopwatch.Elapsed.TotalMilliseconds)
        return Task.CompletedTask
    }

    open override func VerifyAsync() Task {
        using let clientKex = algorithm.CreateKeyExchange()
        using let serverKex = algorithm.CreateKeyExchange()
        let clientPublic = clientKex.StartKeyExchange()
        let serverPublic = serverKex.StartKeyExchange()
        let clientSecret = clientKex.DecryptKeyExchange(serverPublic)
        let serverSecret = serverKex.DecryptKeyExchange(clientPublic)
        if clientSecret == cast[Microsoft.DevTunnels.Ssh.Buffer?](nil) || clientSecret.Count == 0 {
            throw Exception("Client shared secret is empty")
        }
        if !clientSecret.SequenceEqual(serverSecret) {
            throw Exception("Shared secrets differ")
        }
        return Task.CompletedTask
    }

    open override func DisposeAsync() ValueTask {
        return ValueTask.CompletedTask
    }

    shared {
        private const KexTimeMeasurement string = "Key exchange time (ms)"
    }
}

internal open class KeygenBenchmark : Benchmark {
    private let algorithm PublicKeyAlgorithm
    private let keySizeInBits int32

    init(algorithm PublicKeyAlgorithm, keySizeInBits int32) : base(
        "Keygen ${algorithm.KeyAlgorithmName} $keySizeInBits",
        "algorithm-keygen",
        Dictionary[string, string]{"algo": algorithm.KeyAlgorithmName, "size": keySizeInBits.ToString()}
    ) {
        HigherIsBetter[KeygenTimeMeasurement] = false
        this.algorithm = algorithm
        this.keySizeInBits = keySizeInBits
    }

    protected open override func RunAsync(stopwatch Stopwatch) Task {
        stopwatch.Restart()
        using let keyPair = algorithm.GenerateKeyPair(keySizeInBits)
        // Force key materialization. .NET RSA.Create() is lazy and defers actual
        // key generation until first use; without this the measurement reads ~0.
        keyPair.GetPublicKeyBytes(algorithm.KeyAlgorithmName)
        stopwatch.Stop()
        AddMeasurement(KeygenTimeMeasurement, stopwatch.Elapsed.TotalMilliseconds)
        return Task.CompletedTask
    }

    open override func VerifyAsync() Task {
        using let keyPair = algorithm.GenerateKeyPair(keySizeInBits)
        // Verify the generated key has the expected bit size.
        KeySizeVerification.VerifyKeySize(keyPair, keySizeInBits, algorithm.KeyAlgorithmName)
        using let signer = algorithm.CreateSigner(keyPair)
        using let verifier = algorithm.CreateVerifier(keyPair)
        let data = Microsoft.DevTunnels.Ssh.Buffer(256)
        SshAlgorithms.Random.GetBytes(data)
        let signature = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
        signer.Sign(data, signature)
        if !verifier.Verify(data, signature) {
            throw Exception("Generated key cannot verify its own signature")
        }
        return Task.CompletedTask
    }

    open override func DisposeAsync() ValueTask {
        return ValueTask.CompletedTask
    }

    shared {
        private const KeygenTimeMeasurement string = "Keygen time (ms)"
    }
}

internal open class SignatureBenchmark : Benchmark {
    private let algorithm PublicKeyAlgorithm
    private let keySizeInBits int32

    init(algorithm PublicKeyAlgorithm, keySizeInBits int32) : base(
        "Signature ${algorithm.Name} $keySizeInBits",
        "algorithm-signature",
        Dictionary[string, string]{"algo": algorithm.Name, "size": keySizeInBits.ToString()}
    ) {
        HigherIsBetter[SignVerifyTimeMeasurement] = false
        this.algorithm = algorithm
        this.keySizeInBits = keySizeInBits
    }

    protected open override func RunAsync(stopwatch Stopwatch) Task {
        using let keyPair = algorithm.GenerateKeyPair(keySizeInBits)
        using let signer = algorithm.CreateSigner(keyPair)
        using let verifier = algorithm.CreateVerifier(keyPair)
        let data = Microsoft.DevTunnels.Ssh.Buffer(256)
        SshAlgorithms.Random.GetBytes(data)
        let signature = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
        stopwatch.Restart()
        signer.Sign(data, signature)
        verifier.Verify(data, signature)
        stopwatch.Stop()
        AddMeasurement(SignVerifyTimeMeasurement, stopwatch.Elapsed.TotalMilliseconds)
        return Task.CompletedTask
    }

    open override func VerifyAsync() Task {
        using let keyPair = algorithm.GenerateKeyPair(keySizeInBits)
        // Verify the generated key has the expected bit size.
        KeySizeVerification.VerifyKeySize(keyPair, keySizeInBits, algorithm.KeyAlgorithmName)
        using let signer = algorithm.CreateSigner(keyPair)
        using let verifier = algorithm.CreateVerifier(keyPair)
        let data = Microsoft.DevTunnels.Ssh.Buffer(256)
        SshAlgorithms.Random.GetBytes(data)
        let signature = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
        signer.Sign(data, signature)
        if !verifier.Verify(data, signature) {
            throw Exception("Valid signature failed verification")
        }
        let wrongData = Microsoft.DevTunnels.Ssh.Buffer(256)
        SshAlgorithms.Random.GetBytes(wrongData)
        if verifier.Verify(wrongData, signature) {
            throw Exception("Wrong data passed verification")
        }
        return Task.CompletedTask
    }

    open override func DisposeAsync() ValueTask {
        return ValueTask.CompletedTask
    }

    shared {
        private const SignVerifyTimeMeasurement string = "Sign+Verify time (ms)"
    }
}

/// Verifies that a generated key pair has the expected bit size by inspecting
/// the SSH public key bytes. For RSA, checks that the public key byte length
/// is consistent with the expected modulus size.
internal shared class KeySizeVerification {
    func VerifyKeySize(keyPair IKeyPair, expectedSizeInBits int32, keyAlgorithmName string) {
        let pubKeyBytes = keyPair.GetPublicKeyBytes(keyAlgorithmName)
        if keyAlgorithmName == "ssh-rsa" {
            // RSA public key SSH wire format: [string "ssh-rsa"] [mpint e] [mpint n]
            // The modulus n determines the key size. Expected total byte count:
            //   ~11 (algo string) + ~7 (exponent) + 5 (mpint header) + keySizeInBits/8.
            let expectedModulusBytes = expectedSizeInBits / 8
            let minExpectedLength = expectedModulusBytes + 10
            let maxExpectedLength = expectedModulusBytes + 25
            if pubKeyBytes.Count < minExpectedLength || pubKeyBytes.Count > maxExpectedLength {
                throw Exception(
                    "Expected $expectedSizeInBits-bit RSA key (pub key ~$minExpectedLength-$maxExpectedLength bytes), " +
                        "but got ${pubKeyBytes.Count} bytes. Key size mismatch."
                )
            }
        } else if keyAlgorithmName.StartsWith("ecdsa-sha2-") {
            // ECDSA public key SSH wire format: [string algo] [string curve] [string Q]
            // Q is uncompressed: 0x04 || X || Y, so Q length = 1 + 2*ceil(bits/8).
            let coordBytes = (expectedSizeInBits + 7) / 8
            let expectedQLen = 1 + 2 * coordBytes
            // Total: 4+algo.Length + 4+curve.Length + 4+Q.Length
            let algoLen = keyAlgorithmName.Length
            let curveName = keyAlgorithmName.Substring("ecdsa-sha2-".Length)
            let expectedTotal = (4 + algoLen) + (4 + curveName.Length) + (4 + expectedQLen)
            // Allow small tolerance for encoding variations.
            if pubKeyBytes.Count < expectedTotal - 2 || pubKeyBytes.Count > expectedTotal + 2 {
                throw Exception(
                    "Expected $expectedSizeInBits-bit ECDSA key (pub key ~$expectedTotal bytes), " +
                        "but got ${pubKeyBytes.Count} bytes. Key size mismatch."
                )
            }
        }
    }
}
