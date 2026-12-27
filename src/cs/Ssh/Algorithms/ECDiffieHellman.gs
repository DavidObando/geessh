// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import CryptographyECDiffieHellman = System.Security.Cryptography.ECDiffieHellman
import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Security.Cryptography

open class ECDiffieHellman : KeyExchangeAlgorithm {
    init(name string, keySizeInBits int32, hashAlgorithmName string) : base(
        name,
        keySizeInBits,
        hashAlgorithmName,
        HmacAlgorithm.GetHashDigestLength(hashAlgorithmName)
    ) { }

    open override prop IsAvailable bool -> LazyIsAvailable.Value

    open override func CreateKeyExchange() IKeyExchange {
        if !IsAvailable {
            throw NotSupportedException("ECDH is not available.")
        }
        return ECDiffieHellmanKex(this.KeySizeInBits, this.HashAlgorithmName)
    }

    private open class ECDiffieHellmanKex : IKeyExchange {
        private let ecdh CryptographyECDiffieHellman
        private let hash HashAlgorithm

        init(keySizeInBits int32, hashAlgorithmName string?) {
            if hashAlgorithmName == nil {
                throw ArgumentNullException("hashAlgorithmName")
            }
            this.ecdh = CryptographyECDiffieHellman.Create(ECDiffieHellman.GetCurve(keySizeInBits))
            if hashAlgorithmName == "SHA2-512" {
                this.hash = SHA512.Create()
            } else if hashAlgorithmName == "SHA2-384" {
                this.hash = SHA384.Create()
            } else if hashAlgorithmName == "SHA2-256" {
                this.hash = SHA256.Create()
            } else {
                throw NotSupportedException("Hash algorithm not supported: $hashAlgorithmName")
            }
        }

        prop DigestLength int32 -> this.hash.HashSize / 8

        func StartKeyExchange() Microsoft.DevTunnels.Ssh.Buffer {
            let p = this.ecdh.ExportParameters(false)
            var writer = SshDataWriter(Microsoft.DevTunnels.Ssh.Buffer(1 + p.Q.X!!.Length + p.Q.Y!!.Length))
            writer.Write(uint8(4)) // Indicates uncompressed curve format
            writer.Write(p.Q.X!!)
            writer.Write(p.Q.Y!!)
            let exchangeValue = writer.ToBuffer()
            return exchangeValue
        }

        func DecryptKeyExchange(exchangeValue Microsoft.DevTunnels.Ssh.Buffer) Microsoft.DevTunnels.Ssh.Buffer {
            var exchangeValue = exchangeValue
            // X and Y parameters are equal length, after a one-byte header.
            var x = exchangeValue.Slice(1, (exchangeValue.Count - 1) / 2)
            var y = exchangeValue.Slice(1 + x.Count, x.Count)
            using let otherEcdh = CryptographyECDiffieHellman.Create(
                ECParameters{
                    Curve: ECDiffieHellman.GetCurve(this.ecdh.KeySize),
                    Q: ECPoint{X: x.ToArray(), Y: y.ToArray()}
                }
            )
            let sharedSecretBytes = this.ecdh.DeriveRawSecretAgreement(otherEcdh.PublicKey)
            if sharedSecretBytes.Length != ((this.ecdh.KeySize + 7) / 8) {
                throw CryptographicException("ECDH shared secret is invalid length: ${sharedSecretBytes.Length}")
            }
            return BigInt.FromByteArray(sharedSecretBytes, unsigned: true).ToBuffer()
        }

        func Sign(data Microsoft.DevTunnels.Ssh.Buffer, signature Microsoft.DevTunnels.Ssh.Buffer) {
            var data = data
            var signature = signature
            if signature.Count != DigestLength {
                throw ArgumentException("Invalid signature buffer size.")
            }
            // Lock to avoid crash in Mac crypto due to overlapping HMAC calls.
            lock this.hash {
                if !this.hash.TryComputeHash(data.Span, signature.Span, out _) {
                    throw InvalidOperationException("Failed to compute hash.")
                }
            }
        }

        func Dispose() {
            this.Dispose(true)
            GC.SuppressFinalize(this)
        }

        protected open func Dispose(disposing bool) {
            if disposing {
                this.ecdh.Dispose()
                this.hash.Dispose()
            }
        }
    }

    shared {
        const EcdhNistp256 string = "ecdh-sha2-nistp256"
        const EcdhNistp384 string = "ecdh-sha2-nistp384"
        const EcdhNistp521 string = "ecdh-sha2-nistp521"
        private let LazyIsAvailable Lazy[bool] = Lazy[bool](CheckAvailability)

        private func CheckAvailability() bool {
            try {
                using let ecdh = CryptographyECDiffieHellman.Create(ECCurve.NamedCurves.nistP256)
                return true
            } catch (ex Exception) when ex is PlatformNotSupportedException ||
                ex is CryptographicException ||
                ex is TypeInitializationException ||
                ex is DllNotFoundException {
                return false
            }
        }

        internal func GetCurve(keySizeInBits int32) ECCurve {
            return switch keySizeInBits {
                case 256: ECCurve.NamedCurves.nistP256
                case 384: ECCurve.NamedCurves.nistP384
                case 521: ECCurve.NamedCurves.nistP521
                default: throw NotSupportedException("ECDH key size not supported: $keySizeInBits")
            }
        }
    }
}
