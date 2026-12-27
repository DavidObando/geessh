// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import Microsoft.DevTunnels.Ssh
import System
import System.Security.Cryptography

open class HmacAlgorithm : SshAlgorithm {
    private let algorithmName string

    init(name string, algorithmName string, encryptThenMac bool = false) : base(name) {
        if string.IsNullOrEmpty(algorithmName) {
            throw ArgumentNullException("algorithmName")
        }
        this.algorithmName = algorithmName
        KeyLength = GetHashKeyLength(algorithmName)
        _digestLength = GetHashDigestLength(algorithmName)
        EncryptThenMac = encryptThenMac
    }

    prop EncryptThenMac bool {
        get;
    }

    prop KeyLength int32 {
        get;
    }

    private var _digestLength int32
    open prop DigestLength int32 -> _digestLength

    open func CreateSigner(key Microsoft.DevTunnels.Ssh.Buffer) IMessageSigner {
        let hash = CreateHash(this.algorithmName, key)
        return HmacAlgorithm.SignerVerifier(hash, EncryptThenMac)
    }

    open func CreateVerifier(key Microsoft.DevTunnels.Ssh.Buffer) IMessageVerifier {
        let hash = CreateHash(this.algorithmName, key)
        return HmacAlgorithm.SignerVerifier(hash, EncryptThenMac)
    }

    private open class SignerVerifier : IMessageSigner, IMessageVerifier {
        private let hash KeyedHashAlgorithm
        private let verifyBuffer Microsoft.DevTunnels.Ssh.Buffer

        init(hash KeyedHashAlgorithm, encryptThenMac bool) {
            this.hash = hash
            this.verifyBuffer = Microsoft.DevTunnels.Ssh.Buffer(DigestLength)
            EncryptThenMac = encryptThenMac
        }

        prop EncryptThenMac bool {
            get;
        }

        prop AuthenticatedEncryption bool -> false
        prop DigestLength int32 -> this.hash.HashSize >> 3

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

        func Verify(data Microsoft.DevTunnels.Ssh.Buffer, signature Microsoft.DevTunnels.Ssh.Buffer) bool {
            var data = data
            if signature.Count != DigestLength {
                throw ArgumentException("Invalid signature size.")
            }
            // Lock to avoid crash in Mac crypto due to overlapping HMAC calls.
            lock this.hash {
                if !this.hash.TryComputeHash(data.Span, this.verifyBuffer.Span, out _) {
                    throw InvalidOperationException("Failed to compute hash.")
                }
                return this.verifyBuffer.Equals(signature)
            }
        }

        func Dispose() {
            Dispose(true)
            GC.SuppressFinalize(this)
        }

        protected open func Dispose(disposing bool) {
            if disposing {
                this.hash.Dispose()
            }
        }
    }

    shared {
        const Sha512 string = "SHA2-512"
        const Sha384 string = "SHA2-384"
        const Sha256 string = "SHA2-256"

        private func CreateHash(algorithmName string, key Microsoft.DevTunnels.Ssh.Buffer) KeyedHashAlgorithm {
            var key = key
            if algorithmName == Sha512 {
                let hash = HMACSHA512()
                hash.Key = key.ToArray()
                return hash
            } else if algorithmName == Sha384 {
                return HMACSHA384(key.ToArray())
            } else if algorithmName == Sha256 {
                return HMACSHA256(key.ToArray())
            } else {
                throw NotSupportedException("Hash algorithm not supported: $algorithmName")
            }
        }

        internal func GetHashKeyLength(algorithmName string) int32 {
            if algorithmName == Sha512 {
                return 512 >> 3
            } else if algorithmName == Sha384 {
                return 384 >> 3
            } else if algorithmName == Sha256 {
                return 256 >> 3
            } else {
                throw NotSupportedException("Hash algorithm not supported: $algorithmName")
            }
        }

        internal func GetHashDigestLength(algorithmName string) int32 {
            if algorithmName == Sha512 {
                return 512 >> 3
            } else if algorithmName == Sha384 {
                return 384 >> 3
            } else if algorithmName == Sha256 {
                return 256 >> 3
            } else {
                throw NotSupportedException("Hash algorithm not supported: $algorithmName")
            }
        }
    }
}
