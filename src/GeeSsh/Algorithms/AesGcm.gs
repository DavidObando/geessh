// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Algorithms

import CryptographyAesGcm = System.Security.Cryptography.AesGcm
import GeeSsh
import System
import System.Security.Cryptography

/// Implements the AES-GCM cipher for SSH.
/// @remarks This cipher works a little bit differently from other ciphers, because it has
/// built-in message authentication. The "tag" produced by encrypting is used in
/// place of the SSH MAC. (The negotiated HMAC algorithm is unused.)
open class AesGcm : EncryptionAlgorithm {
    open override prop IsAvailable bool -> CryptographyAesGcm.IsSupported

    init(name string, keySizeInBits int32) : base(name, "AES", CipherModeEx.CTR, keySizeInBits) { }

    open override func CreateCipher(isEncryption bool, key GeeSsh.Buffer, iv GeeSsh.Buffer) ICipher {
        var key = key
        let cipher = CryptographyAesGcm(key.Span, tagSizeInBytes: 16)
        return GeeSsh.Algorithms.AesGcm.Cipher(isEncryption, cipher, BlockLength, iv)
    }

    private open class Cipher : ICipher, IMessageSigner, IMessageVerifier {
        private let isEncryption bool
        private let cipher CryptographyAesGcm
        private let nonce GeeSsh.Buffer
        private let tag GeeSsh.Buffer
        private var disposed bool

        init(isEncryption bool, cipher CryptographyAesGcm, blockLength int32, iv GeeSsh.Buffer) {
            DigestLength = 16
            var iv = iv
            this.isEncryption = isEncryption
            this.cipher = cipher
            this.BlockLength = blockLength
            // The nonce is initialized from the first 12 bytes of the IV.
            // (The last 8 bytes will be incremented for every encrypt/decrypt invocation,
            // similar to CTR cipher mode.)
            this.nonce = GeeSsh.Buffer.From(iv.Slice(0, 12).ToArray())
            // This temporary reusable buffer stores the tag.
            this.tag = GeeSsh.Buffer(16)
        }

        prop BlockLength int32 {
            get;
        }

        prop DigestLength int32 {
            get;
        }

        prop EncryptThenMac bool -> false
        prop AuthenticatedEncryption bool -> true

        /// Encrypts or decrypts data using AES-GCM.
        /// @param input Input buffer.
        /// @param output Output buffer (may overlap with input).
        /// @exception CryptographicException Thrown when tag validation failed
        /// during decryption.
        func Transform(input GeeSsh.Buffer, output GeeSsh.Buffer) {
            var input = input
            var output = output
            if this.disposed {
                throw ObjectDisposedException(GetType().Name)
            }
            // Associated data is the 32-bit packet length.
            let packetLength = uint32(input.Count)
            let associatedData = []uint8{
                uint8((packetLength >> 24)),
                uint8((packetLength >> 16)),
                uint8((packetLength >> 8)),
                uint8(packetLength)
            }
            if isEncryption {
                this.cipher.Encrypt(this.nonce.Span, input.Span, output.Span, this.tag.Span, associatedData)
            } else {
                this.cipher.Decrypt(this.nonce.Span, input.Span, this.tag.Span, output.Span, associatedData)
            }
            // Increment the counter (last 8 bytes of the nonce) as a big-endian integer.
            // First increment the last byte, and if it reaches 0 then increment the
            // next-to-last byte, and so on.
            let n = this.nonce.Array
            var k = 12
            while (k -= 1) >= 4 && (n[k] += 1) == uint8(0) { }
        }

        /// Called after encrypting to get the tag that was produced by encryption.
        /// @param data Ignored.
        /// @param signature Buffer that will receive the AES-GCM tag.
        func Sign(data GeeSsh.Buffer, signature GeeSsh.Buffer) {
            if signature.Count != this.tag.Count {
                throw ArgumentException("Invalid AES-GCM tag length.")
            }
            // The tag was produced while encrypting.
            // Note the returned buffer will be re-used by the next transform call.
            this.tag.CopyTo(signature)
        }

        /// Called before decrypting to set the tag that will be used to verify
        /// the data during decryption.
        /// @param data Ignored.
        /// @param signature The AES-GCM tag.
        /// @returns This always returns true. In case of an invalid signature (tag),
        /// the decryption will throw a (cref:CryptographicException).
        func Verify(data GeeSsh.Buffer, signature GeeSsh.Buffer) bool {
            var signature = signature
            if signature.Count != this.tag.Count {
                throw ArgumentException("Invalid AES-GCM tag length.")
            }
            signature.CopyTo(this.tag)
            return true
        }

        func Dispose() {
            Dispose(true)
            GC.SuppressFinalize(this)
        }

        protected open func Dispose(disposing bool) {
            if disposing && !this.disposed {
                this.disposed = true
                this.cipher.Dispose()
            }
        }
    }
}
