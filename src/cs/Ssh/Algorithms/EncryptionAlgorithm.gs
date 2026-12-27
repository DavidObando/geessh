// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import Microsoft.DevTunnels.Ssh
import System
import System.ComponentModel
import System.Diagnostics.CodeAnalysis
import System.Security.Cryptography

open class EncryptionAlgorithm : SshAlgorithm {
    private let algorithmName string
    private let mode CipherModeEx

    convenience init(name string, algorithmName string, mode CipherMode, keySizeInBits int32) {
        init(name, algorithmName, CipherModeEx(mode), keySizeInBits)
    }

    init(name string, algorithmName string, mode CipherModeEx, keySizeInBits int32) : base(name) {
        if string.IsNullOrEmpty(algorithmName) {
            throw ArgumentNullException("algorithmName")
        }
        if !Enum.IsDefined(typeof(CipherMode), CipherMode(mode)) && !Enum.IsDefined(typeof(CipherModeEx), mode) {
            throw InvalidEnumArgumentException("mode", int32(mode), typeof(CipherModeEx))
        }
        this.algorithmName = algorithmName
        KeySizeInBits = keySizeInBits
        this.mode = mode
        this.BlockLength = GetBlockLength(algorithmName)
    }

    prop KeySizeInBits int32 {
        get;
    }

    prop KeyLength int32 -> KeySizeInBits / 8

    prop BlockLength int32 {
        get;
    }

    open func CreateCipher(
        isEncryption bool,
        key Microsoft.DevTunnels.Ssh.Buffer,
        iv Microsoft.DevTunnels.Ssh.Buffer
    ) ICipher {
        var key = key
        var iv = iv
        let algorithm SymmetricAlgorithm? = switch this.algorithmName {
            case "AES": cast[SymmetricAlgorithm](Aes.Create())
            case "3DES": cast[SymmetricAlgorithm](TripleDES.Create())
            default: nil
        }
        if algorithm == nil {
            throw PlatformNotSupportedException("Failed to create encryption algorithm: ${this.algorithmName}")
        }
        algorithm.Padding = PaddingMode.None
        algorithm.KeySize = KeySizeInBits
        var transform ICryptoTransform
        if this.mode == CipherModeEx.CTR {
            transform = CtrModeCryptoTransform(algorithm, key, iv)
        } else {
            algorithm.Mode = CipherMode(this.mode)
            transform = if isEncryption {
                algorithm.CreateEncryptor(key.ToArray(), iv.ToArray())
            } else {
                algorithm.CreateDecryptor(key.ToArray(), iv.ToArray())
            }
        }
        return EncryptionAlgorithm.Cipher(algorithm, transform)
    }

    private open class Cipher : ICipher {
        private let algorithm SymmetricAlgorithm
        private let transform ICryptoTransform
        private var disposed bool

        init(algorithm SymmetricAlgorithm, transform ICryptoTransform) {
            this.algorithm = algorithm
            this.transform = transform
            this.BlockLength = algorithm.BlockSize >> 3
        }

        prop BlockLength int32 {
            get;
        }

        func Transform(input Microsoft.DevTunnels.Ssh.Buffer, output Microsoft.DevTunnels.Ssh.Buffer) {
            var input = input
            var output = output
            if this.disposed {
                throw ObjectDisposedException(GetType().Name)
            }
            this.transform.TransformBlock(input.Array, input.Offset, input.Count, output.Array, output.Offset)
        }

        func Dispose() {
            Dispose(true)
            GC.SuppressFinalize(this)
        }

        protected open func Dispose(disposing bool) {
            if disposing && !this.disposed {
                this.disposed = true
                this.transform.Dispose()
                this.algorithm.Dispose()
            }
        }
    }

    shared {
        private func GetBlockLength(algorithmName string) int32 {
            if algorithmName == "AES" {
                return 16
            } else if algorithmName == "DES" || algorithmName == "3DES" {
                return 8
            } else {
                throw NotSupportedException("Encryption algorithm not supported: $algorithmName")
            }
        }
    }
}
