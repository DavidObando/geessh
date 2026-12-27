// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Linq
import System.Security.Cryptography
import System.Text

/// Provides import/export of the (cref:KeyFormat.Pkcs1) key format.
open class Pkcs1KeyFormatter : IKeyFormatter {
    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Import(keyData KeyData?) IKeyPair? {
        if keyData == nil {
            throw ArgumentNullException("keyData")
        }
        if string.IsNullOrEmpty(keyData.KeyType) {
            // Automatically determine public or private by reading the first few bytes.
            try {
                var reader = DerReader(keyData.Data)
                reader.ReadInteger()
                reader.ReadInteger()
                keyData.KeyType = if reader.Available > 0 {
                    PrivateKeyType
                } else {
                    PublicKeyType
                }
            } catch (Exception) {
                return nil
            }
        }
        var parameters RSAParameters? = nil
        if keyData.KeyType == PublicKeyType {
            parameters = ImportRsaPublic(keyData.Data)
        } else if keyData.KeyType == PrivateKeyType {
            parameters = ImportRsaPrivate(keyData.Data)
        }
        if parameters != nil {
            let keyPair Rsa.KeyPair? = Rsa.KeyPair()
            keyPair!!.ImportParameters(parameters)
            return keyPair!!
        }
        return nil
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Export(keyPair IKeyPair?, includePrivate bool) KeyData {
        if keyPair == nil {
            throw ArgumentNullException("keyPair")
        }
        let keyAlgorithm = keyPair.KeyAlgorithmName
        if keyAlgorithm == Rsa.KeyAlgorithmName {
            if includePrivate {
                return ExportRsaPrivate(cast[Rsa.KeyPair](keyPair))
            } else {
                return ExportRsaPublic(cast[Rsa.KeyPair](keyPair))
            }
        } else {
            throw NotSupportedException("PKCS#1 format does not support key algorithm: $keyAlgorithm")
        }
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Decrypt(keyData KeyData?, passphrase string?) KeyData? {
        if keyData == nil {
            throw ArgumentNullException("keyData")
        }
        if keyData.KeyType == PublicKeyType ||
            (string.IsNullOrEmpty(keyData.KeyType) && string.IsNullOrEmpty(passphrase)) {
            return keyData
        } else if keyData.KeyType == PrivateKeyType ||
            (string.IsNullOrEmpty(keyData.KeyType) && !string.IsNullOrEmpty(passphrase)) {
            if keyData.Headers.TryGetValue("Proc-Type", out var procType) && procType == "4,ENCRYPTED" {
                if string.IsNullOrEmpty(passphrase) {
                    throw UnauthorizedAccessException("A passphrase is required to decrypt the key.")
                }
                return DecryptPrivate(keyData, passphrase)
            } else {
                return keyData
            }
        }
        return nil
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Encrypt(keyData KeyData?, passphrase string) KeyData {
        if keyData == nil {
            throw ArgumentNullException("keyData")
        }
        if keyData.KeyType == PublicKeyType {
            throw ArgumentException("Public key cannot be encrypted.")
        } else if keyData.KeyType == PrivateKeyType {
            throw NotSupportedException(
                "PKCS#1 export with passphrase is not supported because the format uses " +
                    "a weak key derivation algorithm. Use a different format to export a " +
                    "passphrase-protected private key."
            )
        } else {
            throw InvalidOperationException("Unexpected key type: ${keyData.KeyType}")
        }
    }

    shared {
        private const PublicKeyType string = "RSA PUBLIC KEY"
        private const PrivateKeyType string = "RSA PRIVATE KEY"

        private func ImportRsaPublic(data Microsoft.DevTunnels.Ssh.Buffer) RSAParameters {
            var reader = DerReader(data)
            return RSAParameters{
                Modulus: reader.ReadInteger().ToByteArray(unsigned: true),
                Exponent: reader.ReadInteger().ToByteArray(unsigned: true)
            }
        }

        private func ImportRsaPrivate(data Microsoft.DevTunnels.Ssh.Buffer) RSAParameters {
            var reader = DerReader(data)
            reader.ReadInteger() // skip version
            return RSAParameters{
                Modulus: reader.ReadInteger().ToByteArray(unsigned: true),
                Exponent: reader.ReadInteger().ToByteArray(unsigned: true),
                D: reader.ReadInteger().ToByteArray(unsigned: true),
                P: reader.ReadInteger().ToByteArray(unsigned: true),
                Q: reader.ReadInteger().ToByteArray(unsigned: true),
                DP: reader.ReadInteger().ToByteArray(unsigned: true),
                DQ: reader.ReadInteger().ToByteArray(unsigned: true),
                InverseQ: reader.ReadInteger().ToByteArray(unsigned: true)
            }
        }

        private func ExportRsaPublic(keyPair Rsa.KeyPair) KeyData {
            let parameters = keyPair.ExportParameters(false)
            var writer = DerWriter()
            writer.WriteInteger(BigInt.FromByteArray(parameters.Modulus!!, unsigned: true))
            writer.WriteInteger(BigInt.FromByteArray(parameters.Exponent!!, unsigned: true))
            let data = writer.ToArray()
            return KeyData(int32(5), bool(false), int32(64)){KeyType = "RSA PUBLIC KEY", Data = data}
        }

        private func ExportRsaPrivate(keyPair Rsa.KeyPair) KeyData {
            let parameters = keyPair.ExportParameters(true)
            var writer = DerWriter()
            writer.WriteInteger(BigInt.FromInt32(0)) // version
            writer.WriteInteger(BigInt.FromByteArray(parameters.Modulus!!, unsigned: true))
            writer.WriteInteger(BigInt.FromByteArray(parameters.Exponent!!, unsigned: true))
            writer.WriteInteger(BigInt.FromByteArray(parameters.D!!, unsigned: true))
            writer.WriteInteger(BigInt.FromByteArray(parameters.P!!, unsigned: true))
            writer.WriteInteger(BigInt.FromByteArray(parameters.Q!!, unsigned: true))
            writer.WriteInteger(BigInt.FromByteArray(parameters.DP!!, unsigned: true))
            writer.WriteInteger(BigInt.FromByteArray(parameters.DQ!!, unsigned: true))
            writer.WriteInteger(BigInt.FromByteArray(parameters.InverseQ!!, unsigned: true))
            let data = writer.ToArray()
            return KeyData(int32(5), bool(false), int32(64)){KeyType = "RSA PRIVATE KEY", Data = data}
        }

        internal func DecryptPrivate(keyData KeyData, passphrase string) KeyData {
            if !keyData.Headers.TryGetValue("DEK-Info", out var decryptionInfo) {
                throw NotSupportedException("PKCS#1 decryption parameters not found.")
            }
            let decryptionInfoParts = decryptionInfo.Split(',')
            let cipherName = decryptionInfoParts[0]
            let ivHex = decryptionInfoParts[1]
            let iv = [ivHex.Length / 2]uint8
            for var i = 0; i < iv.Length; i++ {
                iv[i] = Convert.ToByte(ivHex.Substring(i * 2, 2), 16)
            }
            let encryption = KeyPair.GetKeyEncryptionAlgorithm(cipherName)
            let key = DeriveDecryptionKey(Encoding.UTF8.GetBytes(passphrase), iv, encryption.KeyLength)
            let decryptedKeyData = KeyData(int32(5), bool(false), int32(64)){
                KeyType = keyData.KeyType,
                Headers = keyData.Headers,
                Data = Microsoft.DevTunnels.Ssh.Buffer(keyData.Data.Length).Array
            }
            decryptedKeyData.Headers.Remove("Proc-Type")
            decryptedKeyData.Headers.Remove("DEK-Info")
            using let decipher = encryption.CreateCipher(isEncryption: false, key, iv)
            decipher.Transform(keyData.Data, decryptedKeyData.Data)
            // The first part of the key should be a DER sequence header.
            if decryptedKeyData.Data[0] != uint8((DerType.Constructed | DerType.Sequence)) {
                throw UnauthorizedAccessException("Key decryption failed - incorrect passphrase.")
            }
            return decryptedKeyData
        }

        private func DeriveDecryptionKey(passphraseBytes[]uint8, iv[]uint8, keyLength int32)[]uint8 {
            // Reference EVP_BytesToKey() from
            // https://github.com/openssl/openssl/blob/OpenSSL_1_1_1-stable/crypto/evp/evp_key.c#L74
            // Justification: MD5 is used only for decrypting (importing) keys, not encrypting.
            using let hash HashAlgorithm = MD5.Create()
            const PKCS5_SALT_LEN = 8
            let salt = iv.Take(PKCS5_SALT_LEN)
            var key = Array.Empty[uint8]()
            while key.Length < keyLength {
                let digest = hash.ComputeHash(key.Concat(passphraseBytes).Concat(salt).ToArray())
                key = key.Concat(digest).ToArray()
            }
            key = key.Take(keyLength).ToArray()
            return key
        }
    }
}
