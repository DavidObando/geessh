// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.Keys
import System
import System.Collections.Generic
import System.IO
import System.Security.Cryptography
import System.Text

/// Provides static methods for working with public-private key pairs, particularly
/// importing and exporting from/to various formats for interop with other SSH software.
/// @remarks See (cref:KeyFormat) for a description of formats supported for import and export.
shared class KeyPair {
    /// Gets a dictionary of formatters for each supported key format.
    /// @remarks Formatters may be replaced or modified to enable support for different key
    /// formats or algorithms. See (cref:IKeyFormatter) for details.
    private let _formatters IDictionary[KeyFormat, IKeyFormatter] = Dictionary[KeyFormat, IKeyFormatter]{
        [KeyFormat.Default] = DefaultKeyFormatter(),
        [KeyFormat.Ssh] = PublicKeyFormatter(),
        [KeyFormat.Ssh2] = Ssh2KeyFormatter(),
        [KeyFormat.Pkcs1] = Pkcs1KeyFormatter(),
        [KeyFormat.Sec1] = Sec1KeyFormatter(),
        [KeyFormat.Pkcs8] = Pkcs8KeyFormatter(),
        [KeyFormat.OpenSsh] = OpenSshKeyFormatter()
    }

    prop Formatters IDictionary[KeyFormat, IKeyFormatter] {
        get {
            return _formatters
        }
    }

    /// Exports the public key from a key pair, as a string.
    func ExportPublicKey(
        keyPair IKeyPair,
        keyFormat KeyFormat = KeyFormat.Default,
        keyEncoding KeyEncoding = KeyEncoding.Default
    ) string {
        if keyEncoding == KeyEncoding.Binary {
            throw ArgumentException("Cannot export binary key data as string.")
        }
        return Encoding.UTF8.GetString(ExportPublicKeyBytes(keyPair, keyFormat, keyEncoding))
    }

    /// Exports the public key from a key pair, to a file.
    func ExportPublicKeyFile(
        keyPair IKeyPair,
        keyFile string,
        keyFormat KeyFormat = KeyFormat.Default,
        keyEncoding KeyEncoding = KeyEncoding.Default
    ) -> File.WriteAllBytes(keyFile, ExportPublicKeyBytes(keyPair, keyFormat, keyEncoding))

    /// Exports the public key from a key pair, to a byte array.
    func ExportPublicKeyBytes(
        keyPair IKeyPair,
        keyFormat KeyFormat = KeyFormat.Default,
        keyEncoding KeyEncoding = KeyEncoding.Default
    )[]uint8 -> ExportKeyBytes(keyPair, nil, keyFormat, keyEncoding, includePrivate: false)

    /// Exports the private key from a key pair, as a string.
    /// @exception ArgumentException The key pair does not have a private key.
    /// @exception NotSupportedException A passphrase was supplied, but the specified
    /// [`keyFormat`](paramref) does not support encryption.
    func ExportPrivateKey(
        keyPair IKeyPair,
        passphrase string? = nil,
        keyFormat KeyFormat = KeyFormat.Default,
        keyEncoding KeyEncoding = KeyEncoding.Default
    ) string {
        if keyEncoding == KeyEncoding.Binary {
            throw ArgumentException("Cannot export binary key data as string.")
        }
        return Encoding.UTF8.GetString(ExportPrivateKeyBytes(keyPair, passphrase, keyFormat, keyEncoding))
    }

    /// Exports the private key from a key pair, to a file.
    /// @exception ArgumentException The key pair does not have a private key.
    /// @exception NotSupportedException A passphrase was supplied, but the specified
    /// [`keyFormat`](paramref) does not support encryption.
    func ExportPrivateKeyFile(
        keyPair IKeyPair,
        keyFile string,
        passphrase string? = nil,
        keyFormat KeyFormat = KeyFormat.Default,
        keyEncoding KeyEncoding = KeyEncoding.Default
    ) -> File.WriteAllBytes(keyFile, ExportPrivateKeyBytes(keyPair, passphrase, keyFormat, keyEncoding))

    /// Exports the private key from a key pair, to a byte array.
    /// @exception ArgumentException The key pair does not have a private key.
    /// @exception NotSupportedException A passphrase was supplied, but the specified
    /// [`keyFormat`](paramref) does not support encryption.
    func ExportPrivateKeyBytes(
        keyPair IKeyPair,
        passphrase string? = nil,
        keyFormat KeyFormat = KeyFormat.Default,
        keyEncoding KeyEncoding = KeyEncoding.Default
    )[]uint8 -> ExportKeyBytes(keyPair, passphrase, keyFormat, keyEncoding, includePrivate: true)

    /// Imports a public key or public/private key pair from a string.
    /// @exception UnauthorizedAccessException The private key is encrypted and the
    /// [`passphrase`](paramref) was missing or incorrect.
    func ImportKey(
        keyString string,
        passphrase string? = nil,
        keyFormat KeyFormat = KeyFormat.Default,
        keyEncoding KeyEncoding = KeyEncoding.Default
    ) IKeyPair -> ImportKeyBytes(Encoding.UTF8.GetBytes(keyString), passphrase, keyFormat, keyEncoding)

    /// Imports a public key or public/private key pair from a file.
    /// @exception UnauthorizedAccessException The private key is encrypted and the
    /// [`passphrase`](paramref) was missing or incorrect.
    func ImportKeyFile(
        keyFile string,
        passphrase string? = nil,
        keyFormat KeyFormat = KeyFormat.Default,
        keyEncoding KeyEncoding = KeyEncoding.Default
    ) IKeyPair -> ImportKeyBytes(File.ReadAllBytes(keyFile), passphrase, keyFormat, keyEncoding)

    /// Imports a public key or public/private key pair from a byte array.
    /// @exception UnauthorizedAccessException The private key is encrypted and the
    /// [`passphrase`](paramref) was missing or incorrect.
    func ImportKeyBytes(
        keyBytes[]?uint8,
        passphrase string? = nil,
        keyFormat KeyFormat = KeyFormat.Default,
        keyEncoding KeyEncoding = KeyEncoding.Default
    ) IKeyPair {
        var keyBytes = keyBytes
        var keyFormat = keyFormat
        var keyEncoding = keyEncoding
        if keyBytes == nil {
            throw ArgumentNullException("keyBytes")
        }
        var keyData KeyData? = nil
        if keyEncoding == KeyEncoding.Default || keyEncoding == KeyEncoding.Pem {
            if !KeyData.TryDecodePemBytes(keyBytes, out keyData) && keyEncoding == KeyEncoding.Pem {
                throw ArgumentException("Key is not PEM-encoded.")
            }
        }
        if keyData == nil && (keyEncoding == KeyEncoding.Default || keyEncoding == KeyEncoding.Json) {
            var keyString string? = nil
            try {
                keyString = Encoding.UTF8.GetString(keyBytes)
            } catch (ArgumentException) { }
            if keyString != nil && keyString.StartsWith("{", StringComparison.Ordinal) {
                throw NotImplementedException("JWK importing is not implemented.")
            } else if keyEncoding == KeyEncoding.Json {
                throw ArgumentException("Key is not JSON-formatted.")
            }
        }
        var keyType string? = nil
        var comment string? = nil
        if keyData == nil &&
            (keyFormat == KeyFormat.Default || keyFormat == KeyFormat.Ssh) &&
            (keyEncoding == KeyEncoding.Default || keyEncoding == KeyEncoding.SshBase64) {
            try {
                var keyString = Encoding.UTF8.GetString(keyBytes)
                let lines = keyString.Split([]char{'\n'}, StringSplitOptions.RemoveEmptyEntries)
                if lines.Length == 1 {
                    keyString = lines[0]
                    let parts = keyString.Split([]char{' '}, 3, StringSplitOptions.RemoveEmptyEntries)
                    if parts.Length >= 2 && parts[0].Length < 40 {
                        keyType = parts[0]
                        keyBytes = Encoding.UTF8.GetBytes(parts[1])
                        comment = if parts.Length == 3 {
                            parts[2].TrimEnd()
                        } else {
                            default(string?)
                        }
                        keyEncoding = KeyEncoding.Base64
                        keyFormat = KeyFormat.Ssh
                    }
                }
            } catch (ArgumentException) { }
            if keyType == nil && keyEncoding == KeyEncoding.SshBase64 {
                throw ArgumentException("Key does not have SSH algorithm prefix.")
            }
        }
        if keyData == nil && (keyEncoding == KeyEncoding.Default || keyEncoding == KeyEncoding.Base64) {
            try {
                keyBytes = Convert.FromBase64String(Encoding.UTF8.GetString(keyBytes!!))
                keyEncoding = KeyEncoding.Binary
            } catch (ex Exception) when ex is ArgumentException || ex is FormatException {
                if keyEncoding == KeyEncoding.Base64 {
                    throw ArgumentException("Key is not base64-encoded.", ex)
                }
            }
        }
        if keyEncoding == KeyEncoding.Json {
            throw NotImplementedException("JSON key import is not implemented.")
        }
        if keyData == nil && (keyEncoding == KeyEncoding.Default || keyEncoding == KeyEncoding.Binary) {
            keyData = KeyData()
            keyData.Data = keyBytes!!
            if keyType != nil {
                keyData.KeyType = keyType
            }
            if comment != nil {
                keyData.Headers["Comment"] = comment
            }
        }
        if keyData == nil {
            throw ArgumentException("Failed to decode key.")
        }
        if keyFormat == KeyFormat.Default && string.IsNullOrEmpty(keyData.KeyType) {
            throw ArgumentException("Specify a key format when importing binary data.")
        }
        if !Formatters.TryGetValue(keyFormat, out var formatter) {
            throw ArgumentException("Invalid key format: $keyFormat")
        }
        keyData = formatter.Decrypt(keyData, passphrase)
        if keyData == nil {
            throw ArgumentException("Failed to decrypt key as format: $keyFormat")
        }
        let keyPair IKeyPair? = formatter.Import(keyData)
        if keyPair == nil {
            throw ArgumentException("Failed to import key as format: $keyFormat")
        }
        return keyPair
    }

    private func ExportKeyBytes(
        keyPair IKeyPair?,
        passphrase string?,
        keyFormat KeyFormat,
        keyEncoding KeyEncoding,
        includePrivate bool
    )[]uint8 {
        var keyFormat = keyFormat
        var keyEncoding = keyEncoding
        if keyPair == nil {
            throw ArgumentNullException("keyPair")
        }
        if includePrivate && !keyPair.HasPrivateKey {
            throw ArgumentException("The key pair object does not contain a private key.")
        }
        if keyFormat == KeyFormat.Default {
            keyFormat = if includePrivate {
                KeyFormat.Pkcs8
            } else {
                KeyFormat.Ssh
            }
        }
        if keyEncoding == KeyEncoding.Default {
            keyEncoding = switch keyFormat {
                case KeyFormat.Ssh: KeyEncoding.SshBase64
                case KeyFormat.Jwk: KeyEncoding.Json
                default: KeyEncoding.Pem
            }
        }
        // Automatically switch between PKCS#1/SEC1 based on key algorithm.
        if keyFormat == KeyFormat.Pkcs1 && keyPair is Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair {
            keyFormat = KeyFormat.Sec1
        } else if keyFormat == KeyFormat.Sec1 && keyPair is Rsa.KeyPair {
            keyFormat = KeyFormat.Pkcs1
        }
        if !Formatters.TryGetValue(keyFormat, out var formatter) {
            if keyFormat == KeyFormat.Jwk {
                throw NotImplementedException("JWK export is not implemented.")
            }
            throw ArgumentException("Invalid key format: $keyFormat")
        }
        var keyData = formatter.Export(keyPair, includePrivate)
        if !string.IsNullOrEmpty(passphrase) {
            keyData = formatter.Encrypt(keyData, passphrase)
        }
        return switch keyEncoding {
            case KeyEncoding.Binary: keyData.Data
            case KeyEncoding.Base64: Encoding.UTF8.GetBytes(Convert.ToBase64String(keyData.Data))
            case KeyEncoding.SshBase64: keyData.EncodeSshPublicKeyBytes()
            case KeyEncoding.Pem: keyData.EncodePemBytes()
            case KeyEncoding.Json: throw NotImplementedException()
            default: throw ArgumentException("Invalid key encoding: $keyEncoding")
        }
    }

    internal func GetKeyEncryptionAlgorithm(algorithm string) EncryptionAlgorithm {
        var algorithm = algorithm
        // Different formats may use different casing and hyphens. Normalize before comparing.
        algorithm = algorithm.ToUpperInvariant()
        algorithm = algorithm.Replace("-", string.Empty, StringComparison.Ordinal)
        return switch algorithm {
            case "AES128CBC": EncryptionAlgorithm("aes128-cbc", "AES", CipherModeEx.CBC, 128)
            case "AES128CTR": EncryptionAlgorithm("aes128-ctr", "AES", CipherModeEx.CTR, 128)
            case "AES192CBC": EncryptionAlgorithm("aes192-cbc", "AES", CipherModeEx.CBC, 192)
            case "AES192CTR": EncryptionAlgorithm("aes192-ctr", "AES", CipherModeEx.CTR, 192)
            case "AES256CBC": EncryptionAlgorithm("aes256-cbc", "AES", CipherModeEx.CBC, 256)
            case "AES256CTR": EncryptionAlgorithm("aes256-ctr", "AES", CipherModeEx.CTR, 256)
            case "3DESCBC": EncryptionAlgorithm("3des-cbc", "3DES", CipherModeEx.CBC, 192)
            case "DESEDE3CBC": EncryptionAlgorithm("3des-cbc", "3DES", CipherModeEx.CBC, 192)
            case "DESEDE3CFB": EncryptionAlgorithm("3des-cfb", "3DES", CipherMode.CFB, 192)
            default: throw NotSupportedException("Key cipher not supported: $algorithm")
        }
    }
}
