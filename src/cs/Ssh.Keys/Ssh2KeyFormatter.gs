// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Collections.Generic
import System.Linq
import System.Numerics
import System.Security.Cryptography
import System.Text

/// Provides import/export of the (cref:KeyFormat.Ssh2) key format.
open class Ssh2KeyFormatter : IKeyFormatter {
    init() {
        Importers = Dictionary[string, Ssh2KeyFormatter_Importer]()
        Exporters = Dictionary[string, Ssh2KeyFormatter_Exporter]()
        Importers["rsa-pkcs1v2-oaep"] = ImportRsaKey
        Importers[Rsa.KeyAlgorithmName] = ImportRsaKey
        Exporters[Rsa.KeyAlgorithmName] = ExportRsaKey
    }

    /// Gets a mapping from public key algorithm name or ssh.com algorithm name to import handler
    /// for that algorithm.
    prop Importers IDictionary[string, Ssh2KeyFormatter_Importer] {
        get;
    }

    /// Gets a mapping from public key algorithm name to export handler for that algorithm.
    prop Exporters IDictionary[string, Ssh2KeyFormatter_Exporter] {
        get;
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Import(keyData KeyData?) IKeyPair? {
        if keyData == nil {
            throw ArgumentNullException("keyData")
        }
        if string.IsNullOrEmpty(keyData.KeyType) {
            // Automatically determine public or private by reading the first few bytes.
            var reader = SshDataReader(keyData.Data)
            if reader.ReadUInt32() == Ssh2FileMagicNumber {
                keyData.KeyType = PrivateKeyType
            } else {
                var keyAlgorithm string
                try {
                    reader.Position = 0
                    keyAlgorithm = reader.ReadString(Encoding.ASCII)
                } catch (Exception) {
                    return nil
                }
                if keyAlgorithm.StartsWith("ssh-", StringComparison.Ordinal) {
                    keyData.KeyType = PublicKeyType
                }
            }
        }
        if keyData.KeyType == PublicKeyType {
            return ImportPublic(keyData)
        } else if keyData.KeyType == PrivateKeyType {
            return ImportPrivate(keyData)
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
        if includePrivate {
            return ExportPrivate(keyPair)
        } else {
            return ExportPublic(keyPair)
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
            return DecryptPrivate(keyData, passphrase)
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
            return EncryptPrivate(keyData, passphrase)
        }
        return keyData
    }

    private func ImportPublic(keyData KeyData) IKeyPair {
        var keyReader = SshDataReader(keyData.Data)
        let keyAlgorithm = keyReader.ReadString(Encoding.ASCII)
        if !Importers.TryGetValue(keyAlgorithm, out var import_) {
            throw NotSupportedException("No SSH2 importer available for key algorithm: $keyAlgorithm")
        }
        keyReader = SshDataReader(keyData.Data)
        let keyPair = import_(&keyReader, nil)
        keyPair.Comment = if keyData.Headers.TryGetValue("Comment", out var comment) {
            comment
        } else {
            default(string?)
        }
        return keyPair
    }

    private func ImportPrivate(keyData KeyData) IKeyPair {
        var reader = SshDataReader(keyData.Data)
        let magicNumber = reader.ReadUInt32()
        if magicNumber != uint32(0x3f6ff9eb) {
            throw ArgumentException("Invalid SSH2 private key.")
        }
        let totalLength = reader.ReadUInt32()
        let keyType = reader.ReadString(Encoding.ASCII)
        let cipherName = reader.ReadString(Encoding.ASCII)
        let privateKeyData = reader.ReadBinary()
        var keyReader = SshDataReader(privateKeyData)
        if cipherName != "none" {
            throw ArgumentException("Key must be decrypted first.")
        }
        let length = keyReader.ReadUInt32()
        if int64(length) != int64(privateKeyData.Count - 4) {
            throw ArgumentException("Invalid SSH2 private key.")
        }
        let lastOpenBrace = keyType.LastIndexOf('{')
        if !keyType.EndsWith("}}", StringComparison.Ordinal) || lastOpenBrace < 0 {
            throw ArgumentException("Invalid SSH2 key type: $keyType")
        }
        let keyAlgorithm = keyType.Substring(lastOpenBrace + 1, keyType.Length - 2 - (lastOpenBrace + 1))
        if !Importers.TryGetValue(keyAlgorithm, out var import_) {
            throw NotSupportedException("No SSH2 importer available for key algorithm: $keyAlgorithm")
        }
        let keyPair = import_(&keyReader, keyType)
        keyPair.Comment = if keyData.Headers.TryGetValue("Comment", out var comment) {
            comment
        } else {
            default(string?)
        }
        return keyPair
    }

    private func ExportPublic(keyPair IKeyPair) KeyData {
        if !Exporters.TryGetValue(keyPair.KeyAlgorithmName, out var export) {
            throw NotSupportedException("No SSH2 exporter available for key algorithm: ${keyPair.KeyAlgorithmName}")
        }
        var keyWriter = SshDataWriter()
        export(keyPair, &keyWriter, false)
        // SSH2 has nonstandard formatting for PEM hyphens and headers.
        let keyData = KeyData(hyphenCount: 4, quoteHeaders: true, lineLength: 70){
            KeyType = "SSH2 PUBLIC KEY",
            Data = keyWriter.ToBuffer().ToArray()
        }
        if !string.IsNullOrEmpty(keyPair.Comment) {
            keyData.Headers["Comment"] = keyPair.Comment!!
        }
        return keyData
    }

    private func ExportPrivate(keyPair IKeyPair) KeyData {
        if !Exporters.TryGetValue(keyPair.KeyAlgorithmName, out var export) {
            throw NotSupportedException("No SSH2 exporter available for key algorithm: ${keyPair.KeyAlgorithmName}")
        }
        var keyWriter = SshDataWriter()
        let keyType = export(keyPair, &keyWriter, true)
        let cipherName = "none"
        var writer = SshDataWriter()
        writer.Write(0x3f6ff9eb)
        writer.Write(0U) // Total length placeholder
        writer.Write(keyType!!, Encoding.ASCII)
        writer.Write(cipherName, Encoding.ASCII)
        writer.Write(uint32(keyWriter.Position) + uint32(4))
        writer.WriteBinary(keyWriter.ToBuffer())
        let totalLength = writer.Position
        writer.Position = 4
        writer.Write(uint32(totalLength))
        writer.Position = totalLength
        // SSH2 has nonstandard formatting for PEM hyphens and headers.
        let keyData = KeyData(hyphenCount: 4, quoteHeaders: true, lineLength: 70){
            KeyType = "SSH2 ENCRYPTED PRIVATE KEY",
            Data = writer.ToBuffer().ToArray()
        }
        if !string.IsNullOrEmpty(keyPair.Comment) {
            keyData.Headers["Comment"] = keyPair.Comment!!
        }
        return keyData
    }

    shared {
        private const PublicKeyType string = "SSH2 PUBLIC KEY"
        private const PrivateKeyType string = "SSH2 ENCRYPTED PRIVATE KEY"
        private const Ssh2FileMagicNumber uint32 = uint32(0x3f6ff9eb)

        private func ImportRsaKey(ref keyReader SshDataReader, privateKeyInfo string?) IKeyPair {
            if privateKeyInfo == nil {
                let keyPair = Rsa.KeyPair()
                keyPair.SetPublicKeyBytes(keyReader.Buffer)
                return keyPair
            }
            if privateKeyInfo == "if-modn{sign{rsa-pkcs1-sha1},encrypt{rsa-pkcs1v2-oaep}}" {
                var exponent = keyReader.ReadBigInt(lengthInBits: true)
                var d = keyReader.ReadBigInt(lengthInBits: true)
                var modulus = keyReader.ReadBigInt(lengthInBits: true)
                var iq = keyReader.ReadBigInt(lengthInBits: true)
                var q = keyReader.ReadBigInt(lengthInBits: true)
                var p = keyReader.ReadBigInt(lengthInBits: true)
                // dp = d % (p - 1)
                // dq = d % (q - 1)
                var dp = BigInt((BigInteger(d) % (BigInteger(p) - 1)))
                var dq = BigInt((BigInteger(d) % (BigInteger(q) - 1)))
                let parameters = RSAParameters{
                    Modulus: modulus.ToByteArray(unsigned: true),
                    Exponent: exponent.ToByteArray(unsigned: true),
                    D: d.ToByteArray(unsigned: true),
                    P: p.ToByteArray(unsigned: true),
                    Q: q.ToByteArray(unsigned: true),
                    DP: dp.ToByteArray(unsigned: true),
                    DQ: dq.ToByteArray(unsigned: true),
                    InverseQ: iq.ToByteArray(unsigned: true)
                }
                let keyPair = Rsa.KeyPair()
                keyPair.ImportParameters(parameters)
                return keyPair
            } else {
                throw NotSupportedException("SSH2 key type not supported: $privateKeyInfo")
            }
        }

        private func ExportRsaKey(keyPair IKeyPair, ref keyWriter SshDataWriter, includePrivate bool) string? {
            if !includePrivate {
                keyWriter.Write(keyPair.GetPublicKeyBytes())
                return nil
            }
            let parameters = (cast[Rsa.KeyPair](keyPair)).ExportParameters(true)
            let exponent = BigInt.FromByteArray(parameters.Exponent!!, unsigned: true)
            let d = BigInt.FromByteArray(parameters.D!!, unsigned: true)
            let modulus = BigInt.FromByteArray(parameters.Modulus!!, unsigned: true)
            let iq = BigInt.FromByteArray(parameters.InverseQ!!, unsigned: true)
            let q = BigInt.FromByteArray(parameters.Q!!, unsigned: true)
            let p = BigInt.FromByteArray(parameters.P!!, unsigned: true)
            keyWriter.Write(exponent, lengthInBits: true)
            keyWriter.Write(d, lengthInBits: true)
            keyWriter.Write(modulus, lengthInBits: true)
            keyWriter.Write(iq, lengthInBits: true)
            keyWriter.Write(q, lengthInBits: true)
            keyWriter.Write(p, lengthInBits: true)
            return "if-modn{sign{rsa-pkcs1-sha1},encrypt{rsa-pkcs1v2-oaep}}"
        }

        private func DecryptPrivate(keyData KeyData, passphrase string?) KeyData {
            var reader = SshDataReader(keyData.Data)
            let magicNumber = reader.ReadUInt32()
            if magicNumber != uint32(0x3f6ff9eb) {
                throw ArgumentException("Invalid SSH2 private key.")
            }
            let totalLength = reader.ReadUInt32()
            let keyType = reader.ReadString(Encoding.ASCII)
            var cipherName = reader.ReadString(Encoding.ASCII)
            if cipherName == "none" {
                return keyData
            }
            if string.IsNullOrEmpty(passphrase) {
                throw UnauthorizedAccessException("A passphrase is required to decrypt the key.")
            }
            var privateKeyData = reader.ReadBinary()
            let encryption = KeyPair.GetKeyEncryptionAlgorithm(cipherName)
            let key = DeriveSsh2DecryptionKey(Encoding.UTF8.GetBytes(passphrase), encryption.KeyLength)
            let iv = [encryption.BlockLength]uint8
            using let decipher = encryption.CreateCipher(isEncryption: false, key, iv)
            decipher.Transform(privateKeyData, privateKeyData)
            var keyReader = SshDataReader(privateKeyData)
            let length = keyReader.ReadUInt32()
            // Length plus length-size, rounded up to block size, should be equal to data length.
            // The data includes random padding (not PKCS#7 padding) up to block size.
            if (int64(length + uint32(4)) + int64(encryption.BlockLength) - int64(1)) / int64(
                encryption.BlockLength
            ) * int64(encryption.BlockLength) != int64(privateKeyData.Count) {
                throw UnauthorizedAccessException("Key decryption failed - incorrect passphrase.")
            }
            // Trim the padding.
            privateKeyData = privateKeyData.Slice(0, int32(length) + 4)
            // Reformat as an unencrypted SSH2 key.
            cipherName = "none"
            var writer = SshDataWriter()
            writer.Write(magicNumber)
            writer.Write(totalLength)
            writer.Write(keyType, Encoding.ASCII)
            writer.Write(cipherName, Encoding.ASCII)
            writer.WriteBinary(privateKeyData)
            return KeyData(int32(5), bool(false), int32(64)){
                KeyType = "SSH2 ENCRYPTED PRIVATE KEY",
                Data = writer.ToBuffer().ToArray(),
                Headers = Dictionary[string, string](keyData.Headers)
            }
        }

        private func DeriveSsh2DecryptionKey(passphraseBytes[]uint8, keyLength int32)[]uint8 {
            // Justification: MD5 is used only for decrypting (importing) keys, not encrypting.
            using let hash HashAlgorithm = MD5.Create()
            var key = Array.Empty[uint8]()
            var block = Array.Empty[uint8]()
            while key.Length < keyLength {
                block = hash.ComputeHash(passphraseBytes.Concat(block).ToArray())
                key = key.Concat(block).ToArray()
            }
            key = key.Take(keyLength).ToArray()
            return key
        }

        private func EncryptPrivate(keyData KeyData, passphrase string) KeyData {
            throw NotSupportedException(
                "SSH2 export with passphrase is not supported because the format uses " +
                    "a weak key derivation algorithm. Use a different format to export a " +
                    "passphrase-protected private key."
            )
        }
    }
}

delegate Ssh2KeyFormatter_Importer(ref keyReader SshDataReader, privateKeyInfo string?) IKeyPair;

delegate Ssh2KeyFormatter_Exporter(keyPair IKeyPair, ref keyWriter SshDataWriter, includePrivate bool) string?;
