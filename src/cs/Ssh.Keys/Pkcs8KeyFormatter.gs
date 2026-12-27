// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

import ECDsa = Microsoft.DevTunnels.Ssh.Algorithms.ECDsa
import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Collections.Generic
import System.Linq
import System.Security.Cryptography
import System.Text

/// Provides import/export of the (cref:KeyFormat.Pkcs8) key format.
open class Pkcs8KeyFormatter : IKeyFormatter {
    init() {
        Importers = Dictionary[string, Pkcs8KeyFormatter_Importer]()
        Exporters = Dictionary[string, Pkcs8KeyFormatter_Exporter]()
        Importers[Oids.Rsa.Value!!] = ImportRsaKey
        Importers[Oids.EC.Value!!] = ImportECKey
        Exporters[Rsa.KeyAlgorithmName] = ExportRsaKey
        Exporters[ECDsa.ECDsaSha2Nistp256] = ExportECKey
        Exporters[ECDsa.ECDsaSha2Nistp384] = ExportECKey
        Exporters[ECDsa.ECDsaSha2Nistp521] = ExportECKey
    }

    /// Gets a mapping from public key algorithm OID to import handler for that algorithm.
    prop Importers IDictionary[string, Pkcs8KeyFormatter_Importer] {
        get;
    }

    /// Gets a mapping from public key algorithm name to export handler for that algorithm.
    prop Exporters IDictionary[string, Pkcs8KeyFormatter_Exporter] {
        get;
    }

    /// Enables overriding randomness for predictable testing.
    private var _random IRandom = SshAlgorithms.Random

    prop Random IRandom {
        get {
            return _random
        }
        set {
            _random = value
        }
    }

    /// Gets or sets the number of PBKDF2 iterations used when exporting a passphrase-protected
    /// PKCS#8-formatted key.
    /// @remarks At least 100,000 iterations are recommended for good security.
    private var _pbkdf2Iterations int32 = 100_000

    prop Pbkdf2Iterations int32 {
        get {
            return _pbkdf2Iterations
        }
        set {
            _pbkdf2Iterations = value
        }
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
            try {
                var reader = DerReader(keyData.Data)
                if reader.Peek() == (DerType.Constructed | DerType.Sequence) {
                    keyData.KeyType = PublicKeyType
                } else if reader.Peek() == DerType.Integer {
                    keyData.KeyType = PrivateKeyType
                }
            } catch (Exception) {
                return nil
            }
        }
        if keyData.KeyType == PublicKeyType {
            return ImportPublic(keyData)
        } else if keyData.KeyType == PrivateKeyType {
            return ImportPrivate(keyData)
        } else if keyData.KeyType == EncryptedPrivateKeyType {
            throw InvalidOperationException("Decrypt before importing.")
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
            if !keyPair.HasPrivateKey {
                throw InvalidOperationException("KeyPair object does not contain the private key.")
            }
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
            keyData.KeyType == PrivateKeyType ||
            (string.IsNullOrEmpty(keyData.KeyType) && string.IsNullOrEmpty(passphrase)) {
            return keyData
        } else if keyData.KeyType == EncryptedPrivateKeyType ||
            (string.IsNullOrEmpty(keyData.KeyType) && !string.IsNullOrEmpty(passphrase)) {
            if string.IsNullOrEmpty(passphrase) {
                throw UnauthorizedAccessException("A passphrase is required to decrypt the key.")
            }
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
            return EncryptPrivate(keyData, passphrase, Random)
        } else if keyData.KeyType == EncryptedPrivateKeyType {
            throw InvalidOperationException("Already encrypted.")
        } else {
            throw InvalidOperationException("Unexpected key type: ${keyData.KeyType}")
        }
    }

    private func ImportPublic(keyData KeyData) IKeyPair {
        var reader = DerReader(keyData.Data)
        var oidReader = reader.ReadSequence()
        let keyAlgorithm = oidReader.ReadObjectIdentifier()
        let keyBytes = reader.ReadBitString()
        if !Importers.TryGetValue(keyAlgorithm.Value!!, out var import_) {
            throw NotSupportedException("No PKCS#8 importer available for key algorithm: ${keyAlgorithm.Value}")
        }
        return import_(keyBytes, &oidReader, false)
    }

    private func ImportPrivate(keyData KeyData) IKeyPair {
        var reader = DerReader(keyData.Data)
        let version = reader.ReadInteger().ToInt32()
        if version != 0 {
            throw NotSupportedException("PKCS#8 format version not supported: $version")
        }
        var oidReader = reader.ReadSequence()
        let keyAlgorithm = oidReader.ReadObjectIdentifier()
        let keyBytes = reader.ReadOctetString()
        if !Importers.TryGetValue(keyAlgorithm.Value!!, out var import_) {
            throw NotSupportedException("No PKCS#8 importer available for key algorithm: ${keyAlgorithm.Value}")
        }
        return import_(keyBytes, &oidReader, true)
    }

    private func ExportPublic(keyPair IKeyPair) KeyData {
        if !Exporters.TryGetValue(keyPair.KeyAlgorithmName, out var export) {
            throw NotSupportedException("No PKCS#8 exporter available for key algorithm: ${keyPair.KeyAlgorithmName}")
        }
        var oidWriter = DerWriter()
        let keyData = export(keyPair, &oidWriter, false)
        var writer = DerWriter()
        writer.WriteSequence(oidWriter)
        writer.WriteBitString(keyData)
        return KeyData(int32(5), bool(false), int32(64)){KeyType = PublicKeyType, Data = writer.ToArray()}
    }

    private func ExportPrivate(keyPair IKeyPair) KeyData {
        if !Exporters.TryGetValue(keyPair.KeyAlgorithmName, out var export) {
            throw NotSupportedException("No PKCS#8 exporter available for key algorithm: ${keyPair.KeyAlgorithmName}")
        }
        var oidWriter = DerWriter()
        let keyData = export(keyPair, &oidWriter, true)
        var writer = DerWriter()
        writer.WriteInteger(BigInt.FromInt32(0)) // version
        writer.WriteSequence(oidWriter)
        writer.WriteOctetString(keyData)
        return KeyData(int32(5), bool(false), int32(64)){KeyType = PrivateKeyType, Data = writer.ToArray()}
    }

    private func EncryptPrivate(keyData KeyData, passphrase string, random IRandom) KeyData {
        var privateKeyData = Microsoft.DevTunnels.Ssh.Buffer.From(keyData.Data).Copy()
        let encryption = GetKeyEncryptionAlgorithm(Oids.Aes256Cbc)
        var salt = Microsoft.DevTunnels.Ssh.Buffer(8)
        random.GetBytes(salt)
        let iterations = Pbkdf2Iterations
        let key = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(passphrase),
            salt.ToArray(),
            iterations,
            HashAlgorithmName.SHA256,
            encryption.KeyLength
        )
        let iv = Microsoft.DevTunnels.Ssh.Buffer(encryption.BlockLength)
        random.GetBytes(iv)
        // Append PKCS#7 padding up to next block boundary.
        let paddingLength = encryption.BlockLength - (privateKeyData.Count % encryption.BlockLength)
        var paddedData = Microsoft.DevTunnels.Ssh.Buffer(privateKeyData.Count + paddingLength)
        privateKeyData.CopyTo(paddedData)
        Array.Fill(paddedData.Array, uint8(paddingLength), privateKeyData.Count, paddingLength)
        privateKeyData = paddedData
        using let cipher = encryption.CreateCipher(isEncryption: true, key, iv)
        cipher.Transform(privateKeyData, privateKeyData)
        var pbeWriter = DerWriter()
        pbeWriter.WriteObjectIdentifier(Oids.Pkcs5PBES2)
        var kdfAndAlgWriter = DerWriter()
        var kdfWriter = DerWriter()
        kdfWriter.WriteObjectIdentifier(Oids.Pkcs5PBKDF2)
        var kdfParamsWriter = DerWriter()
        kdfParamsWriter.WriteOctetString(salt)
        kdfParamsWriter.WriteInteger(BigInt.FromInt32(iterations))
        var hmacWriter = DerWriter()
        hmacWriter.WriteObjectIdentifier(Oids.HmacWithSHA256)
        hmacWriter.WriteNull()
        kdfParamsWriter.WriteSequence(hmacWriter)
        kdfWriter.WriteSequence(kdfParamsWriter)
        kdfAndAlgWriter.WriteSequence(kdfWriter)
        var algWriter = DerWriter()
        algWriter.WriteObjectIdentifier(Oids.Aes256Cbc)
        algWriter.WriteOctetString(iv)
        kdfAndAlgWriter.WriteSequence(algWriter)
        pbeWriter.WriteSequence(kdfAndAlgWriter)
        var writer = DerWriter()
        writer.WriteSequence(pbeWriter)
        writer.WriteOctetString(privateKeyData)
        return KeyData(int32(5), bool(false), int32(64)){KeyType = EncryptedPrivateKeyType, Data = writer.ToArray()}
    }

    shared {
        private const PublicKeyType string = "PUBLIC KEY"
        private const PrivateKeyType string = "PRIVATE KEY"
        private const EncryptedPrivateKeyType string = "ENCRYPTED PRIVATE KEY"

        private func ImportRsaKey(
            keyBytes Microsoft.DevTunnels.Ssh.Buffer,
            ref oidReader DerReader,
            includePrivate bool
        ) IKeyPair {
            var keyReader = DerReader(keyBytes)
            if includePrivate {
                let version = keyReader.ReadInteger().ToInt32()
                if version != 0 {
                    throw NotSupportedException("PKCS#8 RSA key format version not supported: $version")
                }
            }
            var parameters = RSAParameters{
                Modulus: keyReader.ReadInteger().ToByteArray(unsigned: true),
                Exponent: keyReader.ReadInteger().ToByteArray(unsigned: true)
            }
            if includePrivate {
                parameters.D = keyReader.ReadInteger().ToByteArray(unsigned: true)
                parameters.P = keyReader.ReadInteger().ToByteArray(unsigned: true)
                parameters.Q = keyReader.ReadInteger().ToByteArray(unsigned: true)
                parameters.DP = keyReader.ReadInteger().ToByteArray(unsigned: true)
                parameters.DQ = keyReader.ReadInteger().ToByteArray(unsigned: true)
                parameters.InverseQ = keyReader.ReadInteger().ToByteArray(unsigned: true)
            }
            let keyPair = Rsa.KeyPair()
            keyPair.ImportParameters(parameters)
            return keyPair
        }

        private func ImportECKey(
            keyBytes Microsoft.DevTunnels.Ssh.Buffer,
            ref oidReader DerReader,
            includePrivate bool
        ) IKeyPair {
            let curveOid = oidReader.ReadObjectIdentifier()
            let curve = ECCurve.CreateFromOid(curveOid)
            var publicKeyBytes = default(Microsoft.DevTunnels.Ssh.Buffer)
            var privateKeyBytes = default(Microsoft.DevTunnels.Ssh.Buffer)
            if includePrivate {
                var keyReader = DerReader(keyBytes)
                let version = keyReader.ReadInteger().ToInt32()
                if version != 1 {
                    throw NotSupportedException("PKCS#8 EC key format version not supported: $version")
                }
                privateKeyBytes = keyReader.ReadOctetString()
                if !keyReader.TryReadTagged(1, out var publicKeyReader) {
                    throw InvalidOperationException("Failed to read EC public key data.")
                }
                publicKeyBytes = publicKeyReader.ReadBitString()
            } else {
                publicKeyBytes = keyBytes
            }
            if publicKeyBytes.Count % 2 != 1 {
                throw InvalidOperationException("Unexpected key data length: ${publicKeyBytes.Count}")
            }
            // 4 = uncompressed curve format
            let dataFormat = publicKeyBytes[0]
            if dataFormat != uint8(4) {
                throw InvalidOperationException("Unexpected curve format: $dataFormat")
            }
            // X and Y parameters are equal length, after a one-byte header.
            var x = publicKeyBytes.Slice(1, (publicKeyBytes.Count - 1) / 2)
            var y = publicKeyBytes.Slice(1 + x.Count, x.Count)
            let parameters = ECParameters{
                Curve: curve,
                Q: ECPoint{X: x.ToArray(), Y: y.ToArray()},
                D: if privateKeyBytes.Count > 0 {
                    privateKeyBytes.ToArray()
                } else {
                    default([]?uint8)
                }
            }
            let keyPair = Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair()
            keyPair.ImportParameters(parameters)
            return keyPair
        }

        private func ExportRsaKey(keyPair IKeyPair, ref oidWriter DerWriter, includePrivate bool) Microsoft
            .DevTunnels
            .Ssh
            .Buffer {
            let parameters = (cast[Rsa.KeyPair](keyPair)).ExportParameters(includePrivate)
            oidWriter.WriteObjectIdentifier(Oids.Rsa)
            oidWriter.WriteNull()
            var keyWriter = DerWriter()
            if includePrivate {
                keyWriter.WriteInteger(BigInt.FromInt32(0)) // version

            }
            keyWriter.WriteInteger(BigInt.FromByteArray(parameters.Modulus!!, unsigned: true))
            keyWriter.WriteInteger(BigInt.FromByteArray(parameters.Exponent!!, unsigned: true))
            if includePrivate {
                keyWriter.WriteInteger(BigInt.FromByteArray(parameters.D!!, unsigned: true))
                keyWriter.WriteInteger(BigInt.FromByteArray(parameters.P!!, unsigned: true))
                keyWriter.WriteInteger(BigInt.FromByteArray(parameters.Q!!, unsigned: true))
                keyWriter.WriteInteger(BigInt.FromByteArray(parameters.DP!!, unsigned: true))
                keyWriter.WriteInteger(BigInt.FromByteArray(parameters.DQ!!, unsigned: true))
                keyWriter.WriteInteger(BigInt.FromByteArray(parameters.InverseQ!!, unsigned: true))
            }
            return keyWriter.ToBuffer()
        }

        private func ExportECKey(keyPair IKeyPair, ref oidWriter DerWriter, includePrivate bool) Microsoft
            .DevTunnels
            .Ssh
            .Buffer {
            var parameters = (cast[Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair](keyPair)).ExportParameters(
                includePrivate
            )
            oidWriter.WriteObjectIdentifier(Oids.EC)
            oidWriter.WriteObjectIdentifier(parameters.Curve.Oid)
            var publicKeyData = Microsoft.DevTunnels.Ssh.Buffer(1 + parameters.Q.X!!.Length + parameters.Q.Y!!.Length)
            publicKeyData[0] = uint8(4) // Indicates uncompressed curve format
            Microsoft.DevTunnels.Ssh.Buffer.From(parameters.Q.X!!).CopyTo(publicKeyData, 1)
            Microsoft.DevTunnels.Ssh.Buffer.From(parameters.Q.Y!!).CopyTo(publicKeyData, 1 + parameters.Q.X!!.Length)
            if includePrivate {
                var keyWriter = DerWriter()
                keyWriter.WriteInteger(BigInt.FromInt32(1)) // version
                keyWriter.WriteOctetString(parameters.D!!)
                var publicKeyWriter = DerWriter()
                publicKeyWriter.WriteBitString(publicKeyData)
                keyWriter.WriteTagged(1, publicKeyWriter)
                return keyWriter.ToBuffer()
            } else {
                return publicKeyData
            }
        }

        private func DecryptPrivate(keyData KeyData, passphrase string) KeyData {
            var reader = DerReader(keyData.Data)
            let innerReader = reader.ReadSequence()
            var privateKeyData = reader.ReadOctetString()
            reader = innerReader
            reader.ReadObjectIdentifier(Oids.Pkcs5PBES2)
            reader = reader.ReadSequence()
            var kdfReader = reader.ReadSequence()
            var algReader = reader.ReadSequence()
            kdfReader.ReadObjectIdentifier(Oids.Pkcs5PBKDF2)
            kdfReader = kdfReader.ReadSequence()
            var salt = kdfReader.ReadOctetString()
            let iterations = kdfReader.ReadInteger().ToInt32()
            kdfReader = kdfReader.ReadSequence()
            kdfReader.ReadObjectIdentifier(Oids.HmacWithSHA256)
            kdfReader.ReadNull()
            let algorithmOid = algReader.ReadObjectIdentifier()
            let iv = algReader.ReadOctetString()
            let encryption = GetKeyEncryptionAlgorithm(algorithmOid)
            let key = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(passphrase),
                salt.ToArray(),
                iterations,
                HashAlgorithmName.SHA256,
                encryption.KeyLength
            )
            using let decipher = encryption.CreateCipher(isEncryption: false, key, iv)
            decipher.Transform(privateKeyData, privateKeyData)
            // The first part of the key should be a DER sequence header.
            if privateKeyData[0] != uint8((DerType.Constructed | DerType.Sequence)) {
                throw UnauthorizedAccessException("Key decryption failed - incorrect passphrase.")
            }
            return KeyData(int32(5), bool(false), int32(64)){KeyType = PrivateKeyType, Data = privateKeyData.ToArray()}
        }

        private func GetKeyEncryptionAlgorithm(algorithmOid Oid) EncryptionAlgorithm {
            // Note algorithms other than AES256 are used only for decrypting (importing) keys.
            if algorithmOid.Value == Oids.Aes256Cbc.Value {
                return EncryptionAlgorithm("aes256-cbc", "AES", CipherModeEx.CBC, 256)
            } else if algorithmOid.Value == Oids.Aes192Cbc.Value {
                return EncryptionAlgorithm("aes192-cbc", "AES", CipherModeEx.CBC, 192)
            } else if algorithmOid.Value == Oids.Aes128Cbc.Value {
                return EncryptionAlgorithm("aes128-cbc", "AES", CipherModeEx.CBC, 128)
            } else if algorithmOid.Value == Oids.DesEde3Cbc.Value {
                return EncryptionAlgorithm("3des-cbc", "3DES", CipherModeEx.CBC, 192)
            } else {
                throw NotSupportedException("Key cipher not supported: ${algorithmOid.Value}")
            }
        }
    }
}

delegate Pkcs8KeyFormatter_Importer(
    keyBytes Microsoft.DevTunnels.Ssh.Buffer,
    ref oidReader DerReader,
    includePrivate bool
) IKeyPair;

delegate Pkcs8KeyFormatter_Exporter(keyPair IKeyPair, ref oidWriter DerWriter, includePrivate bool) Microsoft
    .DevTunnels
    .Ssh
    .Buffer;
