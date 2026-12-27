// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

import ECDsa = Microsoft.DevTunnels.Ssh.Algorithms.ECDsa
import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Collections.Generic
import System.Linq
import System.Numerics
import System.Security.Cryptography
import System.Text

/// Provides import/export of the (cref:KeyFormat.OpenSsh) key format.
open class OpenSshKeyFormatter : IKeyFormatter {
    init() {
        Importers = Dictionary[string, OpenSshKeyFormatter_Importer]()
        Exporters = Dictionary[string, OpenSshKeyFormatter_Exporter]()
        Importers[Rsa.KeyAlgorithmName] = ImportRsaKey
        Exporters[Rsa.KeyAlgorithmName] = ExportRsaKey
        Importers[ECDsa.ECDsaSha2Nistp256] = ImportECKey
        Importers[ECDsa.ECDsaSha2Nistp384] = ImportECKey
        Importers[ECDsa.ECDsaSha2Nistp521] = ImportECKey
        Exporters[ECDsa.ECDsaSha2Nistp256] = ExportECKey
        Exporters[ECDsa.ECDsaSha2Nistp384] = ExportECKey
        Exporters[ECDsa.ECDsaSha2Nistp521] = ExportECKey
    }

    /// Gets a mapping from public key algorithm name to import handler for that algorithm.
    prop Importers IDictionary[string, OpenSshKeyFormatter_Importer] {
        get;
    }

    /// Gets a mapping from public key algorithm name to export handler for that algorithm.
    prop Exporters IDictionary[string, OpenSshKeyFormatter_Exporter] {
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

    /// Gets or sets the number of key-derivation function rounds used when exporting a
    /// password-protected key.
    /// @remarks The default value is 16. The required CPU time scales linearly with the number of rounds.
    /// A higher number of rounds makes a brute-force attack on the password more expensive. The
    /// number of rounds used is stored (unencrypted) in the key file, so that the correct value
    /// is known when deriving a decryption key.
    private var _kdfRounds int32 = DefaultKdfRounds

    prop KdfRounds int32 {
        get {
            return _kdfRounds
        }
        set {
            _kdfRounds = value
        }
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Import(keyData KeyData?) IKeyPair? {
        if keyData == nil {
            throw ArgumentNullException("keyData")
        }
        if keyData.KeyType == PrivateKeyType || string.IsNullOrEmpty(keyData.KeyType) {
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
        if !includePrivate {
            throw NotSupportedException("Public-only export is not supported by this format.")
        }
        return ExportPrivate(keyPair, Random)
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Decrypt(keyData KeyData?, passphrase string?) KeyData? {
        if keyData == nil {
            throw ArgumentNullException("keyData")
        }
        if keyData.KeyType == PrivateKeyType || string.IsNullOrEmpty(keyData.KeyType) {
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
        if keyData.KeyType == PrivateKeyType {
            return EncryptPrivate(keyData, passphrase, KdfRounds, Random)
        }
        return keyData
    }

    private func ImportPrivate(keyData KeyData) IKeyPair {
        // Reference OpenSSH sshkey.c sshkey_private_to_blob2()
        const openSSHKeyVersion = "openssh-key-v1\u0000"
        let openSSHKeyVersionBytes = Encoding.ASCII.GetBytes(openSSHKeyVersion)
        if !openSSHKeyVersionBytes.SequenceEqual(keyData.Data.Take(openSSHKeyVersion.Length)) {
            throw NotSupportedException("Unsupported OpenSSH key format.")
        }
        let data = Microsoft
            .DevTunnels
            .Ssh
            .Buffer
            .From(keyData.Data)
            .Slice(openSSHKeyVersion.Length, keyData.Data.Length - openSSHKeyVersion.Length)
        var reader = SshDataReader(data)
        let cipherName = reader.ReadString(Encoding.ASCII)
        if cipherName != "none" {
            throw ArgumentException("Key must be decrypted first.")
        }
        reader.ReadString(Encoding.ASCII) // KDF name
        reader.ReadBinary() // KDF parameters
        let keyCount = reader.ReadUInt32()
        if keyCount != uint32(1) {
            throw ArgumentException("Invalid key count: " + keyCount.ToString())
        }
        reader.ReadBinary() // Public key data (duplicated below in private key data)
        let privateKeyData = reader.ReadBinary()
        var keyReader = SshDataReader(privateKeyData)
        keyReader.ReadUInt32() // check 1
        keyReader.ReadUInt32() // check 2
        let keyAlgorithmName = keyReader.ReadString(Encoding.ASCII)
        if !Importers.TryGetValue(keyAlgorithmName, out var import_) {
            throw NotSupportedException("No OpenSSH importer available for key algorithm: $keyAlgorithmName")
        }
        let keyPair = import_(&keyReader)
        let comment = keyReader.ReadString(Encoding.UTF8)
        keyPair.Comment = comment
        return keyPair
    }

    private func ExportPrivate(keyPair IKeyPair, random IRandom) KeyData {
        // Reference OpenSSH sshkey.c sshkey_private_to_blob2()
        var writer = SshDataWriter()
        const openSSHKeyVersion = "openssh-key-v1\u0000"
        writer.Write(Encoding.ASCII.GetBytes(openSSHKeyVersion))
        let cipherName = "none"
        let kdfName = "none"
        let kdf = Microsoft.DevTunnels.Ssh.Buffer.Empty
        let keyCount uint32 = uint32(1)
        writer.Write(cipherName, Encoding.ASCII)
        writer.Write(kdfName, Encoding.ASCII)
        writer.WriteBinary(kdf)
        writer.Write(keyCount)
        let publicKey = keyPair.GetPublicKeyBytes()
        writer.WriteBinary(publicKey)
        var keyWriter = SshDataWriter()
        // Write 8 random check bytes (4 random bytes repeated twice).
        let checkBytes = Microsoft.DevTunnels.Ssh.Buffer(4)
        random.GetBytes(checkBytes)
        keyWriter.Write(checkBytes)
        keyWriter.Write(checkBytes)
        keyWriter.Write(keyPair.KeyAlgorithmName, Encoding.ASCII)
        if !Exporters.TryGetValue(keyPair.KeyAlgorithmName, out var export) {
            throw NotSupportedException("No OpenSSH exporter available for key algorithm: ${keyPair.KeyAlgorithmName}")
        }
        export(keyPair, &keyWriter)
        keyWriter.Write(keyPair.Comment ?? string.Empty, Encoding.UTF8)
        // Pad private key bytes to a block size of 8.
        for var i = 1; keyWriter.Position % 8 != 0; i++ {
            keyWriter.Write(uint8(i))
        }
        writer.WriteBinary(keyWriter.ToBuffer())
        let data = writer.ToBuffer().ToArray()
        return KeyData(lineLength: 70){KeyType = PrivateKeyType, Data = data}
    }

    shared {
        private const PrivateKeyType string = "OPENSSH PRIVATE KEY"
        private const DefaultKdfRounds int32 = 16

        private func ImportRsaKey(ref keyReader SshDataReader) IKeyPair {
            var modulus = keyReader.ReadBigInt()
            var exponent = keyReader.ReadBigInt()
            var d = keyReader.ReadBigInt()
            var iq = keyReader.ReadBigInt()
            var p = keyReader.ReadBigInt()
            var q = keyReader.ReadBigInt()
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
        }

        private func ImportECKey(ref keyReader SshDataReader) IKeyPair {
            let curveName = keyReader.ReadString(Encoding.ASCII)
            let curve = switch curveName {
                case "nistp256": ECCurve.NamedCurves.nistP256
                case "nistp384": ECCurve.NamedCurves.nistP384
                case "nistp521": ECCurve.NamedCurves.nistP521
                default: throw NotSupportedException("EC curve not supported: $curveName")
            }
            var publicKeyData = keyReader.ReadBinary()
            if publicKeyData.Count % 2 != 1 {
                throw InvalidOperationException("Unexpected key data length: ${publicKeyData.Count}")
            }
            let dataFormat = publicKeyData[0]
            // 4 = uncompressed curve format
            if dataFormat != uint8(4) {
                throw InvalidOperationException("Unexpected curve format: $dataFormat")
            }
            // X and Y parameters are equal length, after a one-byte header.
            var x = publicKeyData.Slice(1, (publicKeyData.Count - 1) / 2)
            var y = publicKeyData.Slice(1 + x.Count, x.Count)
            var privateKey = keyReader.ReadBigInt()
            let parameters = ECParameters{
                Curve: curve,
                Q: ECPoint{X: x.ToArray(), Y: y.ToArray()},
                D: privateKey.ToByteArray(unsigned: true, length: x.Count)
            }
            let keyPair = Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair()
            keyPair.ImportParameters(parameters)
            return keyPair
        }

        private func ExportRsaKey(keyPair IKeyPair, ref keyWriter SshDataWriter) {
            let parameters = (cast[Rsa.KeyPair](keyPair)).ExportParameters(true)
            keyWriter.Write(BigInt.FromByteArray(parameters.Modulus!!, unsigned: true))
            keyWriter.Write(BigInt.FromByteArray(parameters.Exponent!!, unsigned: true))
            keyWriter.Write(BigInt.FromByteArray(parameters.D!!, unsigned: true))
            keyWriter.Write(BigInt.FromByteArray(parameters.InverseQ!!, unsigned: true))
            keyWriter.Write(BigInt.FromByteArray(parameters.P!!, unsigned: true))
            keyWriter.Write(BigInt.FromByteArray(parameters.Q!!, unsigned: true))
        }

        private func ExportECKey(keyPair IKeyPair, ref keyWriter SshDataWriter) {
            let parameters = (cast[Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair](keyPair)).ExportParameters(true)
            let curveName = switch keyPair.KeyAlgorithmName {
                case ECDsa.ECDsaSha2Nistp256: "nistp256"
                case ECDsa.ECDsaSha2Nistp384: "nistp384"
                case ECDsa.ECDsaSha2Nistp521: "nistp521"
                default: throw ArgumentException("Unknown key algorithm name: ${keyPair.KeyAlgorithmName}")
            }
            keyWriter.Write(curveName, Encoding.ASCII)
            keyWriter.Write(uint32((1 + parameters.Q.X!!.Length + parameters.Q.Y!!.Length)))
            keyWriter.Write(uint8(4)) // Indicates uncompressed curve format
            keyWriter.Write(parameters.Q.X!!)
            keyWriter.Write(parameters.Q.Y!!)
            keyWriter.Write(BigInt.FromByteArray(parameters.D!!, unsigned: true))
        }

        private func DecryptPrivate(keyData KeyData, passphrase string?) KeyData {
            const openSSHKeyVersion = "openssh-key-v1\u0000"
            let openSSHKeyVersionBytes = Encoding.ASCII.GetBytes(openSSHKeyVersion)
            if !openSSHKeyVersionBytes.SequenceEqual(keyData.Data.Take(openSSHKeyVersion.Length)) {
                throw NotSupportedException("Unsupported OpenSSH key format.")
            }
            let data = Microsoft
                .DevTunnels
                .Ssh
                .Buffer
                .From(keyData.Data)
                .Slice(openSSHKeyVersion.Length, keyData.Data.Length - openSSHKeyVersion.Length)
            var reader = SshDataReader(data)
            var cipherName = reader.ReadString(Encoding.ASCII)
            if cipherName == "none" {
                return keyData
            }
            if passphrase == nil {
                throw UnauthorizedAccessException("A passphrase is required to decrypt the key.")
            }
            var kdfName = reader.ReadString(Encoding.ASCII)
            if kdfName != "bcrypt" {
                throw NotSupportedException("Unsupported key derivation function: " + kdfName)
            }
            var kdfParams = reader.ReadBinary()
            let keyCount = reader.ReadUInt32()
            let publicKey = reader.ReadBinary()
            if keyCount != uint32(1) {
                throw ArgumentException("Invalid key count: " + keyCount.ToString())
            }
            let privateKeyData = reader.ReadBinary()
            let encryption = KeyPair.GetKeyEncryptionAlgorithm(cipherName)
            var kdfReader = SshDataReader(kdfParams)
            var salt = kdfReader.ReadBinary()
            let rounds = kdfReader.ReadUInt32()
            var keyAndIv = Microsoft.DevTunnels.Ssh.Buffer(encryption.KeyLength + encryption.BlockLength)
            BCrypt().Pbkdf(Encoding.UTF8.GetBytes(passphrase), salt.ToArray(), int32(rounds), keyAndIv.Array)
            let key = keyAndIv.Slice(0, encryption.KeyLength)
            let iv = keyAndIv.Slice(encryption.KeyLength, encryption.BlockLength)
            using let decipher = encryption.CreateCipher(isEncryption: false, key, iv)
            decipher.Transform(privateKeyData, privateKeyData)
            // The encrypted key starts with a random 4-byte repeated value, meant for
            // checking whether encryption succeeded.
            var keyReader = SshDataReader(privateKeyData)
            let check1 = keyReader.ReadUInt32()
            let check2 = keyReader.ReadUInt32()
            if check2 != check1 {
                throw UnauthorizedAccessException("Key decryption failed - incorrect passphrase.")
            }
            // Reformat as unencrypted OpenSSH key data.
            cipherName = "none"
            kdfName = "none"
            kdfParams = Microsoft.DevTunnels.Ssh.Buffer.Empty
            var writer = SshDataWriter()
            writer.Write(Encoding.ASCII.GetBytes(openSSHKeyVersion))
            writer.Write(cipherName, Encoding.ASCII)
            writer.Write(kdfName, Encoding.ASCII)
            writer.WriteBinary(kdfParams)
            writer.Write(keyCount)
            writer.WriteBinary(publicKey)
            writer.WriteBinary(privateKeyData)
            return KeyData(lineLength: 70){KeyType = PrivateKeyType, Data = writer.ToBuffer().ToArray()}
        }

        private func EncryptPrivate(keyData KeyData, passphrase string, kdfRounds int32, random IRandom) KeyData {
            const openSSHKeyVersion = "openssh-key-v1\u0000"
            let openSSHKeyVersionBytes = Encoding.ASCII.GetBytes(openSSHKeyVersion)
            if !openSSHKeyVersionBytes.SequenceEqual(keyData.Data.Take(openSSHKeyVersion.Length)) {
                throw NotSupportedException("Unsupported OpenSSH key format.")
            }
            let data = Microsoft
                .DevTunnels
                .Ssh
                .Buffer
                .From(keyData.Data)
                .Slice(openSSHKeyVersion.Length, keyData.Data.Length - openSSHKeyVersion.Length)
            var reader = SshDataReader(data)
            var cipherName = reader.ReadString(Encoding.ASCII)
            reader.ReadString(Encoding.ASCII) // KDF name
            reader.ReadBinary() // KDF parameters
            let keyCount = reader.ReadUInt32()
            let publicKey = reader.ReadBinary()
            var privateKeyData = reader.ReadBinary()
            if cipherName != "none" {
                throw InvalidOperationException("Key data is already encrypted.")
            }
            cipherName = "aes256-ctr"
            let encryption = EncryptionAlgorithm(cipherName, "AES", CipherModeEx.CTR, 256)
            var salt = Microsoft.DevTunnels.Ssh.Buffer(encryption.BlockLength)
            random.GetBytes(salt.Array)
            let kdfName = "bcrypt"
            var kdfWriter = SshDataWriter()
            kdfWriter.WriteBinary(salt)
            kdfWriter.Write(uint32(kdfRounds))
            let kdfParams = kdfWriter.ToBuffer()
            var keyAndIv = Microsoft.DevTunnels.Ssh.Buffer(encryption.KeyLength + encryption.BlockLength)
            BCrypt().Pbkdf(Encoding.UTF8.GetBytes(passphrase), salt.ToArray(), int32(kdfRounds), keyAndIv.Array)
            let key = keyAndIv.Slice(0, encryption.KeyLength)
            let iv = keyAndIv.Slice(encryption.KeyLength, encryption.BlockLength)
            let cipher = encryption.CreateCipher(isEncryption: true, key, iv)
            if privateKeyData.Count % cipher.BlockLength != 0 {
                // Pad up to the cipher block length.
                var paddedData = Microsoft
                    .DevTunnels
                    .Ssh
                    .Buffer(privateKeyData.Count + cipher.BlockLength - (privateKeyData.Count % cipher.BlockLength))
                privateKeyData.CopyTo(paddedData)
                // Continue padding if was started by the unencrypted key data. This won't work reliably
                // if the unpadded data can end with bytes 1-8. But since the data ends with a comment
                // and neither ASCII nor UTF8 should include one of those bytes, that shouldn't be a
                // problem. (When there is no comment, then the data ends with a 32-bit zero.)
                var i = privateKeyData.Count
                var padValue = privateKeyData[i - 1]
                if padValue == uint8(0) || padValue > uint8(8) {
                    padValue = uint8(0)
                }
                for ; i < paddedData.Count; i++ {
                    paddedData[i] = (padValue += 1)
                }
                privateKeyData = paddedData
            }
            cipher.Transform(privateKeyData, privateKeyData)
            // Reformat as encrypted OpenSSH key data.
            var writer = SshDataWriter()
            writer.Write(Encoding.ASCII.GetBytes(openSSHKeyVersion))
            writer.Write(cipherName, Encoding.ASCII)
            writer.Write(kdfName, Encoding.ASCII)
            writer.WriteBinary(kdfParams)
            writer.Write(keyCount)
            writer.WriteBinary(publicKey)
            writer.WriteBinary(privateKeyData)
            return KeyData(lineLength: 70){KeyType = PrivateKeyType, Data = writer.ToBuffer().ToArray()}
        }
    }
}

delegate OpenSshKeyFormatter_Importer(ref keyReader SshDataReader) IKeyPair;

delegate OpenSshKeyFormatter_Exporter(keyPair IKeyPair, ref keyWriter SshDataWriter);
