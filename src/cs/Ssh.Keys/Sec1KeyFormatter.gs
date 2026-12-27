// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

import ECCurve = System.Security.Cryptography.ECCurve
import ECParameters = System.Security.Cryptography.ECParameters
import ECPoint = System.Security.Cryptography.ECPoint
import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.IO
import System

/// Provides import/export of the (cref:KeyFormat.Sec1) key format.
open class Sec1KeyFormatter : IKeyFormatter {
    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Import(keyData KeyData?) IKeyPair? {
        if keyData == nil {
            throw ArgumentNullException("keyData")
        }
        var parameters ECParameters? = nil
        if keyData.KeyType == PrivateKeyType || string.IsNullOrEmpty(keyData.KeyType) {
            parameters = ImportECPrivate(keyData.Data)
        }
        if parameters != nil {
            let keyPair Microsoft
                .DevTunnels
                .Ssh
                .Algorithms
                .ECDsa
                .KeyPair? = Microsoft
                .DevTunnels
                .Ssh
                .Algorithms
                .ECDsa
                .KeyPair()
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
        if !includePrivate {
            throw NotSupportedException("Public-only export is not supported by this format.")
        }
        if keyPair is Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair ecKeyPair {
            return ExportECPrivate(ecKeyPair)
        } else {
            throw NotSupportedException("SEC1 format does not support key algorithm: ${keyPair.KeyAlgorithmName}")
        }
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Decrypt(keyData KeyData?, passphrase string?) KeyData? {
        if keyData == nil {
            throw ArgumentNullException("keyData")
        }
        if keyData.KeyType == PrivateKeyType || string.IsNullOrEmpty(keyData.KeyType) {
            if keyData.Headers.TryGetValue("Proc-Type", out var procType) && procType == "4,ENCRYPTED" {
                if string.IsNullOrEmpty(passphrase) {
                    throw UnauthorizedAccessException("A passphrase is required to decrypt the key.")
                }
                return Pkcs1KeyFormatter.DecryptPrivate(keyData, passphrase)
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
        if keyData.KeyType == PrivateKeyType {
            throw NotSupportedException(
                "SEC1 export with passphrase is not supported because the format uses " +
                    "a weak key derivation algorithm. Use a different format to export a " +
                    "passphrase-protected private key."
            )
        } else {
            throw InvalidOperationException("Unexpected key type: ${keyData.KeyType}")
        }
    }

    shared {
        private const PrivateKeyType string = "EC PRIVATE KEY"

        private func ImportECPrivate(data Microsoft.DevTunnels.Ssh.Buffer) ECParameters {
            var reader = DerReader(data)
            let version = reader.ReadInteger().ToInt32()
            if version != 1 {
                throw NotSupportedException("Unsupported SEC1 format version: $version")
            }
            let d = reader.ReadOctetString().ToArray() // Private key
            if !reader.TryReadTagged(0, out var curveReader) {
                throw InvalidOperationException("SEC1 curve info not found.")
            }
            let curveOid = curveReader.ReadObjectIdentifier()
            let curve = ECCurve.CreateFromOid(curveOid)
            if !reader.TryReadTagged(1, out var publicKeyReader) {
                throw InvalidOperationException("SEC1 public key data not found.")
            }
            var publicKeyData = publicKeyReader.ReadBitString()
            if publicKeyData.Count % 2 != 1 {
                throw InvalidOperationException("Unexpected key data length: ${publicKeyData.Count}")
            }
            let dataFormat = publicKeyData[0]
            // 4 = uncompressed curve format
            if dataFormat != uint8(4) {
                throw InvalidOperationException("Unexpected curve format: $dataFormat")
            }
            let keyLength = (publicKeyData.Count - 1) / 2
            let x = publicKeyData.Slice(1, keyLength).ToArray()
            let y = publicKeyData.Slice(1 + keyLength, keyLength).ToArray()
            return ECParameters{Curve: curve, Q: ECPoint{X: x, Y: y}, D: d}
        }

        private func ExportECPrivate(keyPair Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair) KeyData {
            var parameters = keyPair.ExportParameters(true)
            var writer = DerWriter()
            writer.WriteInteger(BigInt.FromInt32(1)) // version
            writer.WriteOctetString(parameters.D!!)
            var curveWriter = DerWriter()
            curveWriter.WriteObjectIdentifier(parameters.Curve.Oid)
            writer.WriteTagged(0, curveWriter)
            var publicKeyWriter = DerWriter()
            var publicKeyData = Microsoft.DevTunnels.Ssh.Buffer(1 + parameters.Q.X!!.Length + parameters.Q.Y!!.Length)
            publicKeyData[0] = uint8(4) // Indicates uncompressed curve format
            Microsoft.DevTunnels.Ssh.Buffer.From(parameters.Q.X!!).CopyTo(publicKeyData, 1)
            Microsoft.DevTunnels.Ssh.Buffer.From(parameters.Q.Y!!).CopyTo(publicKeyData, 1 + parameters.Q.X!!.Length)
            publicKeyWriter.WriteBitString(publicKeyData)
            writer.WriteTagged(1, publicKeyWriter)
            let data = writer.ToArray()
            return KeyData(int32(5), bool(false), int32(64)){KeyType = PrivateKeyType, Data = data}
        }
    }
}
