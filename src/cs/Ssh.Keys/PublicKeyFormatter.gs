// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

/// Provides import/export of the (cref:KeyFormat.Ssh) public key format.
open class PublicKeyFormatter : IKeyFormatter {
    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Import(keyData KeyData?) IKeyPair? {
        if keyData == nil {
            throw ArgumentNullException("keyData")
        }
        if string.IsNullOrEmpty(keyData.KeyType) {
            // Try to parse binary data without any key type prefix.
            try {
                var reader = SshDataReader(keyData.Data)
                keyData.KeyType = reader.ReadString(Encoding.ASCII)
            } catch (Exception) {
                return nil
            }
        }
        if keyData.KeyType == Rsa.KeyAlgorithmName {
            let keyPair = Rsa.KeyPair()
            keyPair.SetPublicKeyBytes(keyData.Data)
            keyPair.Comment = if keyData.Headers.TryGetValue("Comment", out var comment) {
                comment
            } else {
                default(string?)
            }
            return keyPair
        } else if keyData.KeyType == ECDsa.ECDsaSha2Nistp256 ||
            keyData.KeyType == ECDsa.ECDsaSha2Nistp384 ||
            keyData.KeyType == ECDsa.ECDsaSha2Nistp521 {
            let keyPair = ECDsa.KeyPair()
            keyPair.SetPublicKeyBytes(keyData.Data)
            keyPair.Comment = if keyData.Headers.TryGetValue("Comment", out var comment) {
                comment
            } else {
                default(string?)
            }
            return keyPair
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
            throw NotSupportedException("SSH public key formatter does not support private keys.")
        }
        let keyData = KeyData()
        keyData.KeyType = keyPair.KeyAlgorithmName
        keyData.Data = keyPair.GetPublicKeyBytes().ToArray()
        if !string.IsNullOrEmpty(keyPair.Comment) {
            keyData.Headers["Comment"] = keyPair.Comment!!
        }
        return keyData
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Decrypt(keyData KeyData, passphrase string?) KeyData? -> keyData

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Encrypt(keyData KeyData, passphrase string?) KeyData {
        throw NotSupportedException("SSH public key format does not support encryption.")
    }
}
