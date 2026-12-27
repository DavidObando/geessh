// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import System
import System.Linq

/// Auto-detects the format of a key when importing, by trying all the available formatters.
internal class DefaultKeyFormatter : IKeyFormatter {
    private func (IKeyFormatter) Encrypt(keyData KeyData, passphrase string) KeyData {
        throw InvalidOperationException("${"DefaultKeyFormatter"} should not be used for encrypting.")
    }

    private func (IKeyFormatter) Export(keyPair IKeyPair, includePrivate bool) KeyData {
        throw InvalidOperationException("${"DefaultKeyFormatter"} should not be used for exporting.")
    }

    func Decrypt(keyData KeyData, passphrase string?) KeyData? {
        for format in KeyPair
            .Formatters
            .Keys
            .Where((f KeyFormat) -> f != default(KeyFormat) && f != KeyFormat.Ssh && f != KeyFormat.Jwk) {
            let formatter = KeyPair.Formatters[format]
            let decryptedKeyData KeyData? = formatter.Decrypt(keyData, passphrase)
            if decryptedKeyData != nil {
                return decryptedKeyData
            }
        }
        return nil
    }

    func Import(keyData KeyData) IKeyPair? {
        for format in KeyPair
            .Formatters
            .Keys
            .Where((f KeyFormat) -> f != default(KeyFormat) && f != KeyFormat.Ssh && f != KeyFormat.Jwk) {
            let formatter = KeyPair.Formatters[format]
            let keyPair IKeyPair? = formatter.Import(keyData)
            if keyPair != nil {
                return keyPair
            }
        }
        return nil
    }
}
