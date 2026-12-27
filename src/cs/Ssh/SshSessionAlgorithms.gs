// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Algorithms
import System

/// Algorithms that are negotiated between server and client for a session.
internal open class SshSessionAlgorithms : IDisposable {
    prop PublicKeyAlgorithmName string?
    prop Decipher ICipher?
    prop Cipher ICipher?
    prop Signer ISigner?
    prop Verifier IVerifier?
    prop MessageSigner IMessageSigner?
    prop MessageVerifier IMessageVerifier?
    prop Compressor CompressionAlgorithm?
    prop Decompressor CompressionAlgorithm?

    /// Flag from the initial key exchange indicating whether the other side supports and is
    /// requesting protocol extension info.
    prop IsExtensionInfoRequested bool

    func Dispose() {
        Dispose(true)
    }

    protected open func Dispose(disposing bool) {
        if disposing {
            Decipher?.Dispose()
            Cipher?.Dispose()
            Signer?.Dispose()
            Verifier?.Dispose()
            Compressor?.Dispose()
            Decompressor?.Dispose()
        }
    }
}
