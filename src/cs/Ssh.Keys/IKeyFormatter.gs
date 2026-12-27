// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

import Microsoft.DevTunnels.Ssh.Algorithms
import System

/// Interface for a provider of import, export, decryption, and encryption for one of the
/// supported key formats.
/// @remarks See (cref:KeyFormat) for a description of the different key formats.
interface IKeyFormatter {
    /// Creates a key pair object by deserializing key data.
    /// @param keyData Key data that was decoded from PEM or other encoding and already
    /// decrypted if necessary.
    /// @returns The created key pair, or null if this formatter does not handle the
    /// format of the supplied key data.
    /// @exception NotSupportedException This formatter understands the format of
    /// the supplied key data, but cannot import the key, usually due to unsupported
    /// key pair algorithm.
    func Import(keyData KeyData) IKeyPair?;

    /// Serializes a key pair object.
    /// @param keyPair The public key or public/private key pair to serialize.
    /// @param includePrivate True if the private key should be serialized.
    /// @returns Formatted (but not yet encrypted or encoded) key data.
    /// @exception ArgumentException The private key was requested but the key pair
    /// object does not have the private key.
    /// @exception NotSupportedException The private key was requested but the format
    /// does not support serialization of a private key.
    func Export(keyPair IKeyPair, includePrivate bool) KeyData;

    /// Decrypts key data before it is imported.
    /// @param keyData Key data that was decoded from PEM or other encoding.
    /// @param passphrase Decryption passphrase supplied by the caller, or null
    /// if no passphrase was supplied.
    /// @returns Decrypted key data (still in the same format), or null if this formatter
    /// does not handle the format of the supplied key data.
    /// @exception NotSupportedException This formatter understands the format of
    /// the supplied key data, but cannot decrypt the key data, usually due to unsupported
    /// key encryption algorithm.
    /// @exception UnauthorizedAccessException The key data could not be decrypted
    /// because the passphrase was incorrect or was not supplied.
    func Decrypt(keyData KeyData, passphrase string?) KeyData?;

    /// Encrypts key data after it was exported.
    /// @param keyData Key data that was exported by the same formatter.
    /// @param passphrase Passphrase from which an encryption key is derived.
    /// @returns Encrypted key data (still in the same format).
    /// @exception NotSupportedException This formatter does not support
    /// encryption.
    func Encrypt(keyData KeyData, passphrase string) KeyData;
}
