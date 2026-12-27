// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import Microsoft.DevTunnels.Ssh
import System

interface ISigner : IDisposable {
    /// Gets the length in bytes of a digest (signature) created by this signer.
    prop DigestLength int32 {
        get;
    }

    /// Signs data.
    /// @param data Data to be signed.
    /// @param signature Buffer that receives the signature, must be exactly
    /// (cref:DigestLength) size.
    /// @exception ArgumentException The signature buffer is not exactly
    /// (cref:DigestLength) size.
    /// @exception InvalidOperationException The key pair does not include
    /// a private key, that is required for signing.
    func Sign(data Microsoft.DevTunnels.Ssh.Buffer, signature Microsoft.DevTunnels.Ssh.Buffer);
}

interface IMessageSigner : ISigner, IHmacInfo { }
