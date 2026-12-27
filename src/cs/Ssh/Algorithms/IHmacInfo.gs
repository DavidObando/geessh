// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

interface IHmacInfo {
    /// Gets a value indicating whether the encrypted bytes are signed/verified (EtM)
    /// or the unencrypted bytes are signed/verified (EaM / original SSH protocol).
    prop EncryptThenMac bool {
        get;
    }

    /// Gets a value indicating whether this HMAC is part of authenticated encryption
    /// with associated data (AEAD).
    prop AuthenticatedEncryption bool {
        get;
    }
}
