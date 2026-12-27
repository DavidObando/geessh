// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

abstract class KeyExchangeAlgorithm : SshAlgorithm {
    protected init(name string, keySizeInBits int32, hashAlgorithmName string, hashDigestLength int32) : base(name) {
        this.KeySizeInBits = keySizeInBits
        this.HashAlgorithmName = hashAlgorithmName
        this.HashDigestLength = hashDigestLength
    }

    prop KeySizeInBits int32 {
        get;
    }

    prop HashAlgorithmName string {
        get;
    }

    prop HashDigestLength int32 {
        get;
    }

    open func CreateKeyExchange() IKeyExchange;
}
