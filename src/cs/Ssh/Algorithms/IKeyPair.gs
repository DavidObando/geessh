// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import Microsoft.DevTunnels.Ssh
import System
import System.Threading
import System.Threading.Tasks

interface IKeyPair : IDisposable {
    prop KeyAlgorithmName string {
        get;
    }

    prop HasPrivateKey bool {
        get;
    }

    prop Comment string? {
        get;
        set;
    }

    func SetPublicKeyBytes(keyBytes Microsoft.DevTunnels.Ssh.Buffer);

    func GetPublicKeyBytes(algorithmName string? = nil) Microsoft.DevTunnels.Ssh.Buffer;
}

/// Given a public key, provides the corresponding private key.
/// @seealso SshClientCredentials
/// @seealso SshServerCredentials
delegate PrivateKeyProvider(publicKey IKeyPair, cancellation CancellationToken) Task[IKeyPair?];
