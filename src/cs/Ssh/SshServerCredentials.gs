// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Algorithms
import System.Collections.Generic

/// Defines credentials and/or credential callbacks for authenticating an SSH server session.
/// @seealso SshServerSession.Credentials
open class SshServerCredentials {
    /// Creates a new credentials object containing one or more public keys.
    /// @remarks The key pair objects may optionally include the private keys; alternatively loading of the
    /// private keys may be delayed until requested, if a (cref:PrivateKeyProvider)
    /// is specified.
    ///
    /// If neither a password, nor public keys, nor any provider callback are specified, then
    /// the client will attempt to authenticate with only the username, which may or may not be
    /// allowed by the server.
    ///
    /// If both public key and password credentials are set, then public key authentication
    /// will be attempted first.
    init(publicKeys ...IKeyPair) {
        PublicKeys = List[IKeyPair]()
        PublicKeys = List[IKeyPair](publicKeys)
    }

    prop PublicKeys ICollection[IKeyPair] {
        get;
    }

    prop PrivateKeyProvider PrivateKeyProvider?

    func operator implicit(publicKeys[]IKeyPair) SshServerCredentials {
        return SshServerCredentials(publicKeys)
    }
}
