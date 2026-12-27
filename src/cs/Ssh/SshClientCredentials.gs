// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Algorithms
import System.Collections.Generic
import System.Threading
import System.Threading.Tasks

/// Provides a username and password for client authentication.
/// @remarks If no username/password is available or the user cancels, a null result
/// may be returned. If the session disconnects before this callback returns,
/// the cancellation token will be cancelled.
delegate PasswordCredentialProvider(cancellation CancellationToken) Task[(string, string?)?];

/// Defines credentials and/or credential callbacks for authenticating an SSH client session.
/// @seealso SshClientSession.AuthenticateAsync
open class SshClientCredentials {
    /// Creates a new credentials object with optional callback that provides a username and
    /// password when required.
    init(passwordProvider PasswordCredentialProvider? = nil) {
        PublicKeys = List[IKeyPair]()
        PasswordProvider = passwordProvider
    }

    /// Creates a new credentials object containing a pre-set username or username and password.
    /// @remarks A (cref:PasswordProvider) callback may be set instead of supplying a username
    /// and password up front.
    ///
    /// If neither a password, nor public keys, nor any provider callback are specified, then
    /// the client will attempt to authenticate with only the username, which may or may not be
    /// allowed by the server.
    ///
    /// If both public key and password credentials are set, then public key authentication
    /// will be attempted first.
    init(username string, password string? = nil) {
        PublicKeys = List[IKeyPair]()
        Username = username
        Password = password
    }

    /// Creates a new credentials object containing a username and one or more public keys.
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
    init(username string, publicKeys ...IKeyPair) {
        PublicKeys = List[IKeyPair]()
        Username = username
        PublicKeys = List[IKeyPair](publicKeys)
    }

    prop Username string?
    prop Password string?
    prop PasswordProvider PasswordCredentialProvider?

    prop PublicKeys ICollection[IKeyPair] {
        get;
    }

    prop PrivateKeyProvider PrivateKeyProvider?

    func operator implicit(passwordCredentials(Username string, Password string)) SshClientCredentials {
        return SshClientCredentials(passwordCredentials.Username, passwordCredentials.Password)
    }

    func operator implicit(publicKeyCredentials(Username string, PublicKey IKeyPair)) SshClientCredentials {
        return SshClientCredentials(publicKeyCredentials.Username, publicKeyCredentials.PublicKey)
    }
}
