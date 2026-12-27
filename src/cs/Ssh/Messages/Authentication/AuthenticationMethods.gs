// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

/// Defines constants for standard authentication methods.
/// @seealso SshSessionConfiguration.AuthenticationMethods
shared class AuthenticationMethods {
    const None string = "none"
    const PublicKey string = "publickey"
    const Password string = "password"
    const HostBased string = "hostbased"
    const KeyboardInteractive string = "keyboard-interactive"
}
