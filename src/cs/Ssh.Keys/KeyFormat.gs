// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

/// Specifies the format of a public or private key for importing or exporting.
/// @remarks Some formats are not yet implemented.
enum KeyFormat {
    Default,
    Ssh,
    Ssh2,
    Pkcs1,
    Sec1,
    Pkcs8,
    OpenSsh,
    Jwk
}
