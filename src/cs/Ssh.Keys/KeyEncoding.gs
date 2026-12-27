// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

/// Specifies how formatted key data is encoded into a string or file.
/// @remarks Only some (cref:KeyFormat) + (cref:KeyEncoding) combinations are valid.
enum KeyEncoding {
    Default,
    Binary,
    Base64,
    Pem,
    SshBase64,
    Json
}
