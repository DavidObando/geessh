// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.IO

/// Defines data types supported by (cref:DerReader) and (cref:DerWriter).
enum DerType {
    None,
    Integer = 2,
    BitString,
    OctetString,
    Null,
    ObjectIdentifier,
    Sequence = 16,
    Set,
    Constructed = 32,
    Tagged = 160
}
