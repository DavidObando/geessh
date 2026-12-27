// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

import System.Security.Cryptography

/// Defines cryptographic object identifiers (OIDs) used for key import/export.
internal shared class Oids {
    let Rsa Oid = Oid("1.2.840.113549.1.1.1")
    let EC Oid = Oid("1.2.840.10045.2.1")
    let Pkcs5PBKDF2 Oid = Oid("1.2.840.113549.1.5.12")
    let Pkcs5PBES2 Oid = Oid("1.2.840.113549.1.5.13")
    let HmacWithSHA256 Oid = Oid("1.2.840.113549.2.9")
    let DesEde3Cbc Oid = Oid("1.2.840.113549.3.7")
    let Aes128Cbc Oid = Oid("2.16.840.1.101.3.4.1.2")
    let Aes192Cbc Oid = Oid("2.16.840.1.101.3.4.1.22")
    let Aes256Cbc Oid = Oid("2.16.840.1.101.3.4.1.42")
}
