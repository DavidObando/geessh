// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Algorithms
import RandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator
import System.Collections.Generic

/// Defines algorithms that may be included in SSH session configuration for negotiation and
/// potential use in SSH sessions.
/// @remarks Some algorithms may be unavailable at runtime; those are automatically excluded from
/// negotiation even if they are included in the session configuration.
///
/// Algorithm names reference:
/// http://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml
shared class SshAlgorithms {
    shared class KeyExchange {
        private let _none KeyExchangeAlgorithm? = nil

        prop None KeyExchangeAlgorithm? {
            get {
                return _none
            }
        }

        private let _dHGroup14Sha256 KeyExchangeAlgorithm = DiffieHellman(
            DiffieHellman.DHGroup14Sha256,
            2048,
            HmacAlgorithm.Sha256
        )

        prop DHGroup14Sha256 KeyExchangeAlgorithm {
            get {
                return _dHGroup14Sha256
            }
        }

        private let _dHGroup16Sha512 KeyExchangeAlgorithm = DiffieHellman(
            DiffieHellman.DHGroup16Sha512,
            4096,
            HmacAlgorithm.Sha512
        )

        prop DHGroup16Sha512 KeyExchangeAlgorithm {
            get {
                return _dHGroup16Sha512
            }
        }

        private let _ecdhNistp256 KeyExchangeAlgorithm = Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDiffieHellman(
            Microsoft.DevTunnels.Ssh.Algorithms.ECDiffieHellman.EcdhNistp256,
            256,
            HmacAlgorithm.Sha256
        )

        prop EcdhNistp256 KeyExchangeAlgorithm {
            get {
                return _ecdhNistp256
            }
        }

        private let _ecdhNistp384 KeyExchangeAlgorithm = Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDiffieHellman(
            Microsoft.DevTunnels.Ssh.Algorithms.ECDiffieHellman.EcdhNistp384,
            384,
            HmacAlgorithm.Sha384
        )

        prop EcdhNistp384 KeyExchangeAlgorithm {
            get {
                return _ecdhNistp384
            }
        }

        private let _ecdhNistp521 KeyExchangeAlgorithm = Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDiffieHellman(
            Microsoft.DevTunnels.Ssh.Algorithms.ECDiffieHellman.EcdhNistp521,
            521,
            HmacAlgorithm.Sha512
        )

        prop EcdhNistp521 KeyExchangeAlgorithm {
            get {
                return _ecdhNistp521
            }
        }
    }

    shared class PublicKey {
        private let _none PublicKeyAlgorithm? = nil

        prop None PublicKeyAlgorithm? {
            get {
                return _none
            }
        }

        private let _rsaWithSha256 PublicKeyAlgorithm = Rsa(Rsa.RsaWithSha256, HmacAlgorithm.Sha256)

        prop RsaWithSha256 PublicKeyAlgorithm {
            get {
                return _rsaWithSha256
            }
        }

        private let _rsaWithSha512 PublicKeyAlgorithm = Rsa(Rsa.RsaWithSha512, HmacAlgorithm.Sha512)

        prop RsaWithSha512 PublicKeyAlgorithm {
            get {
                return _rsaWithSha512
            }
        }

        private let _eCDsaSha2Nistp256 PublicKeyAlgorithm = Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDsa(Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.ECDsaSha2Nistp256, HmacAlgorithm.Sha256)

        prop ECDsaSha2Nistp256 PublicKeyAlgorithm {
            get {
                return _eCDsaSha2Nistp256
            }
        }

        private let _eCDsaSha2Nistp384 PublicKeyAlgorithm = Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDsa(Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.ECDsaSha2Nistp384, HmacAlgorithm.Sha384)

        prop ECDsaSha2Nistp384 PublicKeyAlgorithm {
            get {
                return _eCDsaSha2Nistp384
            }
        }

        private let _eCDsaSha2Nistp521 PublicKeyAlgorithm = Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDsa(Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.ECDsaSha2Nistp521, HmacAlgorithm.Sha512)

        prop ECDsaSha2Nistp521 PublicKeyAlgorithm {
            get {
                return _eCDsaSha2Nistp521
            }
        }
    }

    shared class Encryption {
        private let _none EncryptionAlgorithm? = nil

        prop None EncryptionAlgorithm? {
            get {
                return _none
            }
        }

        private let _aes256Cbc EncryptionAlgorithm = EncryptionAlgorithm("aes256-cbc", "AES", CipherModeEx.CBC, 256)

        prop Aes256Cbc EncryptionAlgorithm {
            get {
                return _aes256Cbc
            }
        }

        private let _aes256Ctr EncryptionAlgorithm = EncryptionAlgorithm("aes256-ctr", "AES", CipherModeEx.CTR, 256)

        prop Aes256Ctr EncryptionAlgorithm {
            get {
                return _aes256Ctr
            }
        }

        private let _aes256Gcm EncryptionAlgorithm = Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .AesGcm("aes256-gcm@openssh.com", 256)

        prop Aes256Gcm EncryptionAlgorithm {
            get {
                return _aes256Gcm
            }
        }
    }

    shared class Hmac {
        private let _none HmacAlgorithm? = nil

        prop None HmacAlgorithm? {
            get {
                return _none
            }
        }

        private let _hmacSha256 HmacAlgorithm = HmacAlgorithm("hmac-sha2-256", HmacAlgorithm.Sha256)

        prop HmacSha256 HmacAlgorithm {
            get {
                return _hmacSha256
            }
        }

        private let _hmacSha512 HmacAlgorithm = HmacAlgorithm("hmac-sha2-512", HmacAlgorithm.Sha512)

        prop HmacSha512 HmacAlgorithm {
            get {
                return _hmacSha512
            }
        }

        private let _hmacSha256Etm HmacAlgorithm = HmacAlgorithm(
            "hmac-sha2-256-etm@openssh.com",
            HmacAlgorithm.Sha256,
            encryptThenMac: true
        )

        prop HmacSha256Etm HmacAlgorithm {
            get {
                return _hmacSha256Etm
            }
        }

        private let _hmacSha512Etm HmacAlgorithm = HmacAlgorithm(
            "hmac-sha2-512-etm@openssh.com",
            HmacAlgorithm.Sha512,
            encryptThenMac: true
        )

        prop HmacSha512Etm HmacAlgorithm {
            get {
                return _hmacSha512Etm
            }
        }
    }

    shared class Compression {
        private let _none CompressionAlgorithm? = nil

        prop None CompressionAlgorithm? {
            get {
                return _none
            }
        }
    }

    private class RNG : IRandom {
        private let random RandomNumberGenerator = RandomNumberGenerator.Create()

        func GetBytes(buffer Buffer) {
            var buffer = buffer
            this.random.GetBytes(buffer.Array, buffer.Offset, buffer.Count)
        }
    }

    /// Gets the default provider of cryptographically random bytes.
    private let _random IRandom = RNG()

    prop Random IRandom {
        get {
            return _random
        }
    }
}
