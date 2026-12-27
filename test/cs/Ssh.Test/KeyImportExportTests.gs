package Microsoft.DevTunnels.Ssh.Test

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Keys
import System
import System.IO
import Xunit

open class KeyImportExportTests {
    init() {
        // Reduce the number of KDF rounds when testing so the tests run faster.
        let opensshFormatter = cast[OpenSshKeyFormatter](KeyPair.Formatters[KeyFormat.OpenSsh])
        opensshFormatter.KdfRounds = 2
        let pkcs8Formatter = cast[Pkcs8KeyFormatter](KeyPair.Formatters[KeyFormat.Pkcs8])
        pkcs8Formatter.Pbkdf2Iterations = 2048
    }

    @SkippableTheory(typeof(NotImplementedException))
    @InlineData("rsa2048", KeyFormat(1))
    @InlineData("rsa2048", KeyFormat(2))
    @InlineData("rsa2048", KeyFormat(3))
    @InlineData("rsa2048", KeyFormat(5))
    @InlineData("rsa2048", KeyFormat(7))
    @InlineData("rsa4096", KeyFormat(1))
    @InlineData("rsa4096", KeyFormat(2))
    @InlineData("rsa4096", KeyFormat(3))
    @InlineData("rsa4096", KeyFormat(5))
    @InlineData("ecdsa384", KeyFormat(1))
    @InlineData("ecdsa384", KeyFormat(5))
    @InlineData("ecdsa384", KeyFormat(7))
    @InlineData("ecdsa521", KeyFormat(1))
    func ImportPublicKey(algorithm string, keyFormat KeyFormat) {
        let suffix = keyFormat.ToString().ToLowerInvariant()
        let keyPair = KeyPair.ImportKeyFile(TestFile("testkey-public-$algorithm-$suffix"))
        Assert.NotNull(keyPair)
        Assert.False(keyPair.HasPrivateKey)
        var expected = File.ReadAllText(TestFile("testkey-public-$algorithm-ssh"))
        if keyFormat == KeyFormat.Pkcs1 || keyFormat == KeyFormat.Sec1 || keyFormat == KeyFormat.Pkcs8 {
            // Some formats don't support comments.
            let publicKey = KeyPair.ImportKey(expected)
            publicKey.Comment = nil
            expected = KeyPair.ExportPublicKey(publicKey)
        }
        Assert.Equal(expected, KeyPair.ExportPublicKey(keyPair))
    }

    @SkippableTheory(typeof(NotImplementedException))
    @InlineData("rsa2048", KeyFormat(3))
    @InlineData("rsa2048", KeyFormat(5))
    @InlineData("rsa2048", KeyFormat(2))
    @InlineData("rsa2048", KeyFormat(6))
    @InlineData("rsa2048", KeyFormat(7))
    @InlineData("rsa2048", KeyFormat(3), "password")
    @InlineData("rsa2048", KeyFormat(2), "password")
    @InlineData("rsa2048", KeyFormat(6), "password")
    @InlineData("rsa4096", KeyFormat(3))
    @InlineData("rsa4096", KeyFormat(5))
    @InlineData("rsa4096", KeyFormat(2))
    @InlineData("rsa4096", KeyFormat(6))
    @InlineData("rsa4096", KeyFormat(7))
    @InlineData("ecdsa384", KeyFormat(4))
    @InlineData("ecdsa384", KeyFormat(4), "password")
    @InlineData("ecdsa384", KeyFormat(5))
    @InlineData("ecdsa384", KeyFormat(6))
    @InlineData("ecdsa384", KeyFormat(6), "password")
    @InlineData("ecdsa384", KeyFormat(7))
    @InlineData("ecdsa521", KeyFormat(4))
    @InlineData("ecdsa521", KeyFormat(5))
    @InlineData("rsa2048", KeyFormat(5), "password")
    @InlineData("ecdsa384", KeyFormat(5), "password")
    func ImportPrivateKey(algorithm string, keyFormat KeyFormat, passphrase string? = nil) {
        let suffix = keyFormat.ToString().ToLowerInvariant() +
            (
            if passphrase != nil {
                "-pw"
            } else {
                string.Empty
            }
        )
        let keyPair = KeyPair.ImportKeyFile(TestFile("testkey-private-$algorithm-$suffix"), passphrase)
        Assert.NotNull(keyPair)
        Assert.True(keyPair.HasPrivateKey)
        var expected = File.ReadAllText(TestFile("testkey-public-$algorithm-ssh"))
        if keyFormat == KeyFormat.Pkcs1 || keyFormat == KeyFormat.Sec1 || keyFormat == KeyFormat.Pkcs8 {
            // Some formats don't support comments.
            let publicKey = KeyPair.ImportKey(expected)
            publicKey.Comment = nil
            expected = KeyPair.ExportPublicKey(publicKey)
        }
        Assert.Equal(expected, KeyPair.ExportPublicKey(keyPair))
    }

    @SkippableTheory(typeof(NotImplementedException))
    @InlineData("rsa2048", KeyFormat(3))
    @InlineData("rsa2048", KeyFormat(2))
    @InlineData("rsa2048", KeyFormat(6))
    @InlineData("ecdsa384", KeyFormat(6))
    @InlineData("rsa2048", KeyFormat(5))
    @InlineData("ecdsa384", KeyFormat(5))
    func ImportPrivateKeyInvalidPassword(algorithm string, keyFormat KeyFormat) {
        let suffix = keyFormat.ToString().ToLowerInvariant() + "-pw"
        let privateKeyFile = TestFile("testkey-private-$algorithm-$suffix")
        Assert.Throws[UnauthorizedAccessException](
            () -> {
                KeyPair.ImportKeyFile(privateKeyFile, nil)
                return
            }
        )
        Assert.Throws[UnauthorizedAccessException](
            () -> {
                KeyPair.ImportKeyFile(privateKeyFile, "invalid")
                return
            }
        )
    }

    @SkippableTheory(typeof(NotImplementedException))
    @InlineData("rsa2048", KeyFormat(1))
    @InlineData("rsa2048", KeyFormat(2))
    @InlineData("rsa2048", KeyFormat(3))
    @InlineData("rsa2048", KeyFormat(5))
    @InlineData("rsa2048", KeyFormat(7))
    @InlineData("rsa4096", KeyFormat(1))
    @InlineData("rsa4096", KeyFormat(2))
    @InlineData("rsa4096", KeyFormat(3))
    @InlineData("rsa4096", KeyFormat(5))
    @InlineData("rsa4096", KeyFormat(7))
    @InlineData("ecdsa384", KeyFormat(1))
    @InlineData("ecdsa384", KeyFormat(5))
    @InlineData("ecdsa384", KeyFormat(7))
    @InlineData("ecdsa521", KeyFormat(1))
    @InlineData("ecdsa521", KeyFormat(5))
    func ExportPublicKey(algorithm string, keyFormat KeyFormat) {
        let suffix = keyFormat.ToString().ToLowerInvariant()
        let publicKey = KeyPair.ImportKeyFile(TestFile("testkey-public-$algorithm-ssh"))
        let exportedPublicKey = KeyPair.ExportPublicKey(publicKey, keyFormat)
        let expected = File.ReadAllText(TestFile("testkey-public-$algorithm-$suffix"))
        Assert.Equal(expected, exportedPublicKey)
    }

    @SkippableTheory(typeof(NotImplementedException))
    @InlineData("ecdsa384", KeyFormat(4))
    func ExportPublicKeyNotSupported(algorithm string, keyFormat KeyFormat) {
        let suffix = keyFormat.ToString().ToLowerInvariant()
        let publicKey = KeyPair.ImportKeyFile(TestFile("testkey-public-$algorithm-ssh"))
        Assert.Throws[NotSupportedException](
            func () object {
                return KeyPair.ExportPublicKey(publicKey, keyFormat)
            }
        )
    }

    @SkippableTheory(typeof(NotImplementedException))
    @InlineData("rsa2048", KeyFormat(3))
    @InlineData("rsa2048", KeyFormat(5))
    @InlineData("rsa2048", KeyFormat(2))
    @InlineData("rsa2048", KeyFormat(6))
    @InlineData("rsa2048", KeyFormat(7))
    @InlineData("rsa2048", KeyFormat(3), "password")
    @InlineData("rsa2048", KeyFormat(2), "password")
    @InlineData("rsa2048", KeyFormat(6), "password")
    @InlineData("rsa4096", KeyFormat(3))
    @InlineData("rsa4096", KeyFormat(5))
    @InlineData("rsa4096", KeyFormat(2))
    @InlineData("rsa4096", KeyFormat(6))
    @InlineData("rsa4096", KeyFormat(7))
    @InlineData("ecdsa384", KeyFormat(4))
    @InlineData("ecdsa384", KeyFormat(4), "password")
    @InlineData("ecdsa384", KeyFormat(5))
    @InlineData("ecdsa384", KeyFormat(6))
    @InlineData("ecdsa384", KeyFormat(6), "password")
    @InlineData("ecdsa521", KeyFormat(4))
    @InlineData("ecdsa521", KeyFormat(5))
    @InlineData("rsa2048", KeyFormat(5), "password")
    @InlineData("ecdsa384", KeyFormat(5), "password")
    func ExportPrivateKey(algorithm string, keyFormat KeyFormat, passphrase string? = nil) {
        ProvideMockRandomBytes(keyFormat, passphrase != nil)
        let suffix = keyFormat.ToString().ToLowerInvariant() +
            (
            if passphrase != nil {
                "-pw"
            } else {
                string.Empty
            }
        )
        let formatSuffix = if algorithm.StartsWith("rsa") {
            "pkcs1"
        } else {
            "sec1"
        }
        let keyPair = KeyPair.ImportKeyFile(TestFile("testkey-private-$algorithm-$formatSuffix"))
        keyPair.Comment = "comment" // PKCS#1/SEC1 format does not persist the comment.
        if passphrase != nil && keyFormat != KeyFormat.Pkcs8 && keyFormat != KeyFormat.OpenSsh {
            // Export with passphrase is not supported due to weak encryption.
            Assert.Throws[NotSupportedException](
                func () object {
                    return KeyPair.ExportPrivateKey(keyPair, passphrase, keyFormat)
                }
            )
        } else {
            let exportedPrivateKey = KeyPair.ExportPrivateKey(keyPair, passphrase, keyFormat)
            let expected = File.ReadAllText(TestFile("testkey-private-$algorithm-$suffix"))
            Assert.Equal(expected, exportedPrivateKey)
        }
    }

    @SkippableTheory(typeof(NotImplementedException))
    @InlineData("rsa2048", KeyFormat(1))
    @InlineData("rsa2048", KeyFormat(2))
    @InlineData("rsa2048", KeyFormat(3))
    @InlineData("rsa2048", KeyFormat(5))
    @InlineData("ecdsa384", KeyFormat(1))
    @InlineData("ecdsa384", KeyFormat(5))
    func ExportImportPublicKeyBytes(algorithm string, keyFormat KeyFormat) {
        let publicKey = KeyPair.ImportKeyFile(TestFile("testkey-public-$algorithm-ssh"))
        let publicKeyBytes = KeyPair.ExportPublicKeyBytes(publicKey, keyFormat, KeyEncoding.Binary)
        let publicKey2 = KeyPair.ImportKeyBytes(publicKeyBytes, passphrase: nil, keyFormat)
        publicKey2.Comment = "comment"
        let exportedPublicKey = KeyPair.ExportPublicKey(publicKey2, KeyFormat.Ssh)
        let expected = File.ReadAllText(TestFile("testkey-public-$algorithm-ssh"))
        Assert.Equal(expected, exportedPublicKey)
    }

    @SkippableTheory(typeof(NotImplementedException))
    @InlineData("rsa2048", KeyFormat(3))
    @InlineData("rsa2048", KeyFormat(5))
    @InlineData("rsa2048", KeyFormat(2))
    @InlineData("rsa2048", KeyFormat(6))
    @InlineData("rsa2048", KeyFormat(6), "password")
    @InlineData("ecdsa384", KeyFormat(4))
    @InlineData("ecdsa384", KeyFormat(5))
    @InlineData("ecdsa384", KeyFormat(6))
    @InlineData("ecdsa384", KeyFormat(6), "password")
    @InlineData("rsa2048", KeyFormat(5), "password")
    @InlineData("ecdsa384", KeyFormat(5), "password")
    func ExportImportPrivateKeyBytes(algorithm string, keyFormat KeyFormat, passphrase string? = nil) {
        let formatSuffix = if algorithm.StartsWith("rsa") {
            "pkcs1"
        } else {
            "sec1"
        }
        let privateKey = KeyPair.ImportKeyFile(TestFile("testkey-private-$algorithm-$formatSuffix"))
        ProvideMockRandomBytes(keyFormat, passphrase != nil)
        let privateKeyBytes = KeyPair.ExportPrivateKeyBytes(privateKey, passphrase, keyFormat, KeyEncoding.Binary)
        let privateKey2 = KeyPair.ImportKeyBytes(privateKeyBytes, passphrase, keyFormat)
        let exportFormat = if algorithm.StartsWith("rsa") {
            KeyFormat.Pkcs1
        } else {
            KeyFormat.Sec1
        }
        let exportedPrivateKey = KeyPair.ExportPrivateKey(privateKey2, passphrase: nil, exportFormat)
        let expected = File.ReadAllText(TestFile("testkey-private-$algorithm-$formatSuffix"))
        Assert.Equal(expected, exportedPrivateKey)
    }

    shared {
        private const TestDataDir string = "Data"
        private const TestPassword string = "password"

        private func TestFile(name string) string {
            let testFile = Path.Combine(TestDataDir, name + ".txt")
            if !File.Exists(testFile) {
                throw NotImplementedException("Test file does not exist: $testFile")
            }
            return testFile
        }

        /// Provide mocked "random" bytes to exporters to ensure deterministic output.
        private func ProvideMockRandomBytes(keyFormat KeyFormat, encrypting bool) {
            if keyFormat == KeyFormat.OpenSsh {
                let mockRandom = MockRandom()
                let formatter = cast[OpenSshKeyFormatter](KeyPair.Formatters[KeyFormat.OpenSsh])
                formatter.Random = mockRandom
                let checkBytes = []uint8{0xcc, 0xcc, 0xcc, 0xcc}
                mockRandom.Values.Add(checkBytes)
                if encrypting {
                    let salt = []uint8{
                        0xc4,
                        0xdf,
                        0xeb,
                        0xf5,
                        0xd0,
                        0xb8,
                        0x03,
                        0x28,
                        0xee,
                        0xf0,
                        0x07,
                        0xcd,
                        0xf1,
                        0xd6,
                        0x4b,
                        0xa1
                    }
                    mockRandom.Values.Add(salt)
                }
            } else if keyFormat == KeyFormat.Pkcs8 && encrypting {
                let mockRandom = MockRandom()
                let formatter = cast[Pkcs8KeyFormatter](KeyPair.Formatters[KeyFormat.Pkcs8])
                formatter.Random = mockRandom
                let salt = []uint8{0x1f, 0xc0, 0xf9, 0x60, 0xc9, 0x51, 0x89, 0x9a}
                mockRandom.Values.Add(salt)
                let iv = []uint8{
                    0x38,
                    0xaf,
                    0x3d,
                    0x00,
                    0xec,
                    0xe6,
                    0x43,
                    0x42,
                    0x7c,
                    0x94,
                    0x30,
                    0x73,
                    0xcb,
                    0x92,
                    0x4f,
                    0xa2
                }
                mockRandom.Values.Add(iv)
            }
        }
    }
}
