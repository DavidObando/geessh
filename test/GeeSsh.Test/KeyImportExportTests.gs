package GeeSsh.Test

import GeeSsh
import GeeSsh.Keys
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

    @Theory
    @InlineData(128)
    @InlineData(50_000)
    func ExportImportPkcs8EncryptedKeyWithIterations(iterations int32) {
        let pkcs8Formatter = cast[Pkcs8KeyFormatter](KeyPair.Formatters[KeyFormat.Pkcs8])
        let originalIterations = pkcs8Formatter.Pbkdf2Iterations
        pkcs8Formatter.Pbkdf2Iterations = iterations
        try {
            let privateKey = KeyPair.ImportKeyFile(TestFile("testkey-private-ecdsa384-sec1"))
            ProvideMockRandomBytes(KeyFormat.Pkcs8, true)
            let privateKeyBytes = KeyPair.ExportPrivateKeyBytes(
                privateKey,
                TestPassword,
                KeyFormat.Pkcs8,
                KeyEncoding.Binary
            )
            let privateKey2 = KeyPair.ImportKeyBytes(privateKeyBytes, TestPassword, KeyFormat.Pkcs8)
            let exportedPrivateKey = KeyPair.ExportPrivateKey(privateKey2, passphrase: nil, KeyFormat.Sec1)
            Assert.Equal(File.ReadAllText(TestFile("testkey-private-ecdsa384-sec1")), exportedPrivateKey)
        } finally {
            pkcs8Formatter.Pbkdf2Iterations = originalIterations
        }
    }

    @Theory
    @InlineData(0, "00")
    @InlineData(1, "01")
    @InlineData(0x7F, "7F")
    @InlineData(0x80, "0080")
    @InlineData(0xFF, "00FF")
    @InlineData(0x7FFF, "7FFF")
    @InlineData(0x8000, "008000")
    @InlineData(50_000, "00C350")
    @InlineData(100_000, "0186A0")
    @InlineData(10_000_000, "00989680")
    @InlineData(2147483647, "7FFFFFFF")
    @InlineData(-1, "FF")
    @InlineData(-128, "80")
    @InlineData(-129, "FF7F")
    @InlineData(-2147483648, "80000000")
    func BigIntFromInt32RoundTrip(value int32, expectedHex string) {
        let bigInt = BigInt.FromInt32(value)
        Assert.Equal(expectedHex, Convert.ToHexString(bigInt.ToByteArray()))
        Assert.Equal(value, bigInt.ToInt32())
        Assert.Equal(value, BigInt.FromByteArray(Convert.FromHexString(expectedHex)).ToInt32())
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
