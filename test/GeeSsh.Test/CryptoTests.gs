package GeeSsh.Test

import GeeSsh
import GeeSsh.Algorithms
import System
import System.Linq
import System.Reflection
import System.Text
import Xunit

open class CryptoTests {
    @Theory
    @InlineData("diffie-hellman-group14-sha256")
    @InlineData("diffie-hellman-group16-sha512")
    @InlineData("ecdh-sha2-nistp256")
    @InlineData("ecdh-sha2-nistp384")
    @InlineData("ecdh-sha2-nistp521")
    func KeyExchange(kexAlg string) {
        let alg = GetAlgorithmByName[KeyExchangeAlgorithm](typeof(SshAlgorithms.KeyExchange), kexAlg)
        Assert.True(alg.IsAvailable, "Algorithm not available: $kexAlg")
        using let kexA = alg.CreateKeyExchange()
        using let kexB = alg.CreateKeyExchange()
        let exchangeA = kexA.StartKeyExchange()
        let exchangeB = kexB.StartKeyExchange()
        let secretA = kexA.DecryptKeyExchange(exchangeB)
        var secretB = kexB.DecryptKeyExchange(exchangeA)
        Assert.True(secretB.Equals(secretA))
    }

    @Theory
    @InlineData("rsa-sha2-256", int32(1024))
    @InlineData("rsa-sha2-512", int32(2048))
    @InlineData("rsa-sha2-512", int32(4096))
    @InlineData("ecdsa-sha2-nistp256", nil)
    @InlineData("ecdsa-sha2-nistp384", nil)
    @InlineData("ecdsa-sha2-nistp521", nil)
    func SignVerify(pkAlg string, keySize int32?) {
        let alg = GetAlgorithmByName[PublicKeyAlgorithm](typeof(SshAlgorithms.PublicKey), pkAlg)
        Assert.True(alg.IsAvailable, "Algorithm not available: $pkAlg")
        let keyPair = alg.GenerateKeyPair(keySize)
        let data GeeSsh.Buffer = Encoding.UTF8.GetBytes("test")
        let signer = alg.CreateSigner(keyPair)
        let signature = GeeSsh.Buffer(signer.DigestLength)
        signer.Sign(data, signature)
        let verifier = alg.CreateVerifier(keyPair)
        let verified = verifier.Verify(data, signature)
        Assert.True(verified)
    }

    @Theory
    @InlineData("aes256-cbc")
    @InlineData("aes256-ctr")
    @InlineData("aes256-gcm@openssh.com")
    func EncryptDecrypt(encAlg string) {
        let alg = GetAlgorithmByName[EncryptionAlgorithm](typeof(SshAlgorithms.Encryption), encAlg)
        Assert.True(alg.IsAvailable, "Algorithm not available: $encAlg")
        let key = GeeSsh.Buffer(alg.KeyLength)
        let iv = GeeSsh.Buffer(alg.BlockLength)
        let random = SshAlgorithms.Random
        random.GetBytes(key)
        random.GetBytes(iv)
        let cipher = alg.CreateCipher(true, key, iv)
        let decipher = alg.CreateCipher(false, key, iv)
        var plaintext = GeeSsh.Buffer(3 * alg.BlockLength)
        for var i = 0; i < plaintext.Count; i++ {
            plaintext[i] = uint8(i)
        }
        let ciphertext = GeeSsh.Buffer(plaintext.Count)
        cipher.Transform(plaintext, ciphertext)
        Assert.False(ciphertext.SequenceEqual(plaintext))
        let signer IMessageSigner? = cipher as IMessageSigner
        let verifier IMessageVerifier? = decipher as IMessageVerifier
        if signer?.AuthenticatedEncryption == true {
            let tag = GeeSsh.Buffer(signer.DigestLength)
            signer.Sign(plaintext, tag)
            verifier!!.Verify(ciphertext, tag)
        }
        let plaintext2 = GeeSsh.Buffer(ciphertext.Count)
        decipher.Transform(ciphertext, plaintext2)
        Assert.True(plaintext2.SequenceEqual(plaintext))
    }

    @Fact
    func AesGcmDoesNotModifyTwelveByteIV() {
        let alg = GetAlgorithmByName[EncryptionAlgorithm](typeof(SshAlgorithms.Encryption), "aes256-gcm@openssh.com")
        Assert.True(alg.IsAvailable, "Algorithm not available: aes256-gcm@openssh.com")
        let key = GeeSsh.Buffer(alg.KeyLength)
        let iv = GeeSsh.Buffer(12)
        let random = SshAlgorithms.Random
        random.GetBytes(key)
        random.GetBytes(iv)
        let originalIV = iv.Copy().Array
        let cipher = alg.CreateCipher(true, key, iv)
        let decipher = alg.CreateCipher(false, key, iv)
        let signer = (cipher as IMessageSigner)!!
        let verifier = (decipher as IMessageVerifier)!!
        for var p = 0; p < 2; p++ {
            var plaintext = GeeSsh.Buffer(2 * alg.BlockLength)
            for var i = 0; i < plaintext.Count; i++ {
                plaintext[i] = uint8(i + p)
            }
            let ciphertext = GeeSsh.Buffer(plaintext.Count)
            cipher.Transform(plaintext, ciphertext)
            let tag = GeeSsh.Buffer(signer.DigestLength)
            signer.Sign(plaintext, tag)
            Assert.Equal(originalIV, iv.ToArray())
            verifier.Verify(ciphertext, tag)
            let plaintext2 = GeeSsh.Buffer(ciphertext.Count)
            decipher.Transform(ciphertext, plaintext2)
            Assert.True(plaintext2.SequenceEqual(plaintext))
        }
        Assert.Equal(originalIV, iv.ToArray())
    }

    @Theory
    @InlineData("hmac-sha2-256")
    @InlineData("hmac-sha2-512")
    @InlineData("hmac-sha2-256-etm@openssh.com")
    @InlineData("hmac-sha2-512-etm@openssh.com")
    func Hmac(hmacAlg string) {
        let alg = GetAlgorithmByName[HmacAlgorithm](typeof(SshAlgorithms.Hmac), hmacAlg)
        Assert.True(alg.IsAvailable, "Algorithm not available: $hmacAlg")
        let key = GeeSsh.Buffer(alg.KeyLength)
        let random = SshAlgorithms.Random
        random.GetBytes(key)
        let signer = alg.CreateSigner(key)
        let verifier = alg.CreateVerifier(key)
        var data = GeeSsh.Buffer(16)
        for var i = 0; i < data.Count; i++ {
            data[i] = uint8(i)
        }
        let signature = GeeSsh.Buffer(signer.DigestLength)
        signer.Sign(data, signature)
        let verified = verifier.Verify(data, signature)
        Assert.True(verified)
    }

    @Theory
    @InlineData(false)
    @InlineData(true)
    func BigIntToByteArrayReturnsCopy(littleEndian bool) {
        let value = BigInt.FromByteArray([]uint8{0x01, 0x02})
        let bytes = value.ToByteArray(littleEndian: littleEndian)
        Assert.Equal(
            if littleEndian {
                []uint8{0x02, 0x01}
            } else {
                []uint8{0x01, 0x02}
            },
            bytes
        )
        bytes[0] = uint8(0x7F)
        Assert.Equal([]uint8{0x01, 0x02}, value.ToByteArray())
        Assert.Equal(BigInt.FromByteArray([]uint8{0x01, 0x02}), value)
    }

    shared {
        private func GetAlgorithmByName[T SshAlgorithm](algorithmClass Type, name string) T {
            return algorithmClass
                .GetProperties(BindingFlags.Public | BindingFlags.Static)
                .Select((p PropertyInfo) -> p.GetValue(nil))
                .Cast[T]()
                .FirstOrDefault((a T) -> a?.Name == name) ??
                throw ArgumentException("Algorithm not found: $name")
        }
    }
}
