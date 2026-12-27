package Microsoft.DevTunnels.Ssh.Test

import CryptographyECDsa = System.Security.Cryptography.ECDsa
import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.IO
import SshECDsa = Microsoft.DevTunnels.Ssh.Algorithms.ECDsa
import SshRsa = Microsoft.DevTunnels.Ssh.Algorithms.Rsa
import System
import System.Linq
import System.Reflection
import System.Security.Cryptography
import System.Text
import Xunit

/// Tests for wrapping existing RSA/ECDsa instances in KeyPair objects.
/// Validates the public constructors added for non-exportable CNG key support.
open class KeyPairWrappingTests {
    @Fact
    func RsaKeyPair_WrapExistingInstance_SignAndVerify() {
        using let rsa = RSA.Create(2048)
        let keyPair = Rsa.KeyPair(rsa)
        Assert.True(keyPair.HasPrivateKey)
        Assert.Equal("ssh-rsa", keyPair.KeyAlgorithmName)
        let alg = GetAlgorithmByName(SshRsa.RsaWithSha256)
        let signer = alg.CreateSigner(keyPair)
        let verifier = alg.CreateVerifier(keyPair)
        let data Microsoft.DevTunnels.Ssh.Buffer = Encoding.UTF8.GetBytes("test data for RSA signing")
        let signature = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
        signer.Sign(data, signature)
        Assert.True(verifier.Verify(data, signature))
    }

    @Fact
    func RsaKeyPair_WrapExistingInstance_GetPublicKeyBytes() {
        using let rsa = RSA.Create(2048)
        let keyPair = Rsa.KeyPair(rsa)
        let publicKeyBytes = keyPair.GetPublicKeyBytes()
        Assert.True(publicKeyBytes.Count > 0)
        // The public key blob should start with the "ssh-rsa" algorithm name
        var reader = SshDataReader(publicKeyBytes)
        let algorithmName = reader.ReadString(Encoding.ASCII)
        Assert.Equal("ssh-rsa", algorithmName)
    }

    @Fact
    func RsaKeyPair_WrapExistingInstance_NullThrows() {
        Assert.Throws[ArgumentNullException](
            func () object {
                let algorithm RSA? = nil
                return Rsa.KeyPair(algorithm)
            }
        )
    }

    @Fact
    func RsaKeyPair_WrapExistingInstance_MatchesImportedKeyPair() {
        using let rsa = RSA.Create(2048)
        let rsaParams = rsa.ExportParameters(true)
        // Path 1: ImportParameters (existing API)
        let keyPair1 = Rsa.KeyPair()
        keyPair1.ImportParameters(rsaParams)
        // Path 2: Wrap directly (new public constructor)
        let keyPair2 = Rsa.KeyPair(rsa)
        // Both should produce the same public key bytes
        var pub1 = keyPair1.GetPublicKeyBytes()
        var pub2 = keyPair2.GetPublicKeyBytes()
        Assert.Equal(pub1.ToArray(), pub2.ToArray())
        // Signature from wrapped key should verify with imported key's verifier
        let alg = GetAlgorithmByName(SshRsa.RsaWithSha512)
        let signer = alg.CreateSigner(keyPair2)
        let verifier = alg.CreateVerifier(keyPair1)
        let data Microsoft.DevTunnels.Ssh.Buffer = Encoding.UTF8.GetBytes("cross-verify test")
        let signature = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
        signer.Sign(data, signature)
        Assert.True(verifier.Verify(data, signature))
    }

    @Theory
    @InlineData("ecdsa-sha2-nistp256")
    @InlineData("ecdsa-sha2-nistp384")
    @InlineData("ecdsa-sha2-nistp521")
    func ECDsaKeyPair_WrapExistingInstance_SignAndVerify(algorithmName string) {
        let curve = switch algorithmName {
            case SshECDsa.ECDsaSha2Nistp256: ECCurve.NamedCurves.nistP256
            case SshECDsa.ECDsaSha2Nistp384: ECCurve.NamedCurves.nistP384
            case SshECDsa.ECDsaSha2Nistp521: ECCurve.NamedCurves.nistP521
            default: throw ArgumentException(algorithmName)
        }
        using let ecdsa = CryptographyECDsa.Create(curve)
        let keyPair = Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair(ecdsa)
        Assert.True(keyPair.HasPrivateKey)
        Assert.Equal(algorithmName, keyPair.KeyAlgorithmName)
        let alg = GetAlgorithmByName(algorithmName)
        let signer = alg.CreateSigner(keyPair)
        let verifier = alg.CreateVerifier(keyPair)
        let data Microsoft.DevTunnels.Ssh.Buffer = Encoding.UTF8.GetBytes("test data for ECDSA signing")
        var signature = Microsoft.DevTunnels.Ssh.Buffer(signer.DigestLength)
        signer.Sign(data, signature)
        // ECDSA uses variable-length signatures — trim to actual content
        signature = alg.CreateSignatureData(signature)
        let rawSig = alg.ReadSignatureData(signature)
        Assert.True(verifier.Verify(data, rawSig))
    }

    @Fact
    func ECDsaKeyPair_WrapExistingInstance_GetPublicKeyBytes() {
        using let ecdsa = CryptographyECDsa.Create(ECCurve.NamedCurves.nistP256)
        let keyPair = Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair(ecdsa)
        let publicKeyBytes = keyPair.GetPublicKeyBytes()
        Assert.True(publicKeyBytes.Count > 0)
        var reader = SshDataReader(publicKeyBytes)
        let algName = reader.ReadString(Encoding.ASCII)
        Assert.Equal(SshECDsa.ECDsaSha2Nistp256, algName)
    }

    @Fact
    func ECDsaKeyPair_WrapExistingInstance_NullThrows() {
        Assert.Throws[ArgumentNullException](
            func () object {
                let algorithm CryptographyECDsa? = nil
                return Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair(algorithm)
            }
        )
    }

    @Fact
    func ECDsaKeyPair_WrapExistingInstance_MatchesImportedKeyPair() {
        using let ecdsa = CryptographyECDsa.Create(ECCurve.NamedCurves.nistP384)
        let ecParams = ecdsa.ExportParameters(true)
        // Path 1: ImportParameters
        let keyPair1 = Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair()
        keyPair1.ImportParameters(ecParams)
        // Path 2: Wrap directly
        let keyPair2 = Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair(ecdsa)
        var pub1 = keyPair1.GetPublicKeyBytes()
        var pub2 = keyPair2.GetPublicKeyBytes()
        Assert.Equal(pub1.ToArray(), pub2.ToArray())
    }

    shared {
        private func GetAlgorithmByName(name string) PublicKeyAlgorithm {
            return typeof(SshAlgorithms.PublicKey)
                .GetProperties(BindingFlags.Public | BindingFlags.Static)
                .Select((p PropertyInfo) -> p.GetValue(nil) as PublicKeyAlgorithm)
                .First((a PublicKeyAlgorithm) -> a?.Name == name)!!
        }
    }
}
