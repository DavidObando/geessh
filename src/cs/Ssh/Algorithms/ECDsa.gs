// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import CryptographyECDsa = System.Security.Cryptography.ECDsa
import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Security.Cryptography
import System.Text

open class ECDsa : PublicKeyAlgorithm {
    init(name string, hashAlgorithmName string) : base(name, name, hashAlgorithmName) { }

    open override func CreateKeyPair() IKeyPair {
        return Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair(KeyAlgorithmName)
    }

    open override func GenerateKeyPair(keySizeInBits int32? = nil) IKeyPair {
        if keySizeInBits != nil && !this.KeyAlgorithmName.EndsWith(
            "nistp" + keySizeInBits.ToString(),
            StringComparison.Ordinal
        ) {
            throw ArgumentException("Key size $keySizeInBits does not match algorithm ${this.KeyAlgorithmName}")
        }
        return Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair.Generate(KeyAlgorithmName)
    }

    open override func CreateSigner(keyPair IKeyPair) ISigner {
        let ecdsaKeyPair Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDsa
            .KeyPair? = keyPair as Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDsa
            .KeyPair
        if ecdsaKeyPair == nil {
            throw ArgumentException("ECDSA key pair object expected.")
        }
        return Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDsa
            .SignerVerifier(ecdsaKeyPair, ConvertHashAlgorithmName(HashAlgorithmName))
    }

    /// Wraps a variable-length ECDSA signature (two mpints) in a signature data blob,
    /// trimming the fixed-size signer buffer to the actual written content.
    open override func CreateSignatureData(signature Microsoft.DevTunnels.Ssh.Buffer) Microsoft.DevTunnels.Ssh.Buffer {
        var signature = signature
        // The signature buffer was allocated at DigestLength (maximum possible size).
        // Read the two canonical mpints to find the actual end, then trim.
        var reader = SshDataReader(signature)
        reader.ReadBigInt()
        reader.ReadBigInt()
        return base.CreateSignatureData(signature.Slice(0, reader.Position))
    }

    open override func CreateVerifier(keyPair IKeyPair) IVerifier {
        let ecdsaKeyPair Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDsa
            .KeyPair? = keyPair as Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDsa
            .KeyPair
        if ecdsaKeyPair == nil {
            throw ArgumentException("ECDSA key pair object expected.")
        }
        return Microsoft
            .DevTunnels
            .Ssh
            .Algorithms
            .ECDsa
            .SignerVerifier(ecdsaKeyPair, ConvertHashAlgorithmName(HashAlgorithmName))
    }

    open class KeyPair : IKeyPair {
        private var keyAlgorithmName string?
        private var curve ECCurve

        /// Creates a new EMPTY key pair object.
        /// @remarks They key pair object must be initialized via (cref:ImportParameters)
        /// before use.
        init() { }

        /// Creates a new public-private key pair.
        init(keyAlgorithmName string) {
            KeyAlgorithmName = keyAlgorithmName
        }

        /// Creates a key pair that wraps an existing ECDsa instance.
        /// @remarks Use this constructor when the ECDSA private key is non-exportable
        /// (for example, backed by CNG/KSP from a certificate imported by the
        /// Azure Key Vault VM extension). The SSH library will call
        /// (cref:System.Security.Cryptography.ECDsa.SignData(byte[], int, int, HashAlgorithmName)) and
        /// (cref:System.Security.Cryptography.ECDsa.VerifyData(byte[], int, int, byte[], HashAlgorithmName))
        /// on the provided instance directly, without ever needing to export raw key material.
        init(algorithm CryptographyECDsa?) {
            if algorithm == nil {
                throw ArgumentNullException("algorithm")
            }
            // Determine the curve from the public key parameters (always exportable).
            var p = algorithm.ExportParameters(false)
            var curveName = p.Curve.Oid?.FriendlyName?.ToLowerInvariant() ?? string.Empty
            if curveName.StartsWith("ecdsa_p", StringComparison.Ordinal) {
                curveName = "nistp" + curveName.Substring(7)
            }
            KeyAlgorithmName = switch curveName {
                case "nistp256": ECDsa.ECDsaSha2Nistp256
                case "nistp384": ECDsa.ECDsaSha2Nistp384
                case "nistp521": ECDsa.ECDsaSha2Nistp521
                default: throw ArgumentException("Unsupported curve: $curveName")
            }
            Algorithm = algorithm
            HasPrivateKey = true
        }

        prop KeyAlgorithmName string {
            get {
                return this.keyAlgorithmName ?? throw InvalidOperationException("Key is not present.")
            }
            private set {
                this.curve = switch value {
                    case ECDsa.ECDsaSha2Nistp256: ECCurve.NamedCurves.nistP256
                    case ECDsa.ECDsaSha2Nistp384: ECCurve.NamedCurves.nistP384
                    case ECDsa.ECDsaSha2Nistp521: ECCurve.NamedCurves.nistP521
                    default: throw ArgumentException("Invalid or unsupported ECDSA key algorithm: $value")
                }
                if string.IsNullOrEmpty(this.curve.Oid?.FriendlyName) {
                    throw InvalidOperationException("Missing curve name.")
                }
                this.keyAlgorithmName = value
            }
        }

        prop HasPrivateKey bool {
            get;
            private set;
        }

        prop Comment string?

        internal prop Algorithm CryptographyECDsa? {
            get;
            private set;
        }

        func SetPublicKeyBytes(keyBytes Microsoft.DevTunnels.Ssh.Buffer) {
            var reader = SshDataReader(keyBytes)
            let algorithmName = reader.ReadString(Encoding.ASCII)
            if algorithmName != ECDsa.ECDsaSha2Nistp256 &&
                algorithmName != ECDsa.ECDsaSha2Nistp384 &&
                algorithmName != ECDsa.ECDsaSha2Nistp521 {
                throw ArgumentException("Invalid ECDSA key algorithm: $algorithmName")
            }
            KeyAlgorithmName = algorithmName
            let curveName = reader.ReadString(Encoding.ASCII)
            if !curveName.Equals(this.curve.Oid.FriendlyName, StringComparison.OrdinalIgnoreCase) {
                throw ArgumentException(
                    "Curve name $curveName does not match key algorithm" +
                        "$algorithmName (${this.curve.Oid.FriendlyName})."
                )
            }
            // X and Y parameters are equal length, after a one-byte header.
            var key = reader.ReadBinary()
            var x = key.Slice(1, (key.Count - 1) / 2)
            var y = key.Slice(1 + x.Count, x.Count)
            this.Algorithm = CryptographyECDsa.Create(
                ECParameters{Curve: this.curve, Q: ECPoint{X: x.ToArray(), Y: y.ToArray()}}
            )
            this.HasPrivateKey = false
        }

        func GetPublicKeyBytes(algorithmName string? = nil) Microsoft.DevTunnels.Ssh.Buffer {
            if Algorithm == nil {
                throw InvalidOperationException("Key is not present.")
            }
            let p = Algorithm!!.ExportParameters(includePrivateParameters: false)
            var writer = SshDataWriter(Microsoft.DevTunnels.Ssh.Buffer(50 + p.Q.X!!.Length + p.Q.Y!!.Length))
            writer.Write(algorithmName ?? KeyAlgorithmName, Encoding.ASCII)
            writer.Write(this.curve.Oid.FriendlyName?.ToLowerInvariant() ?? string.Empty, Encoding.ASCII)
            writer.Write(uint32((1 + p.Q.X!!.Length + p.Q.Y!!.Length)))
            writer.Write(uint8(4)) // Indicates uncompressed curve format
            writer.Write(p.Q.X!!)
            writer.Write(p.Q.Y!!)
            return writer.ToBuffer()
        }

        func ImportParameters(parameters ECParameters) {
            var parameters = parameters
            if string.IsNullOrEmpty(parameters.Curve.Oid?.FriendlyName) {
                throw ArgumentException("Parameters must include a curve name.", "parameters")
            }
            var curveName = parameters.Curve.Oid.FriendlyName!!.ToLowerInvariant()
            if curveName.StartsWith("ecdsa_p", StringComparison.Ordinal) == true {
                curveName = "nistp" + curveName.Substring(7)
            }
            KeyAlgorithmName = switch curveName {
                case "nistp256": ECDsa.ECDsaSha2Nistp256
                case "nistp384": ECDsa.ECDsaSha2Nistp384
                case "nistp521": ECDsa.ECDsaSha2Nistp521
                default: throw ArgumentException("Unknown curve: $curveName")
            }
            Algorithm = CryptographyECDsa.Create(parameters)
            HasPrivateKey = parameters.D?.Length > 0
        }

        func ExportParameters(includePrivate bool) ECParameters {
            if Algorithm == nil {
                throw InvalidOperationException("Key is not present.")
            }
            var parameters = Algorithm!!.ExportParameters(includePrivate)
            parameters.Curve = this.curve
            return parameters
        }

        func Dispose() {
            this.Dispose(true)
            GC.SuppressFinalize(this)
        }

        protected open func Dispose(disposing bool) {
            if disposing {
                Algorithm?.Dispose()
            }
        }

        shared {
            func Generate(algorithmName string) Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair {
                let keyPair = Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair(algorithmName)
                keyPair.Algorithm = CryptographyECDsa.Create(keyPair.curve)
                keyPair.HasPrivateKey = true
                return keyPair
            }
        }
    }

    private class SignerVerifier : ISigner, IVerifier {
        private let keyPair Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair
        private let hashAlgorithmName HashAlgorithmName

        init(keyPair Microsoft.DevTunnels.Ssh.Algorithms.ECDsa.KeyPair, hashAlgorithmName HashAlgorithmName) {
            this.keyPair = keyPair
            this.hashAlgorithmName = hashAlgorithmName
        }

        prop DigestLength int32 {
            get {
                let algorithm CryptographyECDsa? = this.keyPair.Algorithm
                if algorithm == nil {
                    return 0
                } else {
                    return ECDsa.GetSignatureLength(algorithm.KeySize)
                }
            }
        }

        func Sign(data Microsoft.DevTunnels.Ssh.Buffer, signature Microsoft.DevTunnels.Ssh.Buffer) {
            var data = data
            let algorithm CryptographyECDsa? = this.keyPair.Algorithm
            if algorithm == nil {
                throw InvalidOperationException("Key is not present.")
            }
            if signature.Count != DigestLength {
                throw ArgumentException("Invalid signature buffer size.")
            }
            var signatureBuffer Microsoft.DevTunnels.Ssh.Buffer = algorithm.SignData(
                data.Array,
                data.Offset,
                data.Count,
                this.hashAlgorithmName
            )
            if signatureBuffer.Count != signature.Count - 10 {
                throw InvalidOperationException("Unexpected signature size: ${signatureBuffer.Count}")
            }
            // Reformat the signature as two mpint big-ints per RFC 5656 / RFC 4251.
            let n = signatureBuffer.Count / 2
            let x = BigInt.FromByteArray(signatureBuffer.Slice(0, n).ToArray(), unsigned: true)
            let y = BigInt.FromByteArray(signatureBuffer.Slice(n, n).ToArray(), unsigned: true)
            var signatureWriter = SshDataWriter(signature)
            signatureWriter.Write(x)
            signatureWriter.Write(y)
        }

        func Verify(data Microsoft.DevTunnels.Ssh.Buffer, signature Microsoft.DevTunnels.Ssh.Buffer) bool {
            var data = data
            var signature = signature
            let algorithm CryptographyECDsa? = this.keyPair.Algorithm
            if algorithm == nil {
                throw InvalidOperationException("Key is not present.")
            }
            // Reformat the signature integer bytes as required by .NET.
            var signatureReader = SshDataReader(signature)
            var x = signatureReader.ReadBigInt()
            var y = signatureReader.ReadBigInt()
            let length = (algorithm.KeySize + 7) / 8
            var xa Microsoft.DevTunnels.Ssh.Buffer = x.ToByteArray(unsigned: true, length)
            var ya Microsoft.DevTunnels.Ssh.Buffer = y.ToByteArray(unsigned: true, length)
            signature = Microsoft.DevTunnels.Ssh.Buffer(2 * length)
            xa.CopyTo(signature, 0)
            ya.CopyTo(signature, length)
            return algorithm.VerifyData(
                data.Array,
                data.Offset,
                data.Count,
                signature.ToArray(),
                this.hashAlgorithmName
            )
        }

        func Dispose() {
            // Do not dispose the key pair - this class does not own it.

        }
    }

    shared {
        const ECDsaSha2Nistp256 string = "ecdsa-sha2-nistp256"
        const ECDsaSha2Nistp384 string = "ecdsa-sha2-nistp384"
        const ECDsaSha2Nistp521 string = "ecdsa-sha2-nistp521"

        private func ConvertHashAlgorithmName(hashAlgorithmName string) HashAlgorithmName {
            return switch hashAlgorithmName {
                case HmacAlgorithm.Sha256: HashAlgorithmName.SHA256
                case HmacAlgorithm.Sha384: HashAlgorithmName.SHA384
                case HmacAlgorithm.Sha512: HashAlgorithmName.SHA512
                default: throw ArgumentException(
                    "Invalid or unsupported ECDSA hash algorithm: " + hashAlgorithmName,
                    "hashAlgorithmName"
                )
            }
        }

        private func GetSignatureLength(keySizeInBits int32) int32 {
            // The signature is double the key size, but formatted as 2 bigints.
            // To each bigint add 4 for the length and 1 for a leading zero.
            let keySizeInBytes = (keySizeInBits + 7) / 8
            return (4 + 1 + keySizeInBytes) * 2
        }
    }
}
