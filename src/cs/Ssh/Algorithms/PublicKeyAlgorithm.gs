// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

abstract class PublicKeyAlgorithm : SshAlgorithm {
    protected init(name string, keyAlgorithmName string, hashAlgorithmName string) : base(name) {
        this.KeyAlgorithmName = keyAlgorithmName
        this.HashAlgorithmName = hashAlgorithmName
    }

    prop KeyAlgorithmName string

    prop HashAlgorithmName string {
        get;
    }

    open func CreateKeyPair() IKeyPair;

    open func GenerateKeyPair(keySizeInBits int32? = nil) IKeyPair;

    open func CreateSigner(keyPair IKeyPair) ISigner;

    open func CreateVerifier(keyPair IKeyPair) IVerifier;

    func ReadSignatureData(signatureData Microsoft.DevTunnels.Ssh.Buffer) Microsoft.DevTunnels.Ssh.Buffer {
        var reader = SshDataReader(signatureData)
        let algorithmName = reader.ReadString(Encoding.ASCII)
        if algorithmName != Name {
            throw ArgumentException("Mismatched public key algorithm: " + "got '$algorithmName', expected '$Name'.")
        }
        let signature = reader.ReadBinary()
        return signature
    }

    open func CreateSignatureData(signature Microsoft.DevTunnels.Ssh.Buffer) Microsoft.DevTunnels.Ssh.Buffer {
        var writer = SshDataWriter{}
        writer.Write(Name, Encoding.ASCII)
        writer.WriteBinary(signature)
        return writer.ToBuffer()
    }
}
