// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

open class PublicKeyRequestMessage : AuthenticationRequestMessage {
    prop KeyAlgorithmName string? {
        get;
        private set;
    }

    prop PublicKey Microsoft.DevTunnels.Ssh.Buffer {
        get;
        private set;
    }

    prop ClientHostname string? {
        get;
        private set;
    }

    prop ClientUsername string? {
        get;
        private set;
    }

    prop Signature Microsoft.DevTunnels.Ssh.Buffer
    prop HasSignature bool -> Signature.Count > 0

    prop PayloadWithoutSignature Microsoft.DevTunnels.Ssh.Buffer {
        get;
        private set;
    }

    init() { }

    init(
        serviceName string,
        username string,
        algorithm PublicKeyAlgorithm?,
        key IKeyPair?,
        signature Microsoft.DevTunnels.Ssh.Buffer = default(Microsoft.DevTunnels.Ssh.Buffer),
        clientHostname string? = nil,
        clientUsername string? = nil
    ) : base(
        serviceName,
        if clientHostname != nil {
            AuthenticationMethods.HostBased
        } else {
            AuthenticationMethods.PublicKey
        },
        username
    ) {
        if algorithm == nil {
            throw ArgumentNullException("algorithm")
        }
        if key == nil {
            throw ArgumentNullException("key")
        }
        KeyAlgorithmName = algorithm.Name
        PublicKey = key.GetPublicKeyBytes(algorithm.Name)
        Signature = signature
        ClientHostname = clientHostname
        ClientUsername = clientUsername
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        if KeyAlgorithmName == nil {
            throw InvalidOperationException("Key algorithm name not set.")
        }
        base.OnWrite(&writer)
        if MethodName == AuthenticationMethods.HostBased {
            writer.Write(KeyAlgorithmName, Encoding.ASCII)
            writer.WriteBinary(PublicKey)
            writer.Write(ClientHostname!!, Encoding.ASCII)
            writer.Write(ClientUsername ?? string.Empty, Encoding.UTF8)
            if !HasSignature {
                throw InvalidOperationException("A signature is required for a host-based authentication request.")
            }
            writer.WriteBinary(Signature)
        } else {
            writer.Write(HasSignature)
            writer.Write(KeyAlgorithmName, Encoding.ASCII)
            writer.WriteBinary(PublicKey)
            if HasSignature {
                writer.WriteBinary(Signature)
            }
        }
    }

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        if MethodName != AuthenticationMethods.PublicKey {
            // Host-based authentication requests are intentionally rejected here. The
            // host-based branch below is therefore currently unreachable, but it is kept
            // correct so that relaxing this check cannot silently break the signature
            // verification performed by AuthenticationService.
            throw ArgumentException("Method name $MethodName is not valid.")
        }
        if MethodName == AuthenticationMethods.HostBased {
            KeyAlgorithmName = reader.ReadString(Encoding.ASCII)
            PublicKey = reader.ReadBinary()
            ClientHostname = reader.ReadString(Encoding.ASCII)
            ClientUsername = reader.ReadString(Encoding.UTF8)
            Signature = reader.ReadBinary()
            PayloadWithoutSignature = RawBytes.Slice(0, reader.Position - Signature.Count - 4)
        } else {
            let hasSignature = reader.ReadBoolean()
            KeyAlgorithmName = reader.ReadString(Encoding.ASCII)
            PublicKey = reader.ReadBinary()
            if hasSignature {
                Signature = reader.ReadBinary()
                PayloadWithoutSignature = RawBytes.Slice(0, reader.Position - Signature.Count - 4)
            } else {
                Signature = Microsoft.DevTunnels.Ssh.Buffer.Empty
            }
        }
    }

    open override func ToString() string {
        return base.ToString() + "(KeyAlgorithmName: $KeyAlgorithmName, HasSignature: $HasSignature)"
    }
}
