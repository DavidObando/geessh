// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

@SshMessage("SSH_MSG_USERAUTH_PK_OK", uint8(60))
open class PublicKeyOkMessage : AuthenticationMessage {
    open override prop MessageType uint8 -> MessageNumber
    prop KeyAlgorithmName string?
    prop PublicKey Microsoft.DevTunnels.Ssh.Buffer

    protected open override func OnRead(ref reader SshDataReader) {
        KeyAlgorithmName = reader.ReadString(Encoding.ASCII)
        PublicKey = reader.ReadBinary()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        if KeyAlgorithmName == nil {
            throw InvalidOperationException("Key algorithm name not set.")
        }
        writer.Write(KeyAlgorithmName, Encoding.ASCII)
        writer.WriteBinary(PublicKey)
    }

    shared {
        internal const MessageNumber uint8 = uint8(60)
    }
}
