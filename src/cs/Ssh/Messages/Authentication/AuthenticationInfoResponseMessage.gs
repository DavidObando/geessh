// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Collections.Generic
import System.Text

@SshMessage("SSH_MSG_USERAUTH_INFO_RESPONSE", uint8(61))
open class AuthenticationInfoResponseMessage : AuthenticationMessage {
    prop Responses IList[string] {
        get;
        private set;
    }

    open override prop MessageType uint8 -> MessageNumber

    init() {
        Responses = List[string]()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        writer.Write(uint32(Responses.Count))
        for response in Responses {
            writer.Write(response ?? string.Empty, Encoding.UTF8)
        }
    }

    protected open override func OnRead(ref reader SshDataReader) {
        Responses.Clear()
        let responseCount = int32(reader.ReadUInt32())
        for var i = 0; i < responseCount; i++ {
            Responses.Add(reader.ReadString(Encoding.UTF8))
        }
    }

    shared {
        internal const MessageNumber uint8 = uint8(61)
    }
}
