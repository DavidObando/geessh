// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Collections.Generic
import System.Linq
import System.Text

@SshMessage("SSH_MSG_EXT_INFO", uint8(7))
open class ExtensionInfoMessage : SshMessage {
    open override prop MessageType uint8 -> MessageNumber
    prop ExtensionInfo IDictionary[string, string]?

    protected open override func OnRead(ref reader SshDataReader) {
        let count = reader.ReadUInt32()
        ExtensionInfo = Dictionary[string, string]()
        for var i uint32 = uint32(0); i < count; i++ {
            let key = reader.ReadString(Encoding.ASCII)
            let value = reader.ReadString(Encoding.UTF8)
            ExtensionInfo!![key] = value
        }
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        if ExtensionInfo == nil {
            throw InvalidOperationException("Extension info not set.")
        }
        writer.Write(uint32(ExtensionInfo!!.Count))
        for item in ExtensionInfo!! {
            writer.Write(item.Key, Encoding.ASCII)
            writer.Write(item.Value, Encoding.UTF8)
        }
    }

    open override func ToString() string {
        if ExtensionInfo == nil {
            return base.ToString()
        }
        return base.ToString() + '(' + string.Join(
            "; ",
            ExtensionInfo!!.Select(
                (e KeyValuePair[string, string]) -> e.Key +
                    (
                    if e.Value.Length > 0 {
                        '=' + e.Value
                    } else {
                        string.Empty
                    }
                )
            )
        ) +
            ')'
    }

    shared {
        // https://tools.ietf.org/html/draft-ietf-curdle-ssh-ext-info-15
        const ServerIndicator string = "ext-info-c"

        const ClientIndicator string = "ext-info-c"
        internal const MessageNumber uint8 = uint8(7)
    }
}
