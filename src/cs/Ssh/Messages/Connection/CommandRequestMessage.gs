// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

open class CommandRequestMessage : ChannelRequestMessage {
    prop Command string?

    init() {
        RequestType = ChannelRequestTypes.Command
    }

    convenience init(command string) {
        init()
        Command = command
    }

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        Command = reader.ReadString(Encoding.UTF8)
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        if Command == nil {
            throw InvalidOperationException("Command not set.")
        }
        base.OnWrite(&writer)
        writer.Write(Command, Encoding.UTF8)
    }
}
