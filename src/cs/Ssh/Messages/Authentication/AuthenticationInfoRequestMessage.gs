// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Collections.Generic
import System.Text

@SshMessage("SSH_MSG_USERAUTH_INFO_REQUEST", uint8(60))
open class AuthenticationInfoRequestMessage : AuthenticationMessage {
    open override prop MessageType uint8 -> MessageNumber

    prop Name string {
        get;
        private set;
    }

    prop Instruction string?
    prop Language string?

    prop Prompts IList[(Prompt string, Echo bool)] {
        get;
        private set;
    }

    convenience init() {
        init(string.Empty)
    }

    init(name string) {
        Name = name
        Prompts = List[(string, bool)]()
    }

    func AddPrompt(prompt string, echo bool) {
        Prompts.Add((prompt, echo))
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        writer.Write(Name ?? string.Empty, Encoding.UTF8)
        writer.Write(Instruction ?? string.Empty, Encoding.UTF8)
        writer.Write(Language ?? string.Empty, Encoding.ASCII)
        writer.Write(uint32(Prompts.Count))
        for (prompt, _) in Prompts {
            writer.Write(prompt ?? string.Empty, Encoding.UTF8)
        }
        for (_, echo) in Prompts {
            writer.Write(echo)
        }
    }

    protected open override func OnRead(ref reader SshDataReader) {
        Name = reader.ReadString(Encoding.UTF8)
        Instruction = reader.ReadString(Encoding.UTF8)
        Language = reader.ReadString(Encoding.ASCII)
        Prompts.Clear()
        let promptsCount = int32(reader.ReadUInt32())
        let promptStrings = [promptsCount]string
        for var i = 0; i < promptsCount; i++ {
            promptStrings[i] = reader.ReadString(Encoding.UTF8)
        }
        for var i = 0; i < promptsCount; i++ {
            let echo = reader.ReadBoolean()
            Prompts.Add((promptStrings[i], echo))
        }
    }

    open override func ToString() string {
        return "${base.ToString()} \"$Name\""
    }

    shared {
        const MessageNumber uint8 = uint8(60)
    }
}
