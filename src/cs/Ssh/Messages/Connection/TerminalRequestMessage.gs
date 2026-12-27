// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Collections.Generic
import System.Text

open class TerminalRequestMessage : ChannelRequestMessage {
    enum TerminalOpcode {
        TTY_OP_END,
        VINTR,
        VQUIT,
        VERASE,
        VKILL,
        VEOF,
        VEOL,
        VEOL2,
        VSTART,
        VSTOP,
        VSUSP,
        VDSUSP,
        VREPRINT,
        VWERASE,
        VLNEXT,
        VFLUSH,
        VSWTCH,
        VSTATUS,
        VDISCARD,
        IGNPAR = 30,
        PARMRK,
        INPCK,
        ISTRIP,
        INLCR,
        IGNCR,
        ICRNL,
        IUCLC,
        IXON,
        IXANY,
        IXOFF,
        IMAXBEL,
        ISIG = 50,
        ICANON,
        XCASE,
        ECHO,
        ECHOE,
        ECHOK,
        ECHONL,
        NOFLSH,
        TOSTOP,
        IEXTEN,
        ECHOCTL,
        ECHOKE,
        PENDIN,
        OPOST = 70,
        OLCUC,
        ONLCR,
        OCRNL,
        ONOCR,
        ONLRET,
        CS7 = 90,
        CS8,
        PARENB,
        PARODD,
        TTY_OP_ISPEED = 128,
        TTY_OP_OSPEED
    }

    struct TerminalMode : IEquatable[TerminalMode] {
        prop Opcode TerminalOpcode
        prop Argument uint32

        func Equals(other TerminalMode) bool {
            return Opcode == other.Opcode && Argument == other.Argument
        }

        override func Equals(obj object?) bool {
            return obj is TerminalMode otherTerminalMode && Equals(otherTerminalMode)
        }

        override func GetHashCode() int32 {
            return HashCode.Combine(Opcode, Argument)
        }
    }

    prop Term string?
    prop Rows uint32
    prop Columns uint32
    prop PixelWidth uint32
    prop PixelHeight uint32

    prop TerminalModes IList[TerminalMode] {
        get;
        private set;
    }

    init() {
        RequestType = ChannelRequestTypes.Terminal
        TerminalModes = List[TerminalMode]()
    }

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        Term = reader.ReadString(Encoding.ASCII)
        Columns = reader.ReadUInt32()
        Rows = reader.ReadUInt32()
        PixelWidth = reader.ReadUInt32()
        PixelHeight = reader.ReadUInt32()
        // TODO: Fix terminal modes parsing.
        //
        // TerminalModes.Clear();
        // using (SshDataWorker modesReader = new SshDataWorker(reader.ReadBinary()))
        // {
        // while (modesReader.DataAvailable > 0)
        // {
        // TerminalOpcode opcode = (TerminalOpcode)reader.ReadByte();
        // if (opcode == TerminalOpcode.TTY_OP_END)
        // {
        // break;
        // }
        //
        // TerminalModes.Add(new TerminalMode
        // {
        // Opcode = opcode,
        // Argument = reader.ReadUInt32(),
        // });
        // }
        // }
        //

    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.Write(Term ?? string.Empty, Encoding.ASCII)
        writer.Write(Columns)
        writer.Write(Rows)
        writer.Write(PixelWidth)
        writer.Write(PixelHeight)
        var modesWriter = SshDataWriter{}
        for terminalMode in TerminalModes {
            modesWriter.Write(uint8(terminalMode.Opcode))
            modesWriter.Write(terminalMode.Argument)
        }
        modesWriter.Write(uint8(TerminalOpcode.TTY_OP_END))
        writer.WriteBinary(modesWriter.ToBuffer())
    }

    open override func ToString() string {
        return "${base.ToString()}(Term: $Term)"
    }
}

func (left TerminalMode) operator == (right TerminalMode) bool {
    var left = left
    return left.Equals(right)
}

func (left TerminalMode) operator != (right TerminalMode) bool {
    return !(left == right)
}
