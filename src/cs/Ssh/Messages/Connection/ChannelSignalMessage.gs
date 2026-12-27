// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System
import System.Text

open class ChannelSignalMessage : ChannelRequestMessage {
    private var signal string?
    private var errorMessage string?
    private var status uint32?

    prop Signal string? {
        get -> this.signal
        set {
            this.RequestType = ChannelRequestTypes.Signal
            this.signal = value
        }
    }

    prop ExitSignal string? {
        get -> this.signal
        set {
            this.RequestType = ChannelRequestTypes.ExitSignal
            this.signal = value
        }
    }

    prop ErrorMessage string? {
        get -> this.errorMessage
        set {
            if RequestType != ChannelRequestTypes.ExitSignal {
                throw ArgumentException(
                    "Error message property is only valid for ${ChannelRequestTypes.ExitSignal} messages."
                )
            }
            this.errorMessage = value
        }
    }

    prop ExitStatus uint32? {
        get -> this.status
        set {
            this.RequestType = ChannelRequestTypes.ExitStatus
            this.status = value
        }
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        if string.IsNullOrEmpty(RequestType) {
            throw InvalidOperationException("Signal message request type not set.")
        }
        WantReply = false
        base.OnWrite(&writer)
        switch RequestType {
            case ChannelRequestTypes.ExitStatus {
                if ExitStatus == nil {
                    throw InvalidOperationException("Exit status not set.")
                }
                writer.Write(ExitStatus!!)
            }
            case ChannelRequestTypes.Signal {
                if string.IsNullOrEmpty(Signal) {
                    throw InvalidOperationException("Exit status not set.")
                }
                writer.Write(Signal!!, Encoding.ASCII)
            }
            case ChannelRequestTypes.ExitSignal {
                if string.IsNullOrEmpty(ExitSignal) {
                    throw InvalidOperationException("Exit status not set.")
                }
                writer.Write(ExitSignal!!, Encoding.ASCII)
                writer.Write(false) // Core dumped
                writer.Write(ErrorMessage ?? string.Empty, Encoding.UTF8)
                writer.Write(string.Empty, Encoding.ASCII) // Language tag

            }
            default {
                throw ArgumentException("Unknown signal message request type: $RequestType")
            }
        }
    }

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        switch RequestType {
            case ChannelRequestTypes.ExitStatus {
                ExitStatus = reader.ReadUInt32()
            }
            case ChannelRequestTypes.Signal {
                Signal = reader.ReadString(Encoding.ASCII)
            }
            case ChannelRequestTypes.ExitSignal {
                ExitSignal = reader.ReadString(Encoding.ASCII)
                reader.ReadBoolean() // Core dumped
                ErrorMessage = reader.ReadString(Encoding.UTF8)
                reader.ReadString(Encoding.ASCII) // Language tag

            }
            default { }
        }
    }
}
