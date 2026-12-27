// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System.Text

open class PortForwardChannelOpenMessage : ChannelOpenMessage {
    private var _host string = string.Empty

    prop Host string {
        get {
            return _host
        }
        set {
            _host = value
        }
    }

    prop Port uint32
    private var _originatorIPAddress string = string.Empty

    prop OriginatorIPAddress string {
        get {
            return _originatorIPAddress
        }
        set {
            _originatorIPAddress = value
        }
    }

    prop OriginatorPort uint32

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        Host = reader.ReadString(Encoding.ASCII)
        Port = reader.ReadUInt32()
        OriginatorIPAddress = reader.ReadString(Encoding.ASCII)
        OriginatorPort = reader.ReadUInt32()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        base.OnWrite(&writer)
        writer.Write(Host ?? string.Empty, Encoding.ASCII)
        writer.Write(Port)
        writer.Write(OriginatorIPAddress ?? string.Empty, Encoding.ASCII)
        writer.Write(OriginatorPort)
    }

    open override func ToString() string -> "${GetType().Name} ChannelType: $ChannelType, SenderChannel: $SenderChannel, " +
        "Host: $Host, Port: $Port, OriginatorIPAddress: $OriginatorIPAddress, OriginatorPort: $OriginatorPort"
}
