// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh.IO
import System

/// Extension request used with (cref:SshProtocolExtensionNames.OpenChannelRequest)
/// that enables sending a channel request (as a session request) before the recipient
/// channel ID is known.
open class SessionChannelRequestMessage : SessionRequestMessage {
    prop SenderChannelId uint32
    prop Request ChannelRequestMessage?

    protected open override func OnRead(ref reader SshDataReader) {
        base.OnRead(&reader)
        SenderChannelId = reader.ReadUInt32()
        let request = ChannelRequestMessage()
        request.Read(&reader)
        Request = request
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        if Request == nil {
            throw InvalidOperationException("Request message not set.")
        }
        base.OnWrite(&writer)
        writer.Write(SenderChannelId)
        Request!!.Write(&writer)
    }

    open override func ToString() string {
        return Request?.ToString() ?? base.ToString()
    }
}
