// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Metrics

import System.Diagnostics
import System.Threading

/// Collects cumulative measurements about a channel.
@DebuggerDisplay("{ToString(),nq}")
class ChannelMetrics {
    private var bytesSent int64
    private var bytesReceived int64

    internal init() { }

    /// Gets the total cumulative number of bytes sent for the duration of the channel,
    /// not including message framing, padding, and MAC bytes.
    prop BytesSent int64 -> this.bytesSent

    /// Gets the total cumulative number of bytes received for the duration of the channel,
    /// not including message framing, padding, and MAC bytes.
    prop BytesReceived int64 -> this.bytesReceived

    internal func AddBytesSent(count int64) {
        Interlocked.Add(&this.bytesSent, count)
    }

    internal func AddBytesReceived(count int64) {
        Interlocked.Add(&this.bytesReceived, count)
    }

    override func ToString() string {
        return "Bytes S/R: $BytesSent / $BytesReceived; "
    }
}
