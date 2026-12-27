// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Metrics

import Microsoft.DevTunnels.Ssh
import System
import System.Diagnostics
import System.Globalization
import System.Threading

@file: DefineSymbol("TRACE")

/// Collects current and cumulative measurements about a session.
@DebuggerDisplay("{ToString(),nq}")
class SessionMetrics {
    private var messagesSent int64
    private var messagesReceived int64
    private var bytesSent int64
    private var bytesReceived int64
    private var reconnections int32
    private var latencyCurrent int32
    private var latencyMin int32
    private var latencyMax int32
    private var latencySum int64
    private var latencyCount int64
    private let stopwatch Stopwatch

    internal init() {
        this.stopwatch = Stopwatch()
        this.stopwatch.Start()
    }

    /// Gets the total cumulative number of messages sent for the duration of the session,
    /// including all channels and non-channel protocol messages.
    prop MessagesSent int64 -> this.messagesSent

    /// Gets the total cumulative number of messages received for the duration of the session,
    /// including all channels and non-channel protocol messages.
    prop MessagesReceived int64 -> this.messagesReceived

    /// Gets the total cumulative number of bytes sent for the duration of the session,
    /// including all channels and non-channel protocol messages, and including message
    /// framing, padding, and MAC bytes.
    prop BytesSent int64 -> this.bytesSent

    /// Gets the total cumulative number of bytes received for the duration of the session,
    /// including all channels and non-channel protocol messages, and including message
    /// framing, padding, and MAC bytes.
    prop BytesReceived int64 -> this.bytesReceived

    /// Gets the number of times the session has reconnected.
    /// @remarks Reconnection requires both sides to support the
    /// (cref:SshProtocolExtensionNames.SessionReconnect) protocol extension.
    prop Reconnections int32 -> this.reconnections

    /// Gets the average measured round-trip connection latency between client and server
    /// over the duration of the session, in milliseconds.
    /// @remarks Latency measurement requires both sides to support the
    /// (cref:SshProtocolExtensionNames.SessionLatency) protocol extension.
    /// If not supported, this value will be 0.
    prop LatencyAverageMs float32 -> if this.latencyCount == int64(0) {
        float32(0.0f)
    } else {
        float32(this.latencySum / this.latencyCount) / MicrosecondsPerMillisecond
    }

    /// Gets the minimum measured round-trip connection latency between client and server
    /// over the duration of the session, in milliseconds.
    /// @remarks Latency measurement requires both sides to support the
    /// (cref:SshProtocolExtensionNames.SessionLatency) protocol extension.
    /// If not supported, this value will be 0.
    prop LatencyMinMs float32 -> float32(this.latencyMin) / MicrosecondsPerMillisecond

    /// Gets the maximum measured round-trip connection latency between client and server
    /// over the duration of the session, in milliseconds.
    /// @remarks Latency measurement requires both sides to support the
    /// (cref:SshProtocolExtensionNames.SessionLatency) protocol extension.
    /// If not supported, this value will be 0.
    prop LatencyMaxMs float32 -> float32(this.latencyMax) / MicrosecondsPerMillisecond

    /// Gets the most recent measurement of round-trip connection latency between client and
    /// server, in milliseconds.
    /// @remarks Latency measurement requires both sides to support the
    /// (cref:SshProtocolExtensionNames.SessionLatency) protocol extension.
    /// If not supported or the session is not currently connected, this value will be 0.
    prop LatencyCurrentMs float32 -> float32(this.latencyCurrent) / MicrosecondsPerMillisecond

    /// Event raised when a message is sent. The tuple is the session time in milliseconds
    /// and the size of the message in bytes.
    event MessageSent EventHandler[(int64, int32)]

    /// Event raised when a message is sent. The tuple is the session time in milliseconds
    /// and the size of the message in bytes.
    event MessageReceived EventHandler[(int64, int32)]

    /// Event raised when latency is measured. The tuple is the session time in milliseconds
    /// and the round-trip latency in milliseconds.
    event LatencyUpdated EventHandler[(int64, float32)]

    /// Event raised when the session is closed, after which no further metrics will be reported.
    event SessionClosed EventHandler

    /// Gets the elapsed session time in microseconds, used for measuring latency and
    /// recording metrics over time.
    internal prop Time int64 -> this.stopwatch.ElapsedTicks * int64(1_000_000) / Stopwatch.Frequency

    internal func AddMessageSent(size int32) {
        Interlocked.Increment(&this.messagesSent)
        Interlocked.Add(&this.bytesSent, size)
        MessageSent?(this, (this.stopwatch.ElapsedTicks / int64(10_000), size))
    }

    internal func AddMessageReceived(size int32) {
        Interlocked.Increment(&this.messagesReceived)
        Interlocked.Add(&this.bytesReceived, size)
        MessageReceived?(this, (this.stopwatch.ElapsedTicks / int64(10_000), size))
    }

    internal func AddReconnection() {
        Interlocked.Increment(&this.reconnections)
    }

    internal func UpdateLatency(latencyMicroseconds int32, trace TraceSource? = nil) {
        if latencyMicroseconds < 0 {
            if trace != nil {
                trace.TraceEvent(
                    TraceEventType.Warning,
                    SshTraceEventIds.MetricsError,
                    "Measured latency was negative: $latencyMicroseconds us"
                )
            }
            return
        }
        this.latencyCurrent = latencyMicroseconds
        if latencyMicroseconds == 0 {
            // Disconnected.
            return
        }
        var currentMin = this.latencyMin
        while currentMin == 0 || latencyMicroseconds < currentMin {
            Interlocked.CompareExchange(&this.latencyMin, latencyMicroseconds, currentMin)
            currentMin = this.latencyMin
        }
        var currentMax = this.latencyMax
        while latencyMicroseconds > currentMax {
            Interlocked.CompareExchange(&this.latencyMax, latencyMicroseconds, currentMax)
            currentMax = this.latencyMax
        }
        // Enable computing the average.
        Interlocked.Add(&this.latencySum, latencyMicroseconds)
        Interlocked.Increment(&this.latencyCount)
        let latencyMilliseconds = float32(latencyMicroseconds) / MicrosecondsPerMillisecond
        LatencyUpdated?(this, (this.stopwatch.ElapsedTicks / int64(10_000), latencyMilliseconds))
    }

    internal func Close() {
        this.latencyCurrent = 0
        SessionClosed?(this, EventArgs.Empty)
    }

    override func ToString() string {
        var s = "Messages S/R: $MessagesSent / $MessagesReceived; " +
            "Bytes S/R: $BytesSent / $BytesReceived; " +
            "Reconnections: $Reconnections; "
        // Show extra precision for a low-latency connection.
        let format = (
            if this.latencyMin >= 10000 {
                "F0"
            } else {
                (
                    if this.latencyMin >= 1000 {
                        "F1"
                    } else {
                        "F2"
                    }
                )
            }
        )
        if this.latencyMax > 0 {
            s += string.Format(
                CultureInfo.InvariantCulture,
                "Latency Min-Avg-Max: {0:$format} - {1:$format} - {1:$format} ms; ",
                float32(this.latencyMin) / MicrosecondsPerMillisecond,
                float32((this.latencySum / this.latencyCount)) / MicrosecondsPerMillisecond,
                float32(this.latencyMax) / MicrosecondsPerMillisecond
            )
        }
        if this.latencyCurrent > 0 {
            s += string.Format(
                CultureInfo.InvariantCulture,
                "Current Latency: {0:$format} ms; ",
                float32(this.latencyCurrent) / MicrosecondsPerMillisecond
            )
        }
        return s
    }

    shared {
        // Latency is measured in microseconds, but reported in milliseconds.
        private const MicrosecondsPerMillisecond float32 = 1000.0f
    }
}
