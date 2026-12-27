// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Metrics

import Microsoft.DevTunnels.Ssh
import System
import System.Collections
import System.Collections.Concurrent
import System.Collections.Generic
import System.Linq
import System.Threading
import System.Threading.Tasks

/// Collects session metrics over time, producing an outline of the timing, speed,
/// and quantity of bytes sent/received during the session.
/// @remarks Metrics are recorded across a number of equal time intervals. As the session time
/// increases, intervals are expanded to keep the number of intervals under the configured
/// maximum. Each expansion doubles the length of all intervals, while combining the metrics
/// within each pair of combined intervals. Therefore, a longer session has longer intervals
/// and less-granular metrics. In this way, the memory usage (and serialized size) of the
/// session contour remains roughly constant regardless of the length of the session.
///
/// Metrics exposed via the collection properties on this class may be momentarily
/// inconsistent (but will not throw exceptions) if continued session operation causes
/// intervals to be expanded while the data is being read concurrently. To avoid any
/// inconsistency, hold a lock on the (cref:SessionContour) instance while reading
/// data. (Or wait until the session ends.)
///
/// A session contour can be exported in a compact form suitable for logging or telemetry.
/// Use the code in `SessionContour.kql` to chart a session contour in Azure Data Explorer.
class SessionContour : IDisposable {
    /// Current size of the metrics interval, in milliseconds.
    private var interval int64 = InitialInterval

    // Each of these arrays holds one metric per interval.
    private let bytesSent[]int64

    private let bytesReceived[]int64
    private let latencyMin[]float32
    private let latencyMax[]float32
    private let latencySum[]float64
    private let latencyCount[]int64

    /// Queue of contour updates to be processed in a background task.
    private let updateQueue ConcurrentQueue[ContourUpdate] = ConcurrentQueue[ContourUpdate]()

    /// Notifies when updates are available on the queue.
    private let updateSemaphore SemaphoreSlim = SemaphoreSlim(0)

    private var disposed bool

    /// Creates a new instance of the (cref:SessionContour) class.
    /// @param maxIntervals Maximum number of metric intervals to record,
    /// defaults to 256. Must be a power of two.
    init(maxIntervals int32 = 256) {
        if maxIntervals < 2 || (maxIntervals & (maxIntervals - 1)) != 0 {
            throw ArgumentOutOfRangeException("maxIntervals", "Contour intervals must be a power of two.")
        }
        MaxIntervals = maxIntervals
        this.bytesSent = [maxIntervals]int64
        this.bytesReceived = [maxIntervals]int64
        this.latencyMin = [maxIntervals]float32
        this.latencyMax = [maxIntervals]float32
        this.latencySum = [maxIntervals]float64
        this.latencyCount = [maxIntervals]int64
        BytesSent = ContourList[int64](() -> IntervalCount, (i int32) -> this.bytesSent[i])
        BytesReceived = ContourList[int64](() -> IntervalCount, (i int32) -> this.bytesReceived[i])
        LatencyMinMs = ContourList[float32](() -> IntervalCount, (i int32) -> this.latencyMin[i])
        LatencyMaxMs = ContourList[float32](() -> IntervalCount, (i int32) -> this.latencyMax[i])
        LatencyAverageMs = ContourList[float32](
            () -> IntervalCount,
            (i int32) -> {
                let count = this.latencyCount[i]
                return float32(
                    (
                        if count == int64(0) {
                            float64(0.0)
                        } else {
                            this.latencySum[i] / float64(count)
                        }
                    )
                )
            }
        )
    }

    /// Gets the maximum number of intervals that can be recorded in this contour. Intervals
    /// are expanded as necesary such that the entire duration of the session is always covered
    /// by fewer intervals than this limit.
    prop MaxIntervals int32 {
        get;
    }

    /// Gets the current number of contour intervals with recorded metrics. This is always
    /// less than (cref:MaxIntervals).
    prop IntervalCount int32 {
        get;
        private set;
    }

    /// Gets the current time span of each contour interval. This interval time span is
    /// doubled as necesary such that the entire duration of the session is always covered
    /// by fewer intervals than the maximum.
    prop Interval TimeSpan -> TimeSpan.FromMilliseconds(this.interval)

    /// Gets the total number of bytes sent for each interval during the session,
    /// including all channels and non-channel protocol messages, and including message
    /// framing, padding, and MAC bytes. The number of values is equal to
    /// (cref:IntervalCount).
    prop BytesSent IReadOnlyList[int64] {
        get;
    }

    /// Gets the total number of bytes received for each interval during the session,
    /// including all channels and non-channel protocol messages, and including message
    /// framing, padding, and MAC bytes. The number of values is equal to
    /// (cref:IntervalCount).
    prop BytesReceived IReadOnlyList[int64] {
        get;
    }

    /// Gets the minimum recorded round-trip connection latency between client and server for
    /// each interval during the session. The number of values is equal to
    /// (cref:IntervalCount).
    prop LatencyMinMs IReadOnlyList[float32] {
        get;
    }

    /// Gets the maximum recorded round-trip connection latency between client and server for
    /// each interval during the session. The number of values is equal to
    /// (cref:IntervalCount).
    prop LatencyMaxMs IReadOnlyList[float32] {
        get;
    }

    /// Gets the average recorded round-trip connection latency between client and server for
    /// each interval during the session. The number of values is equal to
    /// (cref:IntervalCount).
    prop LatencyAverageMs IReadOnlyList[float32] {
        get;
    }

    private func OnMessageSent(sender object?, e(Time int64, Size int32)) {
        this.updateQueue.Enqueue(ContourUpdate{Time: e.Time, BytesSent: e.Size})
        this.updateSemaphore.TryRelease()
    }

    private func OnMessageReceived(sender object?, e(Time int64, Size int32)) {
        this.updateQueue.Enqueue(ContourUpdate{Time: e.Time, BytesReceived: e.Size})
        this.updateSemaphore.TryRelease()
    }

    private func OnLatencyUpdated(sender object?, e(Time int64, Latency float32)) {
        this.updateQueue.Enqueue(ContourUpdate{Time: e.Time, Latency: e.Latency})
        this.updateSemaphore.TryRelease()
    }

    private func OnSessionClosed(sender object?, e EventArgs) {
        // Releasing the semaphore without enqueuing an update will cause the update loop to end.
        this.updateSemaphore.TryRelease()
    }

    /// Starts collecting session metrics, and processes the metrics in a backgroud loop until
    /// cancelled or until the session is closed or the (cref:SessionContour) instance
    /// is disposed.
    async func CollectMetricsAsync(
        sessionMetrics SessionMetrics?,
        cancellation CancellationToken = default(CancellationToken)
    ) {
        if sessionMetrics == nil {
            throw ArgumentNullException("sessionMetrics")
        }
        if this.disposed {
            throw ObjectDisposedException("SessionContour")
        }
        sessionMetrics.MessageSent += OnMessageSent
        sessionMetrics.MessageReceived += OnMessageReceived
        sessionMetrics.LatencyUpdated += OnLatencyUpdated
        sessionMetrics.SessionClosed += OnSessionClosed
        try {
            while !cancellation.IsCancellationRequested {
                await this.updateSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
                if this.disposed {
                    break
                }
                if !this.updateQueue.TryDequeue(out var update) {
                    // The semaphore was released without enqueueing an update item.
                    break
                }
                let intervalIndex = UpdateInterval(update.Time)
                this.bytesSent[intervalIndex] += int64(update.BytesSent)
                this.bytesReceived[intervalIndex] += int64(update.BytesReceived)
                let latency = update.Latency
                if latency != float32(0.0f) {
                    if (this.latencyMin[intervalIndex] == float32(0.0f) || latency < this.latencyMin[intervalIndex]) {
                        this.latencyMin[intervalIndex] = latency
                    }
                    if (latency > this.latencyMax[intervalIndex]) {
                        this.latencyMax[intervalIndex] = latency
                    }
                    this.latencySum[intervalIndex] += float64(latency)
                    this.latencyCount[intervalIndex]++
                }
            }
        } finally {
            sessionMetrics.MessageSent -= OnMessageSent
            sessionMetrics.MessageReceived -= OnMessageReceived
            sessionMetrics.LatencyUpdated -= OnLatencyUpdated
            sessionMetrics.SessionClosed -= OnSessionClosed
        }
    }

    private func UpdateInterval(time int64) int32 {
        var intervalIndex = int32((time / this.interval))
        if intervalIndex >= IntervalCount {
            // Expand as needed to accomodate the current time interval.
            while intervalIndex >= MaxIntervals {
                // Hold a lock on the instance while expanding intervals so that data consumers
                // can also lock if they need to get consistent data.
                lock this {
                    ExpandIntervals()
                }
                intervalIndex = int32((time / this.interval))
            }
            IntervalCount = intervalIndex + 1
        }
        return intervalIndex
    }

    private func ExpandIntervals() {
        let combineLatency(float32, float32, (float32, float32) -> float32) -> float32 = (
            a float32,
            b float32,
            f(float32, float32) -> float32
        ) -> if a == float32(0.0f) {
            b
        } else {
            (
                if b == float32(0.0f) {
                    a
                } else {
                    f(a, b)
                }
            )
        }
        let halfMaxIntervals = MaxIntervals / 2
        for var i = 0; i < halfMaxIntervals; i++ {
            let iA = 2 * i
            let iB = (2 * i) + 1
            this.latencyMin[i] = combineLatency(this.latencyMin[iA], this.latencyMin[iB], Math.Min)
            this.latencyMax[i] = combineLatency(this.latencyMax[iA], this.latencyMax[iB], Math.Max)
            this.latencySum[i] = this.latencySum[iA] + this.latencySum[iB]
            this.latencyCount[i] = this.latencyCount[iA] + this.latencyCount[iB]
            this.bytesSent[i] = this.bytesSent[iA] + this.bytesSent[iB]
            this.bytesReceived[i] = this.bytesReceived[iA] + this.bytesReceived[iB]
        }
        Array.Clear(this.latencyMin, halfMaxIntervals, halfMaxIntervals)
        Array.Clear(this.latencyMax, halfMaxIntervals, halfMaxIntervals)
        Array.Clear(this.latencySum, halfMaxIntervals, halfMaxIntervals)
        Array.Clear(this.latencyCount, halfMaxIntervals, halfMaxIntervals)
        Array.Clear(this.bytesSent, halfMaxIntervals, halfMaxIntervals)
        Array.Clear(this.bytesReceived, halfMaxIntervals, halfMaxIntervals)
        this.interval *= int64(2)
    }

    func Dispose() {
        this.disposed = true
        // SemaphoreSlim.Dispose() is not thread-safe and may cause WaitAsync(CancellationToken) not being cancelled
        // when SemaphoreSlim.Dispose is invoked immediately after CancellationTokenSource.Cancel.
        // See https://github.com/dotnet/runtime/issues/59639
        // SemaphoreSlim.Dispose() only disposes it's wait handle, which is not initialized unless its AvailableWaitHandle
        // property is read, which we don't use.
        this.updateSemaphore.TryRelease()
    }

    /// Serializes the session contour into a compact form suitable for recording in
    /// logs or telemetry.
    /// @remarks This compact serialization format uses one byte per metric per interval, so there is
    /// some loss of precision, but generally not so much that it affects a visualization. A
    /// scale factor for each metric is automatically determined and included in the serialized
    /// header. The size of the serialized encoded data will be a little under 7 bytes per
    /// interval. With the default interval maximum (256), that comes out to less than 1.75 KB.
    ///
    /// Use the code in `SessionContour.kql` to decode and chart this output in
    /// Azure Data Explorer.
    func Export() string {
        // Time and value scales are in log2 form, determined based on the maximum
        // value in each series. This allows for a reasonable range of precision for each
        // value (with byte values ranging from 0-255). For example a max latency in the
        // 500ms range will get a scale factor of 1 (because ceil(log2(500/255)) = 1), so
        // each serialized value (0-255) is half the actual value (0-510).
        let getScale(float64) -> uint8 = (max float64) -> uint8(
            Math.Max(0.0, Math.Ceiling(Math.Log(max / float64(uint8.MaxValue), 2.0)))
        )
        let applyReverseScale(float64, uint8) -> uint8 = (value float64, scale uint8) -> uint8(
            Math.Round(value / Math.Pow(2.0, scale))
        )
        lock this {
            let bytes = [3 + ((2 + IntervalCount) * 5)]uint8
            const version uint8 = uint8(1)
            let timeScale = uint8(Math.Log(this.interval / InitialInterval, 2.0))
            bytes[0] = version
            bytes[1] = uint8(5) // Number of metrics per interval
            bytes[2] = timeScale
            bytes[3] = getScale(float64(LatencyMinMs.Max()))
            bytes[4] = getScale(float64(LatencyMaxMs.Max()))
            bytes[5] = getScale(float64(LatencyAverageMs.Max()))
            bytes[6] = getScale(float64(BytesSent.Max()))
            bytes[7] = getScale(float64(BytesReceived.Max()))
            bytes[8] = uint8(SessionMetric.LatencyMin)
            bytes[9] = uint8(SessionMetric.LatencyMax)
            bytes[10] = uint8(SessionMetric.LatencyAverage)
            bytes[11] = uint8(SessionMetric.BytesSent)
            bytes[12] = uint8(SessionMetric.BytesReceived)
            for var i = 0; i < IntervalCount; i++ {
                let offset = 13 + (5 * i)
                bytes[offset + 0] = applyReverseScale(float64(LatencyMinMs[i]), bytes[3])
                bytes[offset + 1] = applyReverseScale(float64(LatencyMaxMs[i]), bytes[4])
                bytes[offset + 2] = applyReverseScale(float64(LatencyAverageMs[i]), bytes[5])
                bytes[offset + 3] = applyReverseScale(float64(BytesSent[i]), bytes[6])
                bytes[offset + 4] = applyReverseScale(float64(BytesReceived[i]), bytes[7])
            }
            return Convert.ToBase64String(bytes)
        }
    }

    /// Identifies a series of values in the exported format, and enables adding new
    /// series without breaking existing deserialization code.
    private enum SessionMetric {
        None,
        LatencyMin,
        LatencyMax,
        LatencyAverage,
        BytesSent = 11,
        BytesReceived
    }

    private struct ContourUpdate {
        prop Time int64
        prop BytesSent int32
        prop BytesReceived int32
        prop Latency float32
    }

    private class ContourList[T] : IReadOnlyList[T] {
        private let getCount() -> int32
        private let getValue(int32) -> T

        init(getCount() -> int32, getValue(int32) -> T) {
            this.getCount = getCount
            this.getValue = getValue
        }

        prop this[index int32]T -> this.getValue(index)
        prop Count int32 -> this.getCount()

        func GetEnumerator() IEnumerator[T] {
            let count = this.getCount()
            for var i = 0; i < count; i++ {
                yield this.getValue(i)
            }
        }

        private func (IEnumerable) GetEnumerator() IEnumerator {
            let count = this.getCount()
            for var i = 0; i < count; i++ {
                yield this.getValue(i)
            }
        }
    }

    shared {
        private const InitialInterval int64 = 1_000

        /// Deserializes a session contour that was previously exported.
        /// @remarks Due to loss in precision, some values in the deserialized contour will not exactly match
        /// the original, but they will be close.
        func Import(contourBase64 string) SessionContour {
            let bytes = Convert.FromBase64String(contourBase64)
            if bytes.Length < 3 {
                throw FormatException("Invalid session contour string.")
            }
            let version = bytes[0]
            let metricsPerInterval = bytes[1]
            let timeScale = bytes[2]
            if version != uint8(1) {
                throw FormatException("Unsupported session contour version: $version")
            }
            let intervalCount = ((bytes.Length - 3) / int32(metricsPerInterval)) - 2
            if intervalCount < 1 || bytes.Length != (3 + (int32(metricsPerInterval) * (intervalCount + 2))) {
                throw FormatException("Incomplete session contour string.")
            }
            let maxIntervals = int32(Math.Pow(2.0, Math.Ceiling(Math.Log(intervalCount, 2.0))))
            let sessionContour = SessionContour(maxIntervals)
            sessionContour.interval = int64(Math.Pow(2.0, timeScale)) * InitialInterval
            sessionContour.IntervalCount = intervalCount
            let scales = [int32(metricsPerInterval)]int32
            for var m = 0; m < int32(metricsPerInterval); m++ {
                scales[m] = int32(Math.Pow(2.0, bytes[3 + m]))
            }
            let ids = [int32(metricsPerInterval)]SessionMetric
            for var m = 0; m < int32(metricsPerInterval); m++ {
                ids[m] = SessionMetric(bytes[3 + int32(metricsPerInterval) + m])
            }
            for var i = 0; i < intervalCount; i++ {
                let offset = 3 + ((2 + i) * int32(metricsPerInterval))
                for var m = 0; m < int32(metricsPerInterval); m++ {
                    switch ids[m] {
                        case SessionMetric.LatencyMin {
                            sessionContour.latencyMin[i] = int32(bytes[offset + m]) * scales[m]
                        }
                        case SessionMetric.LatencyMax {
                            sessionContour.latencyMax[i] = int32(bytes[offset + m]) * scales[m]
                        }
                        case SessionMetric.LatencyAverage {
                            sessionContour.latencySum[i] = int32(bytes[offset + m]) * scales[m]
                            sessionContour.latencyCount[i] = if bytes[offset + m] == uint8(0) {
                                0
                            } else {
                                1
                            }
                        }
                        case SessionMetric.BytesSent {
                            sessionContour.bytesSent[i] = int64(bytes[offset + m]) * int64(scales[m])
                        }
                        case SessionMetric.BytesReceived {
                            sessionContour.bytesReceived[i] = int64(bytes[offset + m]) * int64(scales[m])
                        }
                        default { }
                    }
                }
            }
            return sessionContour
        }
    }
}
