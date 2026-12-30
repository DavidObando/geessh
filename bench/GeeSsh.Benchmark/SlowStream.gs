package GeeSsh.Benchmark

import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Threading
import System.Threading.Tasks

/// Simulates additional network latency by inserting async delays in stream writes (not reads).
internal class SlowStream : Stream {
    private var writeQueue Queue[[]uint8] = Queue[[]uint8]()
    private var writeCount int32 = 0

    init(baseStream Stream, addedLatency TimeSpan) {
        BaseStream = baseStream ?? throw ArgumentNullException("baseStream")
        AddedLatency = addedLatency
    }

    prop BaseStream Stream {
        get;
    }

    prop AddedLatency TimeSpan {
        get;
    }

    override prop CanRead bool -> BaseStream.CanRead
    override prop CanSeek bool -> BaseStream.CanSeek
    override prop CanWrite bool -> BaseStream.CanWrite
    override prop Length int64 -> BaseStream.Length

    override prop Position int64 {
        get -> BaseStream.Position
        set -> this.BaseStream.Position = value
    }

    override func Read(buffer []uint8, offset int32, count int32) int32 {
        throw NotSupportedException("Synchronous stream methods are not supported.")
    }

    override func Seek(offset int64, origin SeekOrigin) int64 -> BaseStream.Seek(offset, origin)

    override func SetLength(value int64) -> BaseStream.SetLength(value)

    override func Write(buffer []uint8, offset int32, count int32) {
        throw NotSupportedException("Synchronous stream methods are not supported.")
    }

    override func Flush() {
        throw NotSupportedException("Synchronous stream methods are not supported.")
    }

    override func ReadAsync(buffer []uint8, offset int32, count int32, cancellationToken CancellationToken) Task[
        int32
    ] {
        return BaseStream.ReadAsync(buffer, offset, count, cancellationToken)
    }

    override func WriteAsync(buffer []uint8, offset int32, count int32, cancellationToken CancellationToken) Task {
        let segment = [count]uint8
        Array.Copy(buffer, offset, segment, 0, count)
        lock this.writeQueue {
            this.writeQueue.Enqueue(segment)
            this.writeCount++
        }
        return Task.CompletedTask
    }

    override func FlushAsync(cancellationToken CancellationToken) Task {
        var count int32
        lock this.writeQueue {
            // Only flush the number of writes since the last flush.
            // This ensures all writes get exactly the specified delay.
            count = this.writeCount
            this.writeCount = 0
        }
        if count == 0 {
            return Task.CompletedTask
        }
        let stopwatch = Stopwatch()
        stopwatch.Start()
        Task.Run(
            async () -> {
                // Spinning like this is horribly inefficient, but for benchmarking purposes it enables
                // a much more precise latency simulation compared to something like Task.Delay(ms).
                while float64(stopwatch.ElapsedMilliseconds) < AddedLatency.TotalMilliseconds {
                    await Task.Yield()
                }
                // Lock while dequeuing+writing to ensure blocks are written to the base stream in order.
                lock this.writeQueue {
                    while count-- > 0 && this.writeQueue.Count > 0 {
                        let buffer = this.writeQueue.Dequeue()
                        BaseStream.Write(buffer, 0, buffer.Length)
                    }
                }
            }
        )
        return Task.CompletedTask
    }
}
