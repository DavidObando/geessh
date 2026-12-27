package Microsoft.DevTunnels.Ssh.Test

import System
import System.IO
import System.Threading
import System.Threading.Tasks

/// Wraps a stream with mock latency and disconnection behaviors for testing purposes.
internal open class MockNetworkStream : Stream {
    private var dropSendBytesCount int32?
    private var disconnectException Exception
    private let disposedCompletionSource TaskCompletionSource[int32] = TaskCompletionSource[int32](
        TaskCreationOptions.RunContinuationsAsynchronously
    )

    init(underlyingStream Stream) {
        UnderlyingStream = underlyingStream
    }

    prop UnderlyingStream Stream {
        get;
    }

    private var _disposeUnderlyingStream bool = true

    prop DisposeUnderlyingStream bool {
        get {
            return _disposeUnderlyingStream
        }
        set {
            _disposeUnderlyingStream = value
        }
    }

    prop IsClosed bool {
        get;
        private set;
    }

    prop MockLatency int32
    open override prop CanRead bool -> UnderlyingStream.CanRead
    open override prop CanSeek bool -> false
    open override prop CanWrite bool -> UnderlyingStream.CanWrite

    open override prop Length int64 {
        get {
            throw NotSupportedException()
        }
    }

    open override prop Position int64 {
        get {
            throw NotSupportedException()
        }
        set {
            throw NotSupportedException()
        }
    }

    open override func Flush() {
        throw NotImplementedException("Synchronous APIs are not implemented.")
    }

    open override func Read(buffer[]uint8, offset int32, count int32) int32 {
        throw NotImplementedException("Synchronous APIs are not implemented.")
    }

    open override func Seek(offset int64, origin SeekOrigin) int64 {
        throw NotImplementedException("Synchronous APIs are not implemented.")
    }

    open override func SetLength(value int64) {
        throw NotSupportedException()
    }

    open override func Write(buffer[]uint8, offset int32, count int32) {
        throw NotImplementedException("Synchronous APIs are not implemented.")
    }

    func MockDisconnect(disconnectException Exception, dropSendBytesCount int32? = nil) {
        if dropSendBytesCount == nil {
            this.IsClosed = true
            this.disposedCompletionSource.TrySetException(disconnectException)
        } else {
            this.disconnectException = disconnectException
            this.dropSendBytesCount = dropSendBytesCount
        }
    }

    private func DelayForMockLatency() Task {
        return if MockLatency > 0 {
            Task.Delay(MockLatency / 2)
        } else {
            Task.CompletedTask
        }
    }

    open override async func ReadAsync(
        buffer[]uint8,
        offset int32,
        count int32,
        cancellationToken CancellationToken
    ) int32 {
        let disposedTask = this.disposedCompletionSource.Task
        if IsClosed {
            await disposedTask
        }
        let ReadWithLatency = async func () int32 {
            await DelayForMockLatency()
            // Retry the read when getting a zero-length result.
            // This accounts for a bug in the pipe stream pair used for unit-testing.
            // These streams return a zero-length result when there is no available data,
            // whereas a network stream would not return a zero-length result until gracefully closed.
            var result = 0
            for var i = 0; result == 0 && i < 2; i++ {
                result = await UnderlyingStream.ReadAsync(buffer, offset, count, cancellationToken)
            }
            await DelayForMockLatency()
            return result
        }
        let result = await await Task.WhenAny(ReadWithLatency(), disposedTask)
        return result
    }

    open override async func WriteAsync(buffer[]uint8, offset int32, count int32, cancellationToken CancellationToken) {
        let disposedTask = this.disposedCompletionSource.Task
        if IsClosed {
            await disposedTask
        }
        if this.dropSendBytesCount != nil {
            if count <= this.dropSendBytesCount {
                this.dropSendBytesCount -= count
                // Drop these bytes by returning without writing to the underlying stream.
                return
            } else {
                this.disposedCompletionSource.TrySetException(this.disconnectException)
                cast[IDisposable](this).Dispose()
                await disposedTask
            }
        }
        let WriteWithLatency = async func () {
            await DelayForMockLatency()
            await UnderlyingStream.WriteAsync(buffer, offset, count, cancellationToken)
            await DelayForMockLatency()
        }
        await await Task.WhenAny(WriteWithLatency(), disposedTask)
    }

    open override async func FlushAsync(cancellationToken CancellationToken) {
        let disposedTask = this.disposedCompletionSource.Task
        if IsClosed {
            await disposedTask
        }
        if this.dropSendBytesCount == 0 {
            this.disposedCompletionSource.TrySetException(this.disconnectException)
            cast[IDisposable](this).Dispose()
            return
        }
        let flushTask = UnderlyingStream.FlushAsync(cancellationToken)
        await await Task.WhenAny(flushTask, disposedTask)
    }

    protected open override func Dispose(disposing bool) {
        IsClosed = true
        if disposing {
            this.disposedCompletionSource.TrySetException(ObjectDisposedException("MockNetworkStream"))
            if DisposeUnderlyingStream {
                UnderlyingStream.Dispose()
            }
        }
        base.Dispose(disposing)
    }
}
