// Copyright (c) Microsoft. All rights reserved.

package GeeSsh

import GeeSsh.Events
import System
import System.Collections.Concurrent
import System.IO
import System.Threading
import System.Threading.Tasks

/// Wraps an SSH channel in a stream.
/// @remarks This class is NOT fully thread-safe. While it supports current reading and writing,
/// it does not support more than one concurrent reader or more than one concurrent writer.
open class SshStream : Stream {
    private let readSemaphore SemaphoreSlim
    private let readQueue ConcurrentQueue[Buffer]
    private var readBuffer Buffer
    private var readBufferOffset int32
    private var channelClosed bool
    private var eofReceived bool
    private var channelClosedException Exception?

    init(channel SshChannel?) {
        if channel == nil {
            throw ArgumentNullException("channel")
        }
        this.readSemaphore = SemaphoreSlim(0)
        this.readQueue = ConcurrentQueue[Buffer]()
        Channel = channel
        this.Channel.DataReceived += OnChannelDataReceived
        this.Channel.Closed += OnChannelClosed
    }

    prop Channel SshChannel {
        get;
    }

    prop IsDisposed bool {
        get;
        private set;
    }

    open override prop CanRead bool -> !IsDisposed
    open override prop CanWrite bool -> !IsDisposed
    open override prop CanSeek bool -> false

    open override func Seek(offset int64, origin SeekOrigin) int64 {
        throw NotSupportedException()
    }

    open override prop Position int64 {
        get {
            throw NotSupportedException()
        }
        set {
            throw NotSupportedException()
        }
    }

    open override prop Length int64 {
        get {
            throw NotSupportedException()
        }
    }

    open override func SetLength(value int64) {
        throw NotSupportedException()
    }

    open override func Flush() {
        CheckDisposed()
        // It could be possible to wait for the channel sending window to fully open.
        // That would indicate the other side has read all the sent bytes... but it
        // would be a very extreme interpretation of "flush".

    }

    open override func Read(buffer[]?uint8, offset int32, count int32) int32 {
        if buffer == nil {
            throw ArgumentNullException("buffer")
        }
        CheckDisposed()
        if this.readBuffer.Count == 0 {
            if this.eofReceived {
                return 0
            }
            this.readSemaphore.Wait()
            DequeueBuffer()
        }
        return ReadFromBuffer(buffer, offset, count)
    }

    open override async func ReadAsync(
        buffer[]?uint8,
        offset int32,
        count int32,
        cancellation CancellationToken
    ) int32 {
        if buffer == nil {
            throw ArgumentNullException("buffer")
        }
        CheckDisposed()
        if this.readBuffer.Count == 0 {
            if this.eofReceived {
                return 0
            }
            await this.readSemaphore.WaitAsync(cancellation).ConfigureAwait(false)
            DequeueBuffer()
        }
        return ReadFromBuffer(buffer, offset, count)
    }

    private func DequeueBuffer() {
        if this.readQueue.TryDequeue(&this.readBuffer) {
            if this.readBuffer.Count == 0 {
                // An empty buffer marks EOF; every subsequent read returns 0.
                this.eofReceived = true
            } else if !this.channelClosed {
                Channel.AdjustWindow(uint32(this.readBuffer.Count))
            }
        } else {
            if this.channelClosed && this.channelClosedException != nil {
                // If there is nothing read from the network, and the network stream threw IOException,
                // throw the network disruption exception here, to differentiate abnormal network activity with
                // normal closure.
                throw this.channelClosedException
            }
            // Reached end of stream.
            this.readBuffer = Buffer.Empty
            this.readSemaphore.TryRelease()
        }
        this.readBufferOffset = 0
    }

    private func ReadFromBuffer(buffer[]uint8, offset int32, count int32) int32 {
        let available = this.readBuffer.Count - this.readBufferOffset
        if count >= available {
            // Fully consume the read buffer.
            this.readBuffer.Slice(this.readBufferOffset, available).CopyTo(buffer, offset)
            this.readBuffer = Buffer.Empty
            return available
        } else {
            // Partially consume the read buffer.
            this.readBuffer.Slice(this.readBufferOffset, count).CopyTo(buffer, offset)
            this.readBufferOffset += count
            return count
        }
    }

    open override func Write(buffer[]?uint8, offset int32, count int32) {
        if buffer == nil {
            throw ArgumentNullException("buffer")
        }
        CheckDisposed()
        Stream.ValidateBufferArguments(buffer, offset, count)
        if count == 0 {
            // A zero-length write is a no-op; it must not be sent as EOF.
            return
        }
        let sendTask = Channel.SendAsync(Buffer.From(buffer, offset, count), CancellationToken.None)
        sendTask.Wait()
    }

    open override async func WriteAsync(buffer[]?uint8, offset int32, count int32, cancellation CancellationToken) {
        if buffer == nil {
            throw ArgumentNullException("buffer")
        }
        CheckDisposed()
        Stream.ValidateBufferArguments(buffer, offset, count)
        if count == 0 {
            return
        }
        await Channel.SendAsync(Buffer.From(buffer, offset, count), cancellation).ConfigureAwait(false)
    }

    protected open override func Dispose(disposing bool) {
        if disposing && !IsDisposed {
            IsDisposed = true
            // Asynchronously close the channel, but don't wait for it.
            let _ = Channel.CloseAsync()
            this.readSemaphore.TryRelease()
            // SemaphoreSlim.Dispose() is not thread-safe and may cause WaitAsync(CancellationToken) not being cancelled
            // when SemaphoreSlim.Dispose is invoked immediately after CancellationTokenSource.Cancel.
            // See https://github.com/dotnet/runtime/issues/59639
            // SemaphoreSlim.Dispose() only disposes it's wait handle, which is not initialized unless its AvailableWaitHandle
            // property is read, which we don't use.
            // this.readSemaphore.Dispose();
            IsDisposed = true
        }
        base.Dispose(disposing)
    }

    private func OnChannelDataReceived(sender object?, data Buffer) {
        var data = data
        if IsDisposed {
            return
        }
        // Enqueue a copy of the buffer because the current one may be re-used by the caller.
        let copy = Buffer(data.Count)
        data.CopyTo(copy)
        this.readQueue.Enqueue(copy)
        this.readSemaphore.TryRelease()
    }

    private func OnChannelClosed(sender object?, e SshChannelClosedEventArgs) {
        if IsDisposed {
            return
        }
        this.channelClosed = true
        this.channelClosedException = e.Exception
        this.readSemaphore.TryRelease()
    }

    private func CheckDisposed() {
        if IsDisposed {
            throw ObjectDisposedException("SshStream")
        }
    }

    open override func ToString() string {
        return "${GetType().Name}(Channel Type: ${Channel.ChannelType}, " +
            "Id: ${Channel.ChannelId}, RemoteId: ${Channel.RemoteChannelId})"
    }
}
