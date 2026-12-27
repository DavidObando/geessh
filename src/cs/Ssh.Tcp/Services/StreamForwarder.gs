// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp

import Microsoft.DevTunnels.Ssh
import System
import System.Buffers
import System.Diagnostics
import System.IO
import System.Net.Sockets
import System.Threading
import System.Threading.Tasks

@file: DefineSymbol("TRACE")

internal open class StreamForwarder : IDisposable {
    private var disposed bool

    init(localStream Stream, remoteStream Stream, trace TraceSource) {
        LocalStream = localStream ?? throw ArgumentNullException("localStream")
        RemoteStream = remoteStream ?? throw ArgumentNullException("remoteStream")
        Trace = trace ?? throw ArgumentNullException("trace")
        ForwardStreamAsync()
    }

    prop LocalStream Stream {
        get;
    }

    prop RemoteStream Stream {
        get;
    }

    prop Trace TraceSource {
        get;
    }

    event Closed EventHandler[EventArgs]

    private async func ForwardStreamAsync() void {
        try {
            let endOfStream = await ForwardStreamAsync(LocalStream, RemoteStream).ConfigureAwait(false)
            Close(abort: !endOfStream)
        } catch (ex Exception) {
            // Catch all exceptions in this async void method.
            try {
                Trace.TraceEvent(
                    TraceEventType.Error,
                    SshTraceEventIds.UnknownError,
                    "${"PortForwardingService"} unexpected error forwarding stream: $ex"
                )
                Close(abort: true)
            } catch (Exception) { }
        }
    }

    /// Forwards data between local and remote streams until either the end of one of the streams
    /// is reached or an I/O error occurs.
    /// @returns True if the end of stream was reached (graceful closure) else false
    protected open async func ForwardStreamAsync(localStream Stream?, remoteStream Stream?) bool {
        if localStream == nil {
            throw ArgumentNullException("localStream")
        }
        if remoteStream == nil {
            throw ArgumentNullException("remoteStream")
        }
        using let cancellationSource = CancellationTokenSource()
        let forwardTask = ForwardStreamAsync(localStream, remoteStream, cancellationSource.Token)
        let backwardTask = ForwardStreamAsync(remoteStream, localStream, cancellationSource.Token)
        let firstToComplete = await Task.WhenAny(forwardTask, backwardTask).ConfigureAwait(false)
        cancellationSource.Cancel()
        await Task.WhenAll(forwardTask, backwardTask).ConfigureAwait(false)
        return await firstToComplete.ConfigureAwait(false)
    }

    /// Forwards from a source stream to a destination stream until either the end of the source
    /// stream is reached, an I/O error occurs, or the cancellation token is cancelled.
    /// @returns True if the end of stream was reached (graceful closure) else false
    private async func ForwardStreamAsync(
        source Stream,
        destination Stream,
        cancellation CancellationToken = default(CancellationToken)
    ) bool {
        using let memoryOwner = MemoryPool[uint8].Shared.Rent(BufferSize)
        let memory = memoryOwner.Memory
        while !cancellation.IsCancellationRequested {
            var count = 0
            var readException Exception? = nil
            try {
                count = await source.ReadAsync(memory, cancellation).ConfigureAwait(false)
            } catch (OperationCanceledException) when cancellation.IsCancellationRequested {
                break
            } catch (IOException) when this.disposed {
                return false
            } catch (ObjectDisposedException) when this.disposed {
                return false
            } catch (ex IOException) {
                readException = ex
            } catch (ex SocketException) {
                readException = ex
            } catch (ex ObjectDisposedException) {
                readException = ex
            } catch (ex SshConnectionException) {
                readException = ex
            }
            if count > 0 {
                // Do not pass cancellation token to writer because writing may be non-atomic,
                // and cancelling it may corrupt the stream.
                await destination.WriteAsync(memory.Slice(0, count), CancellationToken.None).ConfigureAwait(false)
            } else if readException == nil {
                let message = "Stream forwarder reached end of stream."
                Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.ChannelClosed, message)
                await destination.FlushAsync(CancellationToken.None).ConfigureAwait(false)
                break
            } else {
                let message = "Stream forwarder stream read error: ${readException.Message}"
                Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.ChannelClosed, message)
                Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.ChannelClosed, readException.ToString())
                await destination.FlushAsync(CancellationToken.None).ConfigureAwait(false)
                destination.Close()
                return false
            }
        }
        if !this.disposed {
            this.disposed = true
            destination.Close()
            Closed?(this, EventArgs.Empty)
        }
        return true
    }

    private func Close(abort bool, errorMessage string? = nil) {
        try {
            if abort && LocalStream is NetworkStream networkStream {
                networkStream.Abort()
            } else {
                LocalStream.Close()
            }
            if abort && RemoteStream is SshStream sshStream && !sshStream.IsDisposed {
                let _ = sshStream.Channel.CloseAsync("SIGABRT", errorMessage)
            } else {
                RemoteStream.Close()
            }
            Trace.TraceEvent(
                TraceEventType.Verbose,
                SshTraceEventIds.PortForwardChannelClosed,
                "Stream forwarder ${(if abort { "aborted" } else { "closed" })} connection."
            )
        } catch (ex Exception) {
            Trace.TraceEvent(
                TraceEventType.Warning,
                SshTraceEventIds.UnknownError,
                "${"PortForwardingService"} unexpected error closing connection: $ex"
            )
        }
        Closed?(this, EventArgs.Empty)
    }

    /// Disposes the service; called when the session is disposing.
    func Dispose() {
        Dispose(true)
        GC.SuppressFinalize(this)
    }

    /// Subclasses may override this method to dispose any resources.
    /// @param disposing True if managed objects are disposed.
    protected open func Dispose(disposing bool) {
        if disposing && !this.disposed {
            this.disposed = true
            Close(abort: true)
        }
    }

    shared {
        private const BufferSize int32 = 8192
    }
}
