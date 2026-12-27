// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Events
import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Net
import System.Net.Sockets
import System.Threading
import System.Threading.Tasks
import SystemObject = System.Object

/// Enables opening an SSH session over a TCP connection.
/// @remarks It's possible to create an `SshClientSession` over any `Stream` instance;
/// this class is merely a convenient helper that manages creating a session
/// over a `Stream` obtained from a `TcpClient`.
open class SshClient : IDisposable {
    private let config SshSessionConfiguration
    private let sessionsLock object = SystemObject()
    private let sessions List[SshClientSession]
    private let trace TraceSource

    init(config SshSessionConfiguration?, trace TraceSource?) {
        if config == nil {
            throw ArgumentNullException("config")
        }
        if trace == nil {
            throw ArgumentNullException("trace")
        }
        this.config = config
        this.trace = trace
        this.sessions = List[SshClientSession]()
    }

    prop Sessions IReadOnlyCollection[SshClientSession] -> this.sessions
    event ExceptionRaised EventHandler[Exception]

    async func OpenSessionAsync(
        serverHost string,
        serverPort int32 = 22,
        cancellation CancellationToken = default(CancellationToken)
    ) SshClientSession {
        let stream = await this.OpenConnectionAsync(serverHost, serverPort, cancellation).ConfigureAwait(false)
        let session = SshClientSession(this.config, this.trace)
        lock this.sessionsLock {
            this.sessions.Add(session)
        }
        session.Closed += (s object?, e SshSessionClosedEventArgs) -> {
            if e.Exception != nil {
                ExceptionRaised?(this, e.Exception)
            }
            lock this.sessionsLock {
                this.sessions.Remove(session)
            }
        }
        try {
            await session.ConnectAsync(stream, cancellation).ConfigureAwait(false)
        } catch (ex SshConnectionException) {
            await session.CloseAsync(ex.DisconnectReason, ex).ConfigureAwait(false)
            rethrow
        } catch (ex Exception) {
            await session.CloseAsync(SshDisconnectReason.ProtocolError, ex).ConfigureAwait(false)
            rethrow
        }
        return session
    }

    protected open async func OpenConnectionAsync(host string, port int32, cancellation CancellationToken) Stream {
        let tcpClient = TcpClient()
        await tcpClient.ConnectAsync(host, port, cancellation).ConfigureAwait(false)
        tcpClient.Client.ConfigureSocketOptionsForSsh()
        let stream = tcpClient.GetStream()
        return stream
    }

    async func ReconnectSessionAsync(
        session SshClientSession?,
        host string,
        port int32,
        cancellation CancellationToken = default(CancellationToken)
    ) {
        if session == nil {
            throw ArgumentNullException("session")
        }
        let stream = await this.OpenConnectionAsync(host, port, cancellation).ConfigureAwait(false)
        await session.ReconnectAsync(stream, cancellation).ConfigureAwait(false)
    }

    func Dispose() {
        this.Dispose(true)
        GC.SuppressFinalize(this)
    }

    protected open func Dispose(disposing bool) {
        if disposing {
            for clientSession in this.sessions.ToArray() {
                clientSession.Dispose()
            }
            lock this.sessionsLock {
                this.sessions.Clear()
            }
        }
    }

    shared {
        private const DefaultServerPort int32 = 22
    }
}
