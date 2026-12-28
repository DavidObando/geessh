// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Tcp

import GeeSsh
import GeeSsh.Events
import GeeSsh.Messages
import System
import System.Diagnostics
import System.IO
import System.Net
import System.Net.Sockets
import System.Runtime.InteropServices
import System.Threading
import System.Threading.Tasks

@file: DefineSymbol("TRACE")

/// Receives SSH channels forwarded from a remote port and forwards them on to a local port.
open class RemotePortForwarder : RemotePortConnector {
    private let pfs PortForwardingService

    internal init(
        pfs PortForwardingService,
        session SshSession,
        remoteIPAddress IPAddress,
        remotePort int32,
        localHost string,
        localPort int32
    ) : base(session, remoteIPAddress, remotePort) {
        this.pfs = pfs ?? throw ArgumentNullException("pfs")
        LocalHost = localHost
        LocalPort = localPort
    }

    /// Forwarding target host. Typically the loopback address ("127.0.0.1" or "::1") but
    /// may also be another hostname or IP address to be resolved locally.
    prop LocalHost string {
        get;
    }

    /// Forwarding target port.
    prop LocalPort int32 {
        get;
    }

    internal open override async func OnForwardedChannelOpeningAsync(
        request SshChannelOpeningEventArgs,
        cancellation CancellationToken
    ) {
        await ForwardChannelAsync(
            this.pfs,
            request,
            LocalHost,
            LocalPort,
            RemotePort,
            Session.Trace,
            cancellation
        ).ConfigureAwait(false)
    }

    shared {
        internal async func ForwardChannelAsync(
            pfs PortForwardingService,
            request SshChannelOpeningEventArgs,
            localHost string,
            localPort int32,
            remotePort int32?,
            trace TraceSource,
            cancellation CancellationToken
        ) {
            let channel = request.Channel
            // The StreamForwarder takes ownership of the TcpClient; it will be disposed
            // when the PortForwardingService is disposed. And the channel will be disposed when the
            // connection ends, so the SshStream does not need to be disposed separately.
            var tcpClient TcpClient
            var tcpClient2 TcpClient? = nil
            if RuntimeInformation.IsOSPlatform(OSPlatform.Windows) {
                if IPAddress.TryParse(localHost, out var localAddress) {
                    tcpClient = TcpClient(localAddress.AddressFamily)
                } else {
                    // Work around a bug in .NET on Windows: https://github.com/dotnet/runtime/issues/31085
                    // If a hostname such as "localhost" was specified (rather than an IP address), first
                    // try to connect to the hostname with IPv6, then fallback to IPv4.
                    tcpClient = TcpClient(AddressFamily.InterNetworkV6)
                    tcpClient2 = TcpClient(AddressFamily.InterNetwork)
                }
            } else {
                tcpClient = TcpClient()
            }
            // The event handler may return a transformed channel stream.
            let sshStream = SshStream(channel)
            let forwardedStream Stream? = await pfs.OnForwardedPortConnectingAsync(
                remotePort ?? localPort,
                isIncoming: true,
                sshStream,
                cancellation
            )
                .ConfigureAwait(false)
            if forwardedStream == nil {
                // The event handler rejected the connection.
                request.FailureReason = SshChannelOpenFailureReason.ConnectFailed
                return
            }
            // Called when the StreamForwarder does not take ownership of the forwarded stream.
            // The failed channel open disposes the channel, so an untransformed SshStream is
            // left alone; disposing it would send a premature channel close message.
            let disposeForwardedStream = () -> {
                if !Object.ReferenceEquals(forwardedStream, sshStream) {
                    forwardedStream.Dispose()
                }
            }
            using let cancellationRegistration = if cancellation.CanBeCanceled {
                cancellation.Register(
                    () -> {
                        tcpClient.Dispose()
                        tcpClient2?.Dispose()
                    }
                )
            } else {
                default(CancellationTokenRegistration)
            }
            try {
                tcpClient = await ConnectTcpClientAsync(
                    tcpClient,
                    tcpClient2,
                    localHost,
                    localPort,
                    cancellation
                ).ConfigureAwait(false)
            } catch (ObjectDisposedException) when cancellation.IsCancellationRequested {
                disposeForwardedStream()
                request.FailureReason = SshChannelOpenFailureReason.ConnectFailed
                request.FailureDescription = "Session closed."
                cancellation.ThrowIfCancellationRequested()
                rethrow
            } catch (sockex SocketException) {
                let traceErrorMessage = "${"PortForwardingService"} connection " +
                    " to $localHost:$localPort failed: ${sockex.Message}"
                trace.TraceEvent(
                    TraceEventType.Warning,
                    SshTraceEventIds.PortForwardConnectionFailed,
                    traceErrorMessage
                )
                tcpClient.Dispose()
                disposeForwardedStream()
                request.FailureReason = SshChannelOpenFailureReason.ConnectFailed
                request.FailureDescription = sockex.Message
                return
            }
            var streamForwarder StreamForwarder
            try {
                // The PortForwardingService takes ownership of the StreamForwarder; it will be disposed
                // when the PortForwardingService is disposed.
                streamForwarder = CreateStreamForwarder(tcpClient, forwardedStream, channel.Trace)
            } catch (ex Exception) when ex is InvalidOperationException || ex is SocketException {
                // The TCP connection was closed (or reset) immediately after it was opened.
                // This also catches ObjectDisposedException, which is an InvalidOperationException.
                disposeForwardedStream()
                request.FailureReason = SshChannelOpenFailureReason.ConnectFailed
                request.FailureDescription = ex.Message
                return
            }
            let traceMessage = "${"PortForwardingService"} forwarded channel " +
                "#${channel.ChannelId} connection to $localHost:$localPort."
            trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.PortForwardConnectionOpened, traceMessage)
            pfs.AddStreamForwarder(streamForwarder)
        }

        /// Creates a stream forwarder between a connected TCP client and a forwarded channel stream.
        /// If the TCP connection can't be used, the TCP client is disposed and the exception is rethrown.
        private func CreateStreamForwarder(
            tcpClient TcpClient,
            forwardedStream Stream,
            trace TraceSource
        ) StreamForwarder {
            try {
                tcpClient.Client.ConfigureSocketOptionsForSsh()
                return StreamForwarder(tcpClient.GetStream(), forwardedStream, trace)
            } catch (Exception) {
                tcpClient.Dispose()
                rethrow
            }
        }

        /// Connects a TCP client or fallback TCP client, and returns the connected client instance.
        /// @remarks While .NET can automatically attempt to connect to multiple resolved IP addresses,
        /// it is very slow to do so. See https://github.com/dotnet/runtime/issues/31085.
        ///
        /// This method is a basic implementation of the "Happy Eyeballs" algorithm described in
        /// https://datatracker.ietf.org/doc/html/rfc8305. Effectively this enables fast connections
        /// to either 127.0.0.1 or ::1 when 'localhost' is specified as the hostname.
        private async func ConnectTcpClientAsync(
            tcpClient TcpClient,
            tcpClient2 TcpClient?,
            host string,
            port int32,
            cancellation CancellationToken
        ) TcpClient {
            let connectTask = tcpClient.ConnectAsync(host, port, cancellation).AsTask()
            if tcpClient2 == nil {
                // There is no fallback TCP client. Just await the result of the first connection attempt.
                await connectTask.ConfigureAwait(false)
                return tcpClient
            }
            // Try to connect with the first TCP client. But if it fails or takes longer than
            // the delay time then try the second one and return whichever one connects first.
            // Use a short delay when connecting to localhost. Otherwise use the recommended delay
            // according to https://datatracker.ietf.org/doc/html/rfc8305#section-5
            let connectionAttemptDelay = (
                if host == "localhost" {
                    10
                } else {
                    250
                }
            )
            // Note Task.WhenAny() never throws; it returns whichever task completed or faulted first.
            var completedOrFaultedTask = await Task.WhenAny(
                connectTask,
                Task.Delay(connectionAttemptDelay, cancellation)
            )
                .ConfigureAwait(false)
            if completedOrFaultedTask == connectTask {
                if !completedOrFaultedTask.IsFaulted {
                    // The first connection attempt succeeded before the attempt delay elapsed.
                    // There's no need to try the second TCP client.
                    tcpClient2.Dispose()
                    return tcpClient
                } else {
                    // The first connection attempt failed before the attempt delay elapsed.
                    // Just try the second TCP client, which may or may not succeed.
                    tcpClient.Dispose()
                    return await ConnectTcpClientAsync(tcpClient2, nil, host, port, cancellation).ConfigureAwait(false)
                }
            } else {
                cancellation.ThrowIfCancellationRequested()
                // The first connection attempt did not succeed or fail before the connection delay
                // elapsed. Start the fallback connection attempt, and return whichever TCP client
                // succeeds first (if any).
                let connectTask2 = tcpClient2.ConnectAsync(host, port, cancellation).AsTask()
                completedOrFaultedTask = await Task.WhenAny(connectTask, connectTask2).ConfigureAwait(false)
                if completedOrFaultedTask == connectTask {
                    if !completedOrFaultedTask.IsFaulted {
                        // The first connection attempt succeeded before the second one.
                        tcpClient2.Dispose()
                        return tcpClient
                    } else {
                        // The first connection attempt failed (after the attempt delay elapsed).
                        // Just wait for the second one, which may or may not succeed.
                        tcpClient.Dispose()
                        await connectTask2.ConfigureAwait(false)
                        return tcpClient2
                    }
                } else {
                    if !completedOrFaultedTask.IsFaulted {
                        // The second connection attempt succeeded before the first one.
                        tcpClient.Dispose()
                        return tcpClient2
                    } else {
                        // The second connection attempt failed.
                        // Just wait for the first one, which may or may not succeed.
                        tcpClient2.Dispose()
                        await connectTask.ConfigureAwait(false)
                        return tcpClient
                    }
                }
            }
        }
    }
}
