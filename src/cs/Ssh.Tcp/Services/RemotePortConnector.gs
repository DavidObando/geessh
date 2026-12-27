// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Events
import Microsoft.DevTunnels.Ssh.Messages
import Microsoft.DevTunnels.Ssh.Services
import System
import System.Net
import System.Threading
import System.Threading.Tasks

/// Base class for services that receive SSH channels forwarded from a remote port.
abstract class RemotePortConnector : SshService {
    private var forwarding bool

    internal init(session SshSession, remoteIPAddress IPAddress, remotePort int32) : base(session) {
        RemoteIPAddress = remoteIPAddress
        RemotePort = remotePort
    }

    /// IP address of the network interface bound by the remote listener.
    prop RemoteIPAddress IPAddress {
        get;
    }

    /// Port that the remote server is listening on.
    /// @remarks If the request specified port 0, this property returns the actual available port
    /// that was chosen by the server.
    prop RemotePort int32 {
        get;
        private set;
    }

    internal async func RequestAsync(request PortForwardRequestMessage, cancellation CancellationToken) bool {
        if this.forwarding {
            throw InvalidOperationException("Already forwarding.")
        }
        request.AddressToBind = IPAddressConversions.ToString(RemoteIPAddress)
        request.Port = uint32(RemotePort)
        let response PortForwardSuccessMessage? = await Session.RequestAsync[PortForwardSuccessMessage](
            request,
            cancellation
        )
            .ConfigureAwait(false)
        var result = false
        if response != nil {
            if response.Port != uint32(0) {
                RemotePort = int32(response.Port)
            }
            result = true
        }
        this.forwarding = result
        return result
    }

    internal open func OnForwardedChannelOpeningAsync(
        request SshChannelOpeningEventArgs,
        cancellation CancellationToken
    ) Task;

    protected open override func Dispose(disposing bool) {
        if disposing && this.forwarding {
            this.forwarding = false
            let request = PortForwardRequestMessage{
                AddressToBind: IPAddressConversions.ToString(RemoteIPAddress),
                Port: uint32(RemotePort)
            }
            request.RequestType = PortForwardingService.CancelPortForwardRequestType
            request.WantReply = false
            try {
                // TODO: Implement IAsyncDisposable (requires .NET Standard 2.1).
                let _ = Session.RequestAsync(request, CancellationToken.None)
            } catch (Exception) {
                // Don't throw from Dispose().
                // Exception details have already been traced.

            }
        }
        base.Dispose(disposing)
    }
}
