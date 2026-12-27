// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp

import Microsoft.DevTunnels.Ssh.Messages
import System.Threading.Tasks

/// Enables applications to extend port-forwarding by providing custom message subclasses
/// that may include additional properties.
/// @remarks Custom message subclasses must override (cref:SshMessage.OnRead) and
/// (cref:SshMessage.OnWrite) to handle serialization of any additional properties.
interface IPortForwardMessageFactory {
    /// Creates a message for requesting to forward a port.
    /// @param port The port number that is requested, or 0 if a random port is requested.
    /// (The other side may choose a different port if the requested port is in use.)
    /// @returns An instance or subclass of (cref:PortForwardRequestMessage).
    func CreateRequestMessageAsync(port int32) Task[PortForwardRequestMessage];

    /// Creates a message for a succesful response to a port-forward request.
    /// @param port The port number that was requested by the other side. This may be
    /// different from the local port that was chosen. Or if the other side requested a random
    /// port then the actual chosen port number is returned in the success message.
    /// @returns An instance or subclass of (cref:PortForwardSuccessMessage).
    func CreateSuccessMessageAsync(port int32) Task[PortForwardSuccessMessage];

    /// Creates a message requesting to open a channel for a forwarded port.
    /// @param port The port number that the channel will connect to. All channel messages
    /// use the originally requested port number, which may be different from the actual TCP socket
    /// port number if the requested port was in use at the time of the forward request.
    /// @returns An instance or subclass of (cref:PortForwardChannelOpenMessage).
    func CreateChannelOpenMessageAsync(port int32) Task[PortForwardChannelOpenMessage];
}
