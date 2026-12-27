// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp.Events

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Events
import System
import System.Collections
import System.Collections.Concurrent
import System.Collections.Generic
import System.Diagnostics

/// Tracks the list of ports that are currently being forwarded between the SSH client and server,
/// along with the set of channel connections for each forwarded port.
/// @remarks Ports forwarded in either direction (client->server or server->client) are tracked in
/// separate
/// collections. Typically within a session the forwarding is done only in one direction, though
/// the protocol supports bi-directional forwarding.
/// @seealso PortForwardingService.RemoteForwardedPorts
/// @seealso PortForwardingService.LocalForwardedPorts
@DebuggerDisplay("{ToString(),nq}")
open class ForwardedPortsCollection : IReadOnlyCollection[ForwardedPort] {
    // Concurrent dictionary allows enumerating the collection while it is concurrently modified.
    private let portChannelMap ConcurrentDictionary[
        ForwardedPort,
        ConcurrentDictionary[uint32, SshChannel]
    ] = ConcurrentDictionary[ForwardedPort, ConcurrentDictionary[uint32, SshChannel]]()

    internal init() { }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    prop Count int32 -> this.portChannelMap.Count

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func GetEnumerator() IEnumerator[ForwardedPort] -> this.portChannelMap.Keys.GetEnumerator()

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    private func (IEnumerable) GetEnumerator() IEnumerator -> GetEnumerator()

    /// Checks whether a port is in the collection.
    func Contains(port ForwardedPort) bool {
        return this.portChannelMap.ContainsKey(port)
    }

    /// Gets current channels (connections) for a forwarded port.
    /// @exception InvalidOperationException The port is not in the collection.
    func GetChannels(port ForwardedPort) IEnumerable[SshChannel] {
        if !this.portChannelMap.TryGetValue(port, out var channels) {
            throw InvalidOperationException("Port $port is not in the collection.")
        }
        return channels.Values
    }

    /// Event raised when a port is added to the collection.
    event PortAdded EventHandler[ForwardedPortEventArgs]

    /// Event raised when a port in the collection is updated. "Updating" a port doesn't
    /// change anything at the SSH protocol level, but the application may use this event
    /// as a signal to update or refresh its state for the forwarded port.
    event PortUpdated EventHandler[ForwardedPortEventArgs]

    /// Event raised when a port is removed from the collection.
    event PortRemoved EventHandler[ForwardedPortEventArgs]

    /// Event raised when a channel is added to the collection.
    event PortChannelAdded EventHandler[ForwardedPortChannelEventArgs]

    /// Event raised when a channel is removed from the collection.
    event PortChannelRemoved EventHandler[ForwardedPortChannelEventArgs]

    internal func AddOrUpdatePort(port ForwardedPort) {
        if this.portChannelMap.TryAdd(port, ConcurrentDictionary[uint32, SshChannel]()) {
            PortAdded?(this, ForwardedPortEventArgs(port))
        } else {
            PortUpdated?(this, ForwardedPortEventArgs(port))
        }
    }

    internal func RemovePort(port ForwardedPort) bool {
        if !this.portChannelMap.TryRemove(port, out _) {
            return false
        }
        PortRemoved?(this, ForwardedPortEventArgs(port))
        return true
    }

    internal func AddChannel(port ForwardedPort, channel SshChannel) {
        if !this.portChannelMap.TryGetValue(port, out var channels) {
            throw InvalidOperationException("Port $port is not in the collection.")
        }
        if !channels.TryAdd(channel.ChannelId, channel) {
            throw InvalidOperationException("Channel ${channel.ChannelId} is already in the collection for port $port.")
        }
        channel.Closed += (_ object?, _ SshChannelClosedEventArgs) -> TryRemoveChannel(port, channel)
        PortChannelAdded?(this, ForwardedPortChannelEventArgs(port, channel))
    }

    private func TryRemoveChannel(port ForwardedPort, channel SshChannel) {
        if this.portChannelMap.TryGetValue(port, out var channels) && channels.TryRemove(channel.ChannelId, out _) {
            PortChannelRemoved?(this, ForwardedPortChannelEventArgs(port, channel))
        }
    }

    open override func ToString() string {
        return "[${string.Join[ForwardedPort](", ", this)}]"
    }
}
