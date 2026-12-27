// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

/// Defines the protocol extensions supported by this implementation.
/// @remarks Strings with @ are not email addresses; they are namespaced private extensions.
/// Reference https://tools.ietf.org/html/rfc4250#section-4.6.1
shared class SshProtocolExtensionNames {
    /// Lists host key signature algorithms enabled by the sender.
    /// @remarks This is a "standard" protocol extension supported by most SSH implementations.
    const ServerSignatureAlgorithms string = "server-sig-algs"

    /// An optimization that enables sending an initial channel request without
    /// waiting for a channel open confirmation message.
    const OpenChannelRequest string = "open-channel-request@microsoft.com"

    /// Enables reconnecting to a session that was recently disconnected.
    const SessionReconnect string = "session-reconnect@microsoft.com"

    /// Enables continual latency measurements between client and server.
    /// @remarks This extension requires that the reconnect extension is also enabled, because
    /// it leverages some of the session history info for reconnect to compute latency.
    const SessionLatency string = "session-latency@microsoft.com"
}
