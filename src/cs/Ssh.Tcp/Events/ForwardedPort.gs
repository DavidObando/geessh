// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp.Events

import System
import System.Diagnostics

/// Represents a port being forwarded over an SSH session.
@DebuggerDisplay("{ToString(),nq}")
open class ForwardedPort : IEquatable[ForwardedPort] {
    private let isRemote bool

    internal init(localPort int32?, remotePort int32?, isRemote bool) {
        if localPort == nil && remotePort == nil {
            throw ArgumentNullException("localPort", "Local and remote ports cannot both be null.")
        } else if !isRemote && remotePort == nil {
            // The remote port number should always be known for locally forwarded ports.
            throw ArgumentNullException("remotePort")
        }
        if localPort == 0 {
            throw ArgumentOutOfRangeException("localPort", "Local port must not be 0.")
        } else if remotePort == 0 {
            throw ArgumentOutOfRangeException("remotePort", "Remote port must not be 0.")
        }
        LocalPort = localPort
        RemotePort = remotePort
        this.isRemote = isRemote
    }

    /// Gets the port number on the local side, or null if this is a remotely forwarded port
    /// for which there is no local TCP listener.
    prop LocalPort int32? {
        get;
    }

    /// Gets the port number on the remote side, or null if this is a remotely forwarded port
    /// and the remote port number is not known.
    prop RemotePort int32? {
        get;
    }

    /// Gets a string representation of the forwarded port, which includes both
    /// local and remote port numbers if present.
    /// @remarks An arrow shows the direction of connections (channel open requests).
    /// Once connections are opened, data may flow in both directions.
    open override func ToString() string {
        let arrow = if this.isRemote {
            "->"
        } else {
            "<-"
        }
        if LocalPort == nil {
            return "$arrow$RemotePort"
        } else if RemotePort == nil {
            return "$LocalPort$arrow"
        } else {
            return "$LocalPort$arrow$RemotePort"
        }
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Equals(other ForwardedPort?) bool {
        if object.ReferenceEquals(other, nil) {
            return false
        }
        return LocalPort == other!!.LocalPort && RemotePort == other!!.RemotePort && this.isRemote == other!!.isRemote
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    open override func Equals(obj object?) bool {
        return obj is ForwardedPort forwardedPort && Equals(forwardedPort)
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    open override func GetHashCode() int32 {
        return (LocalPort?.GetHashCode() ?? 0) ^ (RemotePort?.GetHashCode() ?? 0)
    }
}

func (a ForwardedPort?) operator == (b ForwardedPort?) bool {
    return if object.ReferenceEquals(a, nil) {
        object.ReferenceEquals(b, nil)
    } else {
        a!!.Equals(b)
    }
}

func (a ForwardedPort?) operator != (b ForwardedPort?) bool {
    return !(a == b)
}
