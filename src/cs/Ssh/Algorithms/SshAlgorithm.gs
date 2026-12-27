// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import System

abstract class SshAlgorithm {
    protected init(name string) {
        if string.IsNullOrEmpty(name) {
            throw ArgumentNullException("name")
        }
        Name = name
    }

    /// Gets the name that uniquely identifies this algorithm in the context of the SSH protocol,
    /// including the key size and mode or other algorithm parameters.
    /// @remarks The name is used when negotiating algorithms between client and server.
    prop Name string {
        get;
    }

    /// Gets a value indicating whether the algorithm is available / supported in the current
    /// platform and configuration.
    /// @remarks Some algorithms may have specific platform or external dependency requirements.
    /// Algorithms that are unavilable due to unmet requirements are excluded from negotiation.
    open prop IsAvailable bool -> true
}
