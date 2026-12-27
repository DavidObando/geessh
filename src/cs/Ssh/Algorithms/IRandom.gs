// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import Microsoft.DevTunnels.Ssh
import System.Security.Cryptography

interface IRandom {
    /// Fills a buffer with cryptographically random bytes.
    func GetBytes(buffer Buffer);
}
