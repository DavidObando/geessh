// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Algorithms

import GeeSsh
import System.Security.Cryptography

interface IRandom {
    /// Fills a buffer with cryptographically random bytes.
    func GetBytes(buffer Buffer);
}
