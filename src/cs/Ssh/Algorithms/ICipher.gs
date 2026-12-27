// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import Microsoft.DevTunnels.Ssh
import System

interface ICipher : IDisposable {
    prop BlockLength int32 {
        get;
    }

    func Transform(input Microsoft.DevTunnels.Ssh.Buffer, output Microsoft.DevTunnels.Ssh.Buffer);
}
