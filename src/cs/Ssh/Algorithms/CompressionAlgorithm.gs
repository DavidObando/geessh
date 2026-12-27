// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import Microsoft.DevTunnels.Ssh
import System

abstract class CompressionAlgorithm : SshAlgorithm, IDisposable {
    protected init(name string) : base(name) { }

    open func Compress(input Microsoft.DevTunnels.Ssh.Buffer) Microsoft.DevTunnels.Ssh.Buffer;

    open func Decompress(input Microsoft.DevTunnels.Ssh.Buffer) Microsoft.DevTunnels.Ssh.Buffer;

    func Dispose() {
        Dispose(true)
        GC.SuppressFinalize(this)
    }

    protected open func Dispose(disposing bool);
}
