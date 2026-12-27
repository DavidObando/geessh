// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Algorithms

import GeeSsh
import System

abstract class CompressionAlgorithm : SshAlgorithm, IDisposable {
    protected init(name string) : base(name) { }

    open func Compress(input GeeSsh.Buffer) GeeSsh.Buffer;

    open func Decompress(input GeeSsh.Buffer) GeeSsh.Buffer;

    func Dispose() {
        Dispose(true)
        GC.SuppressFinalize(this)
    }

    protected open func Dispose(disposing bool);
}
