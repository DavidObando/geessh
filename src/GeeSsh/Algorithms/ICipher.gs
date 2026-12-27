// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Algorithms

import GeeSsh
import System

interface ICipher : IDisposable {
    prop BlockLength int32 {
        get;
    }

    func Transform(input GeeSsh.Buffer, output GeeSsh.Buffer);
}
