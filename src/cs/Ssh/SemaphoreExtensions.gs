// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import System
import System.Threading

internal shared class SemaphoreExtensions { }

@ExtensionOwner(typeof(SemaphoreExtensions))
func (semaphore SemaphoreSlim) TryRelease() {
    try {
        semaphore.Release()
    } catch (ObjectDisposedException) { }
}
