package GeeSsh.Tcp

import GeeSsh.Services
import System

// These helpers are declared outside the SshService hierarchy so that member lookup binds
// the public event and the public IDisposable.Dispose() rather than protected members.

internal func (service SshService) AddDisposedHandler(handler EventHandler[EventArgs]) {
    service.Disposed += handler
}

internal func (service SshService) DisposeService() {
    cast[IDisposable](service).Dispose()
}
