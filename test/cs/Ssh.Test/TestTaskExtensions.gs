package Microsoft.DevTunnels.Ssh.Test

import System
import System.Diagnostics
import System.Threading
import System.Threading.Tasks

internal shared class TestTaskExtensions {
    async func WaitUntil(condition() -> bool, cancellation CancellationToken = default(CancellationToken)) {
        while !condition() {
            await Task.Delay(5, cancellation)
        }
    }

    async func WaitUntil(condition async () -> bool, cancellation CancellationToken = default(CancellationToken)) {
        while !(await condition()) {
            await Task.Delay(5, cancellation)
        }
    }
}

@ExtensionOwner(typeof(TestTaskExtensions))
async func (t Task) WithTimeout(timeout TimeSpan) {
    // Don't timeout when a debugger is attached.
    if Debugger.IsAttached {
        await t
        return
    }
    let returnedTask = await Task.WhenAny(t, Task.Delay(timeout))
    if returnedTask != t {
        throw TimeoutException()
    }
    await t
}

@ExtensionOwner(typeof(TestTaskExtensions))
async func (t Task[T]?) WithTimeout[T](timeout TimeSpan) T {
    // Don't timeout when a debugger is attached.
    if Debugger.IsAttached {
        return await t!!
    }
    let returnedTask = await Task.WhenAny(t!!, Task.Delay(timeout))
    if returnedTask != t {
        throw TimeoutException()
    }
    return await t!!
}
