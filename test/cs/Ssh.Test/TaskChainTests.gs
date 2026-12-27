package Microsoft.DevTunnels.Ssh.Test

import Microsoft.DevTunnels.Ssh
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Threading
import System.Threading.Tasks
import SystemObject = System.Object
import Xunit

open class TaskChainTests {
    init() {
        Trace = TraceSource("test")
        TaskChain = TaskChain(Trace)
    }

    private prop Trace TraceSource {
        get;
    }

    private prop TaskChain TaskChain {
        get;
    }

    @Fact
    async func RunInSequence_WhenTaskIsDisposed_ShouldCallOnError() {
        // Arrange
        var exception Exception? = nil
        TaskChain.Dispose()
        // Act
        await TaskChain.RunInSequence(
            func () Task {
                return Task.CompletedTask
            },
            (e Exception) -> {
                exception = e
            },
            CancellationToken.None
        )
        // Assert
        Assert.IsType[ObjectDisposedException](exception)
    }

    @Fact
    async func RunInSequence_ExecutesInSequence() {
        const TaskCount = 20
        // Arrange
        let syncRoot = SystemObject()
        let random = Random()
        let taskNumbers = List[int32]()
        let CreateTask = func (iteration int32) async () -> void {
            return async () -> {
                var delayMs int32
                lock syncRoot {
                    delayMs = random.Next(20)
                }
                await Task.Delay(delayMs)
                lock syncRoot {
                    taskNumbers.Add(iteration)
                }
            }
        }
        var exception Exception? = nil
        // Act
        for var i = 0; i < TaskCount; i++ {
            await TaskChain.RunInSequence(
                CreateTask(i),
                (e Exception) -> {
                    exception = e
                },
                CancellationToken.None
            )
        }
        await TaskChain.WaitForAllCurrentTasks(CancellationToken.None)
        // Assert
        Assert.Null(exception)
        Assert.Equal(Enumerable.Range(0, TaskCount), taskNumbers)
    }
}
