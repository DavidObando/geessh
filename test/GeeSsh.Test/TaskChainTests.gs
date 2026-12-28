package GeeSsh.Test

import GeeSsh
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Reflection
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

    @Fact
    async func RunInSequence_CancelledAfterQueueing_KeepsSequentialOrder() {
        let timeout = TimeSpan.FromSeconds(10)
        let syncRoot = SystemObject()
        let started = List[int32]()
        let firstStarted = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        let releaseFirst = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        let allDone = TaskCompletionSource[bool](TaskCreationOptions.RunContinuationsAsynchronously)
        var exception Exception? = nil
        let onError = (e Exception) -> {
            exception = e
        }
        await TaskChain.RunInSequence(
            async () -> {
                lock syncRoot {
                    started.Add(1)
                }
                firstStarted.TrySetResult(true)
                await releaseFirst.Task
            },
            onError,
            CancellationToken.None
        )
        await firstStarted.Task.WithTimeout(timeout)
        using let cancellationSource = CancellationTokenSource()
        await TaskChain.RunInSequence(
            func () Task {
                lock syncRoot {
                    started.Add(2)
                }
                return Task.CompletedTask
            },
            onError,
            cancellationSource.Token
        )
        cancellationSource.Cancel()
        await TaskChain.RunInSequence(
            func () Task {
                lock syncRoot {
                    started.Add(3)
                }
                allDone.TrySetResult(true)
                return Task.CompletedTask
            },
            onError,
            CancellationToken.None
        )
        // Give a wrongly scheduled task the chance to run while the first one is still blocked.
        await Task.Delay(200)
        lock syncRoot {
            Assert.Equal([]int32{1}, started)
        }
        releaseFirst.SetResult(true)
        await allDone.Task.WithTimeout(timeout)
        Assert.Null(exception)
        Assert.Equal([]int32{1, 2, 3}, started)
    }

    @Fact
    async func RunInSequence_AlreadyCancelled_DoesNotRunOrOverReleaseSemaphore() {
        using let cancellationSource = CancellationTokenSource()
        cancellationSource.Cancel()
        var exception Exception? = nil
        var taskRan = false
        var preTaskRan = false
        await TaskChain.RunInSequence(
            func () Task {
                taskRan = true
                return Task.CompletedTask
            },
            (e Exception) -> {
                exception = e
            },
            func () Task {
                preTaskRan = true
                return Task.CompletedTask
            },
            cancellationSource.Token
        )
        Assert.IsAssignableFrom[OperationCanceledException](exception)
        Assert.False(preTaskRan)
        let semaphoreField = typeof(TaskChain).GetField("semaphore", BindingFlags.NonPublic | BindingFlags.Instance)
        let semaphore = cast[SemaphoreSlim](semaphoreField!!.GetValue(TaskChain)!!)
        Assert.Equal(1, semaphore.CurrentCount)
        await TaskChain.WaitForAllCurrentTasks(CancellationToken.None).WithTimeout(TimeSpan.FromSeconds(10))
        Assert.False(taskRan)
    }
}
