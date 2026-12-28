// Copyright (c) Microsoft. All rights reserved.

package GeeSsh

import System
import System.Diagnostics
import System.Threading
import System.Threading.Tasks

@file: DefineSymbol("TRACE")

/// Helper class to run tasks in sequence.
class TaskChain : IDisposable {
    private var runInSequenceTask Task?
    private let semaphore SemaphoreSlim = SemaphoreSlim(1)
    private var isDisposed bool
    private let trace TraceSource

    /// Create a new instance of (cref:TaskChain)"/> class.
    /// @param trace Trace source to use for errors.
    /// @exception ArgumentNullException Thrown if [`trace`](paramref) is null.
    init(trace TraceSource) {
        this.trace = trace ?? throw ArgumentNullException("trace")
    }

    /// Run a tasks in the sequence in which they are queued
    /// @param task The task that has to be queued
    /// @param onError Called when an error happens while running the task or scheduling the task
    /// @param cancellation Cancellation Token for adding a task to the queue. And note that it does not
    /// cancel the task once added.
    func RunInSequence(task async () -> void, onError(Exception) -> void, cancellation CancellationToken) Task {
        return RunInSequence(task, onError, nil, cancellation)
    }

    /// Run a tasks in the sequence in which they are queued
    /// @param task The task that has to be queued
    /// @param onError Called when an error happens while running the task or scheduling the task
    /// @param preTask A task which has to be called right after adding task to the queue. And pre task has
    /// to be completed before running the task.
    /// @param cancellation Cancellation Token for adding a task to the queue. And note that it does not
    /// cancel the task once added.
    /// @exception ArgumentNullException Throw if [`task`](paramref) or [`onError`](paramref) is null.
    async func RunInSequence(
        task(async () -> void)?,
        onError((Exception) -> void)?,
        preTask(async () -> void)?,
        cancellation CancellationToken
    ) {
        if task == nil {
            throw ArgumentNullException("task")
        }
        if onError == nil {
            throw ArgumentNullException("onError")
        }
        if isDisposed {
            onError(ObjectDisposedException(GetType().Name))
            return
        }
        let completionSource = TaskCompletionSource[bool]()
        var acquired = false
        var queued = false
        try {
            await semaphore.WaitAsync(cancellation).ConfigureAwait(false)
            acquired = true
            if runInSequenceTask != nil && (runInSequenceTask!!.IsCanceled || runInSequenceTask!!.Exception != nil) {
                // If one task in the sequence is cancelled we have to reset runInSequenceTask
                // so that all subsequent queueing will succeed.
                runInSequenceTask = nil
            }
            let RunTaskAsync = async func () {
                try {
                    await completionSource.Task.ConfigureAwait(false)
                    await task().ConfigureAwait(false)
                } catch (ex Exception) {
                    onError(ex)
                }
            }
            if runInSequenceTask == nil {
                // The cancellation token only applies to getting into the queue; once queued,
                // the task must not be cancelled, or the tasks after it would no longer wait for
                // the ones before it.
                runInSequenceTask = Task.Run(RunTaskAsync, CancellationToken.None)
            } else {
                runInSequenceTask = runInSequenceTask!!.ContinueWith(
                    (_ Task) -> RunTaskAsync(),
                    CancellationToken.None,
                    TaskContinuationOptions.None,
                    TaskScheduler.Default
                )
                    .Unwrap()
            }
            queued = true
        } catch (ex Exception) {
            onError(ex)
        } finally {
            if acquired {
                semaphore.TryRelease()
            }
        }
        if !queued {
            return
        }
        try {
            if preTask != nil {
                await preTask().ConfigureAwait(false)
            }
        } catch (ex Exception) {
            onError(ex)
            rethrow
        } finally {
            completionSource.SetResult(true)
        }
    }

    /// Wait for all scheduled tasks.
    /// @param cancellationToken Cancellation token for waiting for all the tasks.
    async func WaitForAllCurrentTasks(cancellationToken CancellationToken) {
        {
            using let semaphore = SemaphoreSlim(0)
            await RunInSequence(
                () -> {
                    semaphore.TryRelease()
                    return Task.CompletedTask
                },
                (ex Exception) -> {
                    semaphore.TryRelease()
                    trace.TraceEvent(
                        TraceEventType.Error,
                        SshTraceEventIds.TaskChainError,
                        "Waiting for task chain failed with exception $ex."
                    )
                },
                cancellationToken
            ).ConfigureAwait(false)
            await semaphore.WaitAsync(cancellationToken).ConfigureAwait(false)
        }
    }

    /// ```xmldoc
    /// <inheritdoc />
    /// ```
    func Dispose() {
        isDisposed = true
        // SemaphoreSlim.Dispose() is not thread-safe and may cause WaitAsync(CancellationToken) not being cancelled
        // when SemaphoreSlim.Dispose is invoked immediately after CancellationTokenSource.Cancel.
        // See https://github.com/dotnet/runtime/issues/59639
        // SemaphoreSlim.Dispose() only disposes it's wait handle, which is not initialized unless its AvailableWaitHandle
        // property is read, which we don't use.
        // semaphore.Dispose();

    }
}
