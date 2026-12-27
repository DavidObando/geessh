// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

import Microsoft.DevTunnels.Ssh.Events
import Microsoft.DevTunnels.Ssh.Messages
import System
import System.Diagnostics
import System.Threading
import System.Threading.Tasks

@file: DefineSymbol("TRACE")

/// Extension methods for piping between SSH session pairs and channel pairs.
shared class PipeExtensions {
    private async func ForwardSessionRequestAsync(
        e SshRequestEventArgs[SessionRequestMessage],
        toSession SshSession,
        cancellation CancellationToken
    ) SshMessage {
        let response = await toSession.RequestAsync[SessionRequestSuccessMessage, SessionRequestFailureMessage](
            e.Request,
            cancellation
        )
            .ConfigureAwait(false)
        return cast[SshMessage?](response.Success) ?? response.Failure!!
    }

    private async func ForwardChannelAsync(
        e SshChannelOpeningEventArgs,
        toSession SshSession,
        cancellation CancellationToken
    ) ChannelMessage {
        var toChannel SshChannel? = nil
        try {
            toChannel = await toSession.OpenChannelAsync(e.Request, nil, cancellation).ConfigureAwait(false)
            let _ = e.Channel.PipeAsync(toChannel)
            return ChannelOpenConfirmationMessage()
        } catch (cex SshChannelException) {
            return ChannelOpenFailureMessage{ReasonCode: cex.OpenFailureReason, Description: cex.Message}
        }
    }

    private async func ForwardChannelRequestAsync(
        e SshRequestEventArgs[ChannelRequestMessage],
        toChannel SshChannel,
        cancellation CancellationToken
    ) SshMessage {
        e.Request.RecipientChannel = toChannel.RemoteChannelId
        let result = await toChannel.RequestAsync(e.Request, cancellation).ConfigureAwait(false)
        return if result {
            cast[SshMessage](ChannelSuccessMessage())
        } else {
            cast[SshMessage](ChannelFailureMessage())
        }
    }

    private func ForwardSessionCloseAsync(session SshSession, e SshSessionClosedEventArgs) Task {
        if e.Exception != nil {
            return session.CloseAsync(e.Reason, e.Exception)
        } else {
            return session.CloseAsync(e.Reason, e.Message)
        }
    }

    private async func ForwardDataAsync(channel SshChannel, toChannel SshChannel, data Buffer) {
        await toChannel.SendAsync(data, CancellationToken.None).ConfigureAwait(false)
        channel.AdjustWindow(uint32(data.Count))
    }

    private func ForwardChannelCloseAsync(
        fromChannel SshChannel,
        toChannel SshChannel,
        e SshChannelClosedEventArgs
    ) Task {
        let message = "Piping channel closure.\n" + (`  Source: ` + "${fromChannel.Session}" + ` ` + "$fromChannel" + `
`) + "  Destination: ${toChannel.Session} $toChannel"
        toChannel.Trace.TraceEvent(TraceEventType.Verbose, SshTraceEventIds.ChannelClosed, message)
        if e.ExitSignal != nil {
            return toChannel.CloseAsync(e.ExitSignal, e.ErrorMessage)
        } else if (e.ExitStatus != nil) {
            return toChannel.CloseAsync(e.ExitStatus)
        } else {
            // The fromChannel may have been closed normally, or due to an exception. An exception
            // cannot be forwarded to toChannel because there is no SSH protocol for doing that.
            // So toChannel is just closed normally regardless.
            return toChannel.CloseAsync()
        }
    }
}

/// Pipes one SSH session into another, relaying all data between them.
/// @param toSession Second session to be connected via the pipe.
/// @returns A task that completes when the sessions are closed.
/// @remarks Any new channels opened from the remote side of either session will be piped into a
/// new channel in the other session. Any channels opened before connecting the session pipe,
/// or any channels opened from the local side, will not be piped.
///
/// When either of the two sessions is closed, the other session will be closed.
@ExtensionOwner(typeof(PipeExtensions))
async func (session SshSession?) PipeAsync(toSession SshSession?) {
    if session == nil {
        throw ArgumentNullException("session")
    }
    if toSession == nil {
        throw ArgumentNullException("toSession")
    }
    let endCompletion = TaskCompletionSource[Task]()
    session.Request += (sender object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
        e.ResponseTask = PipeExtensions.ForwardSessionRequestAsync(e, toSession, e.Cancellation)
        return
    }
    toSession.Request += (sender object?, e SshRequestEventArgs[SessionRequestMessage]) -> {
        e.ResponseTask = PipeExtensions.ForwardSessionRequestAsync(e, session, e.Cancellation)
        return
    }
    session.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
        if e.IsRemoteRequest {
            e.OpeningTask = PipeExtensions.ForwardChannelAsync(e, toSession, e.Cancellation)
        }
    }
    toSession.ChannelOpening += (sender object?, e SshChannelOpeningEventArgs) -> {
        if e.IsRemoteRequest {
            e.OpeningTask = PipeExtensions.ForwardChannelAsync(e, session, e.Cancellation)
        }
    }
    session.Closed += (sender object?, e SshSessionClosedEventArgs) -> {
        endCompletion.TrySetResult(PipeExtensions.ForwardSessionCloseAsync(toSession, e))
        return
    }
    toSession.Closed += (sender object?, e SshSessionClosedEventArgs) -> {
        endCompletion.TrySetResult(PipeExtensions.ForwardSessionCloseAsync(session, e))
        return
    }
    let endTask = await endCompletion.Task.ConfigureAwait(false)
    await endTask.ConfigureAwait(false)
}

/// Pipes one SSH channel into another, relaying all data between them.
/// @param toChannel Second channel to be connected via the pipe.
/// @returns A task that completes when the channels are closed.
/// @remarks When either of the two channels is closed, the other channel will be closed.
@ExtensionOwner(typeof(PipeExtensions))
async func (channel SshChannel?) PipeAsync(toChannel SshChannel?) {
    if channel == nil {
        throw ArgumentNullException("channel")
    }
    if toChannel == nil {
        throw ArgumentNullException("toChannel")
    }
    let endCompletion = TaskCompletionSource[Task]()
    var closed = false
    channel.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
        e.ResponseTask = PipeExtensions.ForwardChannelRequestAsync(e, toChannel, e.Cancellation)
        return
    }
    toChannel.Request += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
        e.ResponseTask = PipeExtensions.ForwardChannelRequestAsync(e, channel, e.Cancellation)
        return
    }
    channel.DataReceived += (sender object?, data Buffer) -> {
        let _ = PipeExtensions.ForwardDataAsync(channel, toChannel, data)
    }
    toChannel.DataReceived += (sender object?, data Buffer) -> {
        let _ = PipeExtensions.ForwardDataAsync(toChannel, channel, data)
    }
    channel.Closed += (sender object?, e SshChannelClosedEventArgs) -> {
        if !closed {
            closed = true
            endCompletion.TrySetResult(PipeExtensions.ForwardChannelCloseAsync(channel, toChannel, e))
        }
    }
    toChannel.Closed += (sender object?, e SshChannelClosedEventArgs) -> {
        if !closed {
            closed = true
            endCompletion.TrySetResult(PipeExtensions.ForwardChannelCloseAsync(toChannel, channel, e))
        }
    }
    let endTask = await endCompletion.Task.ConfigureAwait(false)
    await endTask.ConfigureAwait(false)
}
