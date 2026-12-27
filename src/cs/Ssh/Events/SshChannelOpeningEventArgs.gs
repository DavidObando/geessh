// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Events

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Messages
import System
import System.Diagnostics
import System.Threading
import System.Threading.Tasks

/// Event raised by an `SshSession` when a channel is opening.
@DebuggerDisplay("{ToString(),nq}")
@DebuggerStepThrough
open class SshChannelOpeningEventArgs {
    init(
        request ChannelOpenMessage,
        channel SshChannel,
        isRemoteRequest bool,
        cancellation CancellationToken = default(CancellationToken)
    ) {
        Request = request
        Channel = channel ?? throw ArgumentNullException("channel")
        IsRemoteRequest = isRemoteRequest
        Cancellation = cancellation
    }

    /// Gets the message that requested the channel.
    prop Request ChannelOpenMessage {
        get;
    }

    /// The channel that is opening.
    prop Channel SshChannel {
        get;
    }

    /// True if the channel was requested by the remote side; false if by the local side.
    prop IsRemoteRequest bool {
        get;
    }

    /// Gets a cancellation token that could be used to cancel async handling of channel opening.
    prop Cancellation CancellationToken {
        get;
        internal set;
    }

    /// Gets or sets an optional task that blocks opening the channel until the task is completed.
    /// An event-handler may assign a task to this property to handle the channel opening
    /// as an asynchronous operation. The task result must be an instance of
    /// (cref:ChannelOpenConfirmationMessage), (cref:ChannelOpenFailureMessage),
    /// or a subclass of one of those.
    prop OpeningTask Task[ChannelMessage]?

    /// Specifies a reason that the channel could not be opened.
    /// @remarks The handler of this event can optionally block the channel by setting
    /// a failure reason. If the event is not handled or the reason remains
    /// `None` then the channel is allowed to open.
    prop FailureReason SshChannelOpenFailureReason

    /// Optional message to go along with a failure reason.
    prop FailureDescription string?

    open override func ToString() string {
        return "$Channel $FailureReason"
    }
}
