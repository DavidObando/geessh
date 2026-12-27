// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Events

import Microsoft.DevTunnels.Ssh.Messages
import System
import System.Diagnostics
import System.Security.Claims
import System.Threading
import System.Threading.Tasks

@DebuggerDisplay("{ToString(),nq}")
@DebuggerStepThrough
open class SshRequestEventArgs[T SshMessage] {
    init(
        requestType string,
        request T,
        principal ClaimsPrincipal?,
        cancellation CancellationToken = default(CancellationToken)
    ) {
        RequestType = requestType
        Request = request
        Principal = principal
        Cancellation = cancellation
    }

    /// Gets the specific type of request.
    /// @remarks This may be used to convert the request message to a more specific message type.
    prop RequestType string {
        get;
    }

    prop Request T {
        get;
    }

    /// Gets the principal for the session that made the request, or null if the session
    /// is not authenticated.
    /// @remarks Claims on the principal may be used to decide whether the request
    /// should be authorized or not.
    prop Principal ClaimsPrincipal? {
        get;
    }

    /// An event handler sets this to true if the request is valid and authorized.
    /// @remarks Authorization decisions may rely on claims in the authenticated (cref:Principal).
    ///
    ///
    /// For async response handling, use (cref:ResponseTask) instead.
    prop IsAuthorized bool

    /// Gets or sets a task to be filled in by the event handler for async request processing.
    /// @remarks An async request handler must set this value to a task that resolves to a
    /// success or failure message.
    prop ResponseTask Task[SshMessage]?

    /// Gets or sets an action to be invoked AFTER any response message has been sent.
    /// (The continuation will be invoked even if a response was not requested.)
    /// @remarks This enables a request handler to ensure additional messages are sequenced after the
    /// response message.
    prop ResponseContinuation(async (SshMessage) -> void)?

    /// Gets a token that is cancelled if the session ends before the async response task
    /// completes.
    prop Cancellation CancellationToken {
        get;
        internal set;
    }

    open override func ToString() string {
        return "RequestType: $RequestType" +
            (
            if Request != nil {
                ", Request: $Request"
            } else {
                string.Empty
            }
        )
    }
}
