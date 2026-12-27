// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Events

import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.Messages
import System
import System.Collections.Generic
import System.Diagnostics
import System.Security.Claims
import System.Threading
import System.Threading.Tasks

/// Indicates the type of authentication being requested by an SSH client or server when an
/// (cref:SshSession.Authenticating) event is raised.
/// @seealso SshAuthenticatingEventArgs
enum SshAuthenticationType {
    ClientNone,
    ClientHostBased,
    ClientPassword,
    ClientPublicKeyQuery,
    ClientPublicKey,
    ClientInteractive,
    ServerPublicKey = 10
}

/// Arguments for the (cref:SshSession.Authenticating) event that is raised when a client
/// or server is requesting authentication.
/// @remarks See (cref:SshAuthenticationType) for a description of the different authentication
/// methods and how they map to properties in this event-args object.
///
/// After validating the credentials, the event handler must set the
/// (cref:AuthenticationTask) property to a task that resolves to a principal object
/// to indicate successful authentication. That principal will then be associated with the
/// session as the (cref:SshSession.Principal) property.
@DebuggerDisplay("{ToString(),nq}")
@DebuggerStepThrough
open class SshAuthenticatingEventArgs {
    init(
        authenticationType SshAuthenticationType,
        username string? = nil,
        password string? = nil,
        publicKey IKeyPair? = nil,
        clientHostname string? = nil,
        clientUsername string? = nil,
        cancellation CancellationToken = default(CancellationToken)
    ) {
        let Validate = func (
            usernameRequired bool = false,
            passwordRequired bool = false,
            publicKeyRequired bool = false,
            clientHostnameRequired bool = false,
            clientUsernameRequired bool = false
        ) bool {
            // This is intentionally not checking for empty strings. The authentication handler
            // should determine whether any non-null string values are valid.
            if (username != nil) != usernameRequired {
                return false
            }
            if (password != nil) != passwordRequired {
                return false
            }
            if (publicKey != nil) != publicKeyRequired {
                return false
            }
            if (clientHostname != nil) != clientHostnameRequired {
                return false
            }
            if (clientUsername != nil) != clientUsernameRequired {
                return false
            }
            return true
        }
        if !(
            switch authenticationType {
                case SshAuthenticationType.ClientNone: Validate(true)
                case SshAuthenticationType.ClientHostBased: Validate(true, false, true, true, true)
                case SshAuthenticationType.ClientPassword: Validate(true, true)
                case SshAuthenticationType.ClientPublicKeyQuery: Validate(
                    usernameRequired: true,
                    publicKeyRequired: true
                )
                case SshAuthenticationType.ClientPublicKey: Validate(usernameRequired: true, publicKeyRequired: true)
                case SshAuthenticationType.ServerPublicKey: Validate(publicKeyRequired: true)
                default: throw ArgumentException(
                    "Invalid authentication type: $authenticationType",
                    "authenticationType"
                )
            }
        ) {
            throw ArgumentException("Invalid arguments for authentication type: $authenticationType")
        }
        AuthenticationType = authenticationType
        Username = username
        Password = password
        PublicKey = publicKey
        ClientHostname = clientHostname
        ClientUsername = clientUsername
        Cancellation = cancellation
    }

    init(
        authenticationType SshAuthenticationType,
        username string?,
        infoRequest AuthenticationInfoRequestMessage?,
        infoResponse AuthenticationInfoResponseMessage?,
        cancellation CancellationToken = default(CancellationToken)
    ) {
        if authenticationType != SshAuthenticationType.ClientInteractive {
            throw ArgumentException("Authentication type ${SshAuthenticationType.ClientInteractive} expected.")
        }
        AuthenticationType = authenticationType
        Username = username
        InfoRequest = infoRequest
        InfoResponse = infoResponse
        Cancellation = cancellation
    }

    /// Indicates the type of authentication being requested, which determines which credential
    /// properties are valid.
    prop AuthenticationType SshAuthenticationType {
        get;
    }

    /// Gets the client's username on the server; valid for client password authentication, client
    /// public-key authentication, or client host-based authentication.
    prop Username string? {
        get;
    }

    /// Gets the client's password for the server; valid only for client password authentication.
    prop Password string? {
        get;
    }

    /// Gets the server or client public key; valid for server authentication, client public-key
    /// authentication, or client host-based authentication.
    prop PublicKey IKeyPair? {
        get;
    }

    /// Gets the client's host name; only valid for host-based authentication.
    prop ClientHostname string? {
        get;
    }

    /// Gets the client's username on their client host; only valid for host-based authentication.
    prop ClientUsername string? {
        get;
    }

    /// Gets or sets a request for more information for interactive authentication.
    /// @remarks The server may set this property when handling an interactive authenticating event to
    /// prompt
    /// for information/credentials. The client may read this property when handling an interactive
    /// authenticating event to determine what prompts to show and what information is requested.
    prop InfoRequest AuthenticationInfoRequestMessage?

    /// Gets or sets the client's responses to interactive prompts; valid only for interactive
    /// authentication when information was previously requested via (cref:InfoRequest).
    prop InfoResponse AuthenticationInfoResponseMessage?

    /// Gets a token that is cancelled if the session ends before the authentication handler
    /// completes.
    prop Cancellation CancellationToken {
        get;
        internal set;
    }

    /// Gets or sets a task to be filled in by the event handler to indicate whether async
    /// authentication is successful.
    /// @remarks The authentication event handler must set this value to a task that resolves to a non-null
    /// principal object to indicate successful authentication of the server or client. Either a
    /// null task or a task that resolves to null indicates an authentication failure.
    prop AuthenticationTask Task[ClaimsPrincipal?]?

    open override func ToString() string {
        if InfoRequest != nil {
            return "Info request: ${InfoRequest!!.Name}"
        } else if InfoResponse != nil {
            return "Username: $Username, Info response"
        } else if Username != nil {
            return "Username: $Username, Key: ${PublicKey?.KeyAlgorithmName ?? "password"}"
        } else {
            return "Key: ${PublicKey?.KeyAlgorithmName ?? "password"}"
        }
    }
}
