# GeeSsh
A Secure Shell (SSH2) client and server protocol implementation for .NET, written in
[G#](https://github.com/DavidObando/gsharp). This is a port of
[microsoft/dev-tunnels-ssh](https://github.com/microsoft/dev-tunnels-ssh); see the
[repository README](../../README.md) for details.

## Feature Highlights
 - SSH over any .NET Stream (including but not limited to a TCP socket stream)
 - Configurable, extensible, negotiated algorithms for key-exchange, encryption,
   integrity (HMAC), and public-key authentication
 - Channel multiplexing, with ability to stream data to/from channels
 - Extensibility for handling custom session requests and channel requests
 - Compatible with common SSH software. (Tested against OpenSSH.)

## Requirements
This library targets the following .NET versions:
 - .NET 11

It supports Windows, Mac, and Linux.

The **AES-GCM** cipher algorithm is preferred when the platform supports it
(`System.Security.Cryptography.AesGcm.IsSupported`). If the platform or the other
side does not support it, then other cipher and MAC algorithms (AES-CTR, SHA2-ETM)
are used instead.

### OS Requirements
Crypto algorithms work across all .NET Core platforms: Windows, Mac, and Linux.
On Windows the .NET Core crypto implementations bind to
[CNG](https://docs.microsoft.com/en-us/windows/win32/seccng/cng-features) via
`ncrypt.dll`. On Mac and Linux, .NET Core uses OpenSSL.

Use of ECDH on Windows requires a capability (`BCRYPT_KDF_RAW_SECRET`) that is
only available starting in Windows 10. The ECDH algorithm will be automatically
disabled on older Windows versions, so negotiation will fall back to regular
DH. _Note proper Windows version detection for ECDH may require an
[application manifest](../../bench/GeeSsh.Benchmark/app.manifest)._

## Basic Examples
Note these examples depend on the `SshClient` and `SshServer` classes
available in the separate [`GeeSsh.Tcp` package](../GeeSsh.Tcp/README.md).

### Client example
This example connects to an SSH server at a specified host and port,
authenticates using a username and password, and executes a command.

```gsharp
let client = SshClient(SshSessionConfiguration.Default, TraceSource("SshClient"))
let session = await client.OpenSessionAsync(host, port)

// Handle server public key authentication.
session.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
    e.AuthenticationTask = Task.Run(
        () -> {
            // TODO: Validate the server's public key.
            // Return nil if validation failed.
            let hostKey = e.PublicKey

            let serverIdentity = ClaimsIdentity()
            return cast[ClaimsPrincipal?](ClaimsPrincipal(serverIdentity))
        }
    )
}

let credentials = SshClientCredentials(username, password)
if !(await session.AuthenticateAsync(credentials)) {
    throw Exception("Authentication failed.")
}

// Open a channel, send a command, and read the command result.
let channel = await session.OpenChannelAsync()
let commandAuthorized = await channel.RequestAsync(CommandRequestMessage("example command"))
if commandAuthorized {
    using let channelStream = SshStream(channel)
    let result = await StreamReader(channelStream).ReadToEndAsync()
    Console.WriteLine(result)
}
await channel.CloseAsync()
```

### Server example
This example runs an SSH server listening on a specified port,
authenticates clients when they connect, and processes command requests.
```gsharp
let server = SshServer(SshSessionConfiguration.Default, TraceSource("SshServer"))

// Generate a host key and use it for server authentication.
let hostKey = SshAlgorithms.PublicKey.ECDsaSha2Nistp384.GenerateKeyPair()
server.Credentials = []IKeyPair{hostKey}

// Handle client authentication.
server.SessionAuthenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
    let authenticationType = e.AuthenticationType
    e.AuthenticationTask = Task.Run(
        () -> {
            // TODO: Depending on the authentication type, validate the client's public key
            // or password, available on the event object. Return nil if validation failed.
            let userIdentity = ClaimsIdentity([]Claim{Claim(ClaimTypes.NameIdentifier, e.Username!!)})
            return cast[ClaimsPrincipal?](ClaimsPrincipal(userIdentity))
        }
    )
}

// Handle channel command requests.
server.ChannelRequest += (sender object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
    let channel = sender as SshChannel
    if channel == nil {
        return
    }

    if e.RequestType == ChannelRequestTypes.Command {
        let commandRequest = e.Request.ConvertTo[CommandRequestMessage]()
        let command = commandRequest.Command

        // TODO: Check if command is authorized for the authenticated client
        // using identity/claims of the principal.
        e.IsAuthorized = e.Principal != nil

        Task.Run(
            () -> {
                using let channelStream = SshStream(channel)
                // TODO: Execute the command (asynchronously) and
                // send results back over the stream.
                let channelWriter = StreamWriter(channelStream)
                channelWriter.WriteLine("example result")
            }
        )
    }
}

await server.AcceptSessionsAsync(port)
```

## Extensibility
This library prioritizes flexiblity over completeness; if something SSH-related
is not implemented directly in the library, there is generally a way to plug in
that support without changing the library itself.

### Algorithms
Algorithms for an SSH session can be configured using an instance of the
`SshSessionConfiguration` class. Additional built-in or external algorithms may
be added to the collections on the session configuration.

A set of common algorithms for key-exchange, encryption, HMAC, and public-key
auth are built-in, exposed via the `SshAlgorithms` class. A subset of those
(the most secure ones) are enabled in `SshSessionConfiguration.Default`.

### Authentication
Two-way authentication is supported. A server or client MUST handle the
`Session.Authenticating` event to confirm authentication, otherwise
authentication fails. For public keys, the library takes care of verifying
the signature (that proves the other side possesses the corresponding private
key). Then it's up to the event-handler to validate that the public key matches
an external list of known keys for the host or user. (Or in the case of
password authentication it must validate that the user's password is correct).

### Key management
The library does not implement any key-management scheme, though it can import
and export RSA and EC keys in many formats -- see the static methods on the
`KeyPair` class. It is up to the application to ensure exported keys are
protected with appropriate access controls (e.g. file permissions).

Note the key import/export functionality is published as a separate `GeeSsh.Keys`
assembly and NuGet package.

### Messages
Most of the standard SSH messages have corresponding `Message` subclasses. It
is possible to define custom message subclasses and send them over a session
or channel. For example a custom channel request may extend the
`ChannelRequestMessage` with additional fields. Register custom message types
that the session must create when receiving them with
`SshSessionConfiguration.AddMessage`; that is required in trimmed and NativeAOT
apps.

### Services
Custom services can be added to the server-side or client-side session
configuration with `SshSessionConfiguration.AddService`, to be automatically
activated for handling incoming session or channel requests. Use `AddService`
rather than adding types directly to `Services`; that is required in trimmed
and NativeAOT apps. See documentation on the `SshService` abstract base class
for details. Or see code in the port-forwarding package that is built on
this extensibility mechanism.

### Requests / Commands
A client or server can handle `Session.Request` or `Channel.Request` events to
process requests that are not otherwise handled by services. Depending on the
request type, the request object can be converted to a particular (custom)
subclass of `SessionRequestMessage` or `ChannelRequestMessage` to obtain
structured request details. Execution of the request may result in a brief
response followed by closing the channel (as with a `CommandRequestMessage`),
or a long-running two-way conversation (as with a `ShellRequestMessage`).

## Piping
An SSH server can create a "pipe" between two sessions connected to the same
server, to support a "relay" scenario. Once two sessions are connected by a
pipe, messages sent by one client will be forwarded by the server so that
they are received by the other client. This includes:
 - Session requests
 - Channel open requests
 - Channel requests
 - Channel data
 - Channel end
 - Session end

Note a pair of connected pipes is not _end-to-end_ encrypted: each session is
still independently authenticated and encrypted, so the server must decrypt
and re-encrypt messages when forwarding.

Use the `PipeAsync()` extension method on `SshSession` to start piping.

## Future work

### Compression
Currently only the "none" compression algorithm is implemented. It should be
straightforward to add support for the "zlib" compression algorithm, though
compression at the SSH protocol level is generally considered to have limited
value in most scenarios.

### Shell / terminal support
The library doesn't currently offer built-in support for executing commands
or starting a persistent shell in the host operating system on the server
side, or for integrating with a terminal on the client side.

## Acknowledgements
Significant portions of the code in this library were originally derived from
the [FxSsh project](https://github.com/Aimeast/FxSsh), though most of that
has been heavily modified, refactored, and expanded. Smaller snippets were
also borrowed from the [SSH.NET project](https://github.com/sshnet/SSH.NET).
