// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

/// Defines the connection progress events that are reported.
enum Progress {
    OpeningClientConnectionToRelay,
    OpenedClientConnectionToRelay,
    OpeningHostConnectionToRelay,
    OpenedHostConnectionToRelay,
    OpeningSshSessionConnection,
    OpenedSshSessionConnection,
    StartingProtocolVersionExchange,
    CompletedProtocolVersionExchange,
    StartingKeyExchange,
    CompletedKeyExchange,
    StartingSessionAuthentication,
    CompletedSessionAuthentication
}
