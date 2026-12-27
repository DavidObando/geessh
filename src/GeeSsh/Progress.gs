// Copyright (c) Microsoft. All rights reserved.

package GeeSsh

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
