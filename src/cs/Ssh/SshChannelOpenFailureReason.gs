// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import System.ComponentModel

enum SshChannelOpenFailureReason {
    None,
    AdministrativelyProhibited,
    ConnectFailed,
    UnknownChannelType,
    ResourceShortage
}
