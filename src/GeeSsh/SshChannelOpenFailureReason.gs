// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Messages

import System.ComponentModel

enum SshChannelOpenFailureReason {
    None,
    AdministrativelyProhibited,
    ConnectFailed,
    UnknownChannelType,
    ResourceShortage
}
