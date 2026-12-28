package GeeSsh.Messages

import System.ComponentModel

enum SshChannelOpenFailureReason {
    None,
    AdministrativelyProhibited,
    ConnectFailed,
    UnknownChannelType,
    ResourceShortage
}
