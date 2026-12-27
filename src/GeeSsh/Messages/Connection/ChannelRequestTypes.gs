// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Messages

shared class ChannelRequestTypes {
    const Command string = "exec"
    const Shell string = "shell"
    const Terminal string = "pty-req"
    const Signal string = "signal"
    const ExitSignal string = "exit-signal"
    const ExitStatus string = "exit-status"
}
