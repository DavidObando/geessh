// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Tcp

import Microsoft.DevTunnels.Ssh.Messages
import System.Threading.Tasks

internal class DefaultPortForwardMessageFactory : IPortForwardMessageFactory {
    func CreateRequestMessageAsync(port int32) Task[PortForwardRequestMessage] -> Task.FromResult(
        PortForwardRequestMessage()
    )

    func CreateSuccessMessageAsync(port int32) Task[PortForwardSuccessMessage] -> Task.FromResult(
        PortForwardSuccessMessage()
    )

    func CreateChannelOpenMessageAsync(port int32) Task[PortForwardChannelOpenMessage] -> Task.FromResult(
        PortForwardChannelOpenMessage()
    )
}
