// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import Microsoft.DevTunnels.Ssh

interface IKeyExchange : ISigner {
    func StartKeyExchange() Buffer;

    func DecryptKeyExchange(exchangeValue Buffer) Buffer;
}
