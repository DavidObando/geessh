package GeeSsh.Algorithms

import GeeSsh

interface IKeyExchange : ISigner {
    func StartKeyExchange() Buffer;

    func DecryptKeyExchange(exchangeValue Buffer) Buffer;
}
