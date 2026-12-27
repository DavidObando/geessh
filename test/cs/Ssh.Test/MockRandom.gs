package Microsoft.DevTunnels.Ssh.Test

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import System.Collections.Generic
import Xunit

internal class MockRandom : IRandom {
    private var valueIndex int32

    init(values ...Buffer) {
        Values = List[Buffer]()
        Values.AddRange(values)
    }

    prop Values List[Buffer] {
        get;
    }

    func GetBytes(buffer Buffer) {
        Assert.True(valueIndex < Values.Count)
        Assert.Equal(Values[valueIndex].Count, buffer.Count)
        Values[valueIndex].CopyTo(buffer)
        valueIndex++
    }
}
