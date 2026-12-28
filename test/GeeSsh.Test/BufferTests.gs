package GeeSsh.Test

import GeeSsh
import System
import System.Collections.Generic
import System.Numerics
import Xunit

open class BufferTests {
    @Fact
    func EqualBuffersHaveEqualHashCodes() {
        let original = GeeSsh.Buffer.From([]uint8{1, 2, 3, 4, 5})
        let copy = original.Copy()
        Assert.True(original.Equals(copy))
        Assert.Equal(original.GetHashCode(), copy.GetHashCode())

        let dictionary = Dictionary[GeeSsh.Buffer, int32]()
        dictionary[original] = 1
        Assert.True(dictionary.ContainsKey(copy))
    }

    @Fact
    func EqualBufferSlicesHaveEqualHashCodes() {
        let slice = GeeSsh.Buffer.From([]uint8{9, 9, 1, 2, 3, 9}).Slice(2, 3)
        let other = GeeSsh.Buffer.From([]uint8{1, 2, 3})
        Assert.True(slice.Equals(other))
        Assert.Equal(slice.GetHashCode(), other.GetHashCode())
    }

    @Fact
    func EqualBigIntsHaveEqualHashCodes() {
        let a = cast[BigInt](BigInteger(123456789))
        let b = cast[BigInt](BigInteger(123456789))
        Assert.True(a.Equals(b))
        Assert.Equal(a.GetHashCode(), b.GetHashCode())

        let set = HashSet[BigInt]()
        set.Add(a)
        Assert.True(set.Contains(b))
    }
}
