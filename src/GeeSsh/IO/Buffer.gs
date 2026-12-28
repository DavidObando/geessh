// Copyright (c) Microsoft. All rights reserved.

package GeeSsh

import System
import System.Collections
import System.Collections.Generic
import System.Diagnostics
import System.Globalization
import System.Linq
import System.Text

/// Represents a segment of a byte array.
/// @remarks This structure is similar to ArraySegment<byte>, with several additional
/// conveniences.
@DebuggerDisplay("{ToString(),nq}")
struct Buffer : IEquatable[Buffer], ICollection[uint8] {
    private let array[]uint8

    private init(array[]uint8, offset int32, count int32) {
        this.array = array
        this.Offset = offset
        this.Count = count
    }

    convenience init(size int32) {
        init([size]uint8, 0, size)
    }

    prop Array[]uint8 -> this.array ?? EmptyArray

    prop Offset int32 {
        get;
    }

    prop Count int32 {
        get;
    }

    private prop(ICollection[uint8]) IsReadOnly bool -> false

    prop this[index int32]uint8 {
        get -> Array[Offset + index]
        set -> Array[Offset + index] = value
    }

    func Slice(offset int32, count int32) Buffer {
        if offset + count > Count {
            throw ArgumentOutOfRangeException("count", "Slice is outside the bounds of the buffer.")
        }
        return Buffer(Array, Offset + offset, count)
    }

    func CopyTo(other Buffer, otherOffset int32 = 0) {
        var other = other
        if other.Count - otherOffset < Count {
            throw ArgumentException("Destination buffer is too small.", "other")
        }
        Array.Copy(Array, Offset, other.Array, other.Offset + otherOffset, Count)
    }

    func Copy() Buffer {
        let newBuffer = Buffer(Count)
        CopyTo(newBuffer)
        return newBuffer
    }

    /// Gets the buffer data as a byte array. If the buffer does not cover the whole array,
    /// this may be a copy of the buffer's array segment.
    func ToArray()[]uint8 {
        if this.Offset == 0 && this.Count == this.Array.Length {
            return Array
        }
        return Copy().Array
    }

    prop Span Span[uint8] -> Span[uint8](Array, Offset, Count)
    prop Memory Memory[uint8] -> Memory[uint8](Array, Offset, Count)

    func operator implicit(buffer Buffer) Span[uint8] {
        var buffer = buffer
        return buffer.Span
    }

    func operator implicit(buffer Buffer) Memory[uint8] {
        var buffer = buffer
        return buffer.Memory
    }

    func operator implicit(array[]uint8) Buffer {
        return Buffer.From(array ?? Array.Empty[uint8]())
    }

    override func Equals(obj object?) bool {
        return obj is Buffer otherBuffer && Equals(otherBuffer)
    }

    /// Performs a comparison between two buffers in length-constant time.
    /// @remarks Prevents timing attacks by always comparing the whole sequence even when the answer
    /// could have been determined after only comparing a portion of the sequence.
    func Equals(other Buffer) bool {
        var other = other
        if Count != other.Count {
            // Buffers are different sizes.
            return false
        }
        if Array == other.Array && Offset == other.Offset {
            // A buffer instance is being compared to itself.
            return true
        }
        var equal = true
        let end = Count + Offset
        {
            var i = Offset
            var j = other.Offset
            while i < end {
                equal &= (Array[i] == other.Array[j])
                i++
                j++
            }
        }
        return equal
    }

    /// Computes a hash code from the buffer contents, consistent with `Equals`.
    override func GetHashCode() int32 {
        var hash = HashCode()
        hash.AddBytes(ReadOnlySpan[uint8](Array, Offset, Count))
        return hash.ToHashCode()
    }

    private func (ICollection[uint8]) Add(item uint8) {
        throw NotSupportedException()
    }

    private func (ICollection[uint8]) Remove(item uint8) bool {
        throw NotSupportedException()
    }

    private func (ICollection[uint8]) Clear() {
        throw NotSupportedException()
    }

    private func (ICollection[uint8]) Contains(item uint8) bool {
        return Array.Skip(Offset).Take(Count).Contains(item)
    }

    private func (ICollection[uint8]) CopyTo(array[]uint8, arrayIndex int32) {
        Array.Copy(Array, Offset, array, arrayIndex, Count)
    }

    func GetEnumerator() IEnumerator[uint8] {
        return Array.Skip(Offset).Take(Count).GetEnumerator()
    }

    private func (IEnumerable) GetEnumerator() IEnumerator {
        return GetEnumerator()
    }

    func Clear() {
        Array.Clear(Array, Offset, Count)
    }

    func ToBase64() string {
        return Convert.ToBase64String(Array, Offset, Count)
    }

    /// Formats a byte buffer using the same format as OpenSSH,
    /// useful for debugging and comparison in logs.
    override func ToString() string {
        return ToString("Buffer")
    }

    func ToString(name string) string {
        let s = StringBuilder()
        s.AppendFormat(CultureInfo.InvariantCulture, "{0}[{1}] ({2})", name, Count, Crc32(this))
        s.AppendLine()
        let max = Math.Min(4096, Count)
        for var lineOffset = 0; lineOffset < max; lineOffset += 16 {
            s.AppendFormat(CultureInfo.InvariantCulture, "{0:d4}:", lineOffset)
            for var i = lineOffset; i < lineOffset + 16; i++ {
                if i < max {
                    s.AppendFormat(CultureInfo.InvariantCulture, " {0:x2}", this[i])
                } else {
                    s.Append("   ")
                }
            }
            s.Append("  ")
            for var i = lineOffset; i < lineOffset + 16; i++ {
                if i < max {
                    let c = char(this[i])
                    s.Append(
                        if c > ' ' && c <= char(127) {
                            c
                        } else {
                            '.'
                        }
                    )
                } else {
                    s.Append(' ')
                }
            }
            s.AppendLine()
        }
        if max < Count {
            s.AppendLine("...")
        }
        return s.ToString()
    }

    shared {
        private let EmptyArray[]uint8 = Array.Empty[uint8]()
        let Empty Buffer = default(Buffer)
        func From(array[]uint8) Buffer -> From(array, 0, array?.Length ?? 0)

        func From(array[]?uint8, offset int32, count int32) Buffer {
            if array == nil {
                throw ArgumentNullException("array")
            }
            if offset < 0 || offset > array.Length {
                throw ArgumentOutOfRangeException("offset")
            }
            if count < 0 || offset + count > array.Length {
                throw ArgumentOutOfRangeException("count")
            }
            return Buffer(array, offset, count)
        }

        func FromBase64(base64 string) Buffer {
            let bytes = Convert.FromBase64String(base64)
            return Buffer(bytes, 0, bytes.Length)
        }

        func Expand(ref buffer Buffer, minimumSize int32) {
            const maxSize = 1 << 20 // 1 MB
            if buffer.Count < minimumSize {
                var newSize = Math.Max(512, buffer.Count * 2)
                while newSize < minimumSize {
                    newSize *= 2
                }
                if newSize > maxSize {
                    throw SshConnectionException("Exceeded buffer size limit.", SshDisconnectReason.ProtocolError)
                }
                let newBuffer = Buffer(newSize)
                buffer.CopyTo(newBuffer)
                buffer = newBuffer
            }
        }

        func Concat(left Buffer, right Buffer) Buffer {
            var left = left
            var right = right
            if left.Count == 0 {
                return right
            }
            if right.Count == 0 {
                return left
            }
            let result = Buffer(left.Count + right.Count)
            left.CopyTo(result, 0)
            right.CopyTo(result, left.Count)
            return result
        }

        private func MakeCrcTable()[]uint32 {
            var c uint32
            let table = [256]uint32
            for var n uint32 = uint32(0); n < uint32(256); n++ {
                c = n
                for var k uint32 = uint32(0); k < uint32(8); k++ {
                    c = uint32(
                        (
                            if (c & uint32(1)) != uint32(0) {
                                0xedb88320U ^ (c >> 1)
                            } else {
                                c >> 1
                            }
                        )
                    )
                }
                table[n] = c
            }
            return table
        }

        private var crcTable[]?uint32

        private func Crc32(data Buffer) string {
            var data = data
            if crcTable == nil {
                crcTable = MakeCrcTable()
            }
            var crc = uint32.MaxValue
            for var i = 0; i < data.Count; i++ {
                crc = (crc >> 8) ^ crcTable!![(crc ^ uint32(data[i])) & uint32(0xff)]
            }
            let result = (int64(crc) ^ int64(-1)) >> 0 & int64(0xFFFFFFFFU)
            return result.ToString("X8", CultureInfo.InvariantCulture)
        }
    }
}

func (left Buffer) operator == (right Buffer) bool {
    var left = left
    return left.Equals(right)
}

func (left Buffer) operator != (right Buffer) bool {
    return !(left == right)
}

func (left Buffer) operator + (right Buffer) Buffer -> Buffer.Concat(left, right)
