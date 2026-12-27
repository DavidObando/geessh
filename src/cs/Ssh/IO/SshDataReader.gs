// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.IO

import Microsoft.DevTunnels.Ssh
import System
import System.IO
import System.Text

/// Reads SSH-formatted data (bytes, integers, and strings) from a Buffer.
struct SshDataReader : IEquatable[SshDataReader] {
    private let buffer Microsoft.DevTunnels.Ssh.Buffer

    init(buffer Microsoft.DevTunnels.Ssh.Buffer) {
        this.buffer = buffer
        Position = 0
    }

    prop Buffer Microsoft.DevTunnels.Ssh.Buffer -> this.buffer
    prop Position int32
    prop Available int64 -> this.buffer.Count - Position

    func ReadBoolean() bool {
        return ReadByte() != uint8(0)
    }

    func ReadByte() uint8 {
        if Available == int64(0) {
            throw EndOfStreamException()
        }
        let value = this.buffer[Position]
        Position++
        return value
    }

    func ReadUInt32() uint32 {
        if Available < int64(4) {
            throw EndOfStreamException()
        }
        let value0 = this.buffer[Position + 0]
        let value1 = this.buffer[Position + 1]
        let value2 = this.buffer[Position + 2]
        let value3 = this.buffer[Position + 3]
        Position += 4
        let value = (uint32(value0) << 24 | uint32(value1) << 16 | uint32(value2) << 8 | uint32(value3))
        return value
    }

    func ReadUInt64() uint64 {
        if Available < int64(8) {
            throw EndOfStreamException()
        }
        let value0 = this.buffer[Position + 0]
        let value1 = this.buffer[Position + 1]
        let value2 = this.buffer[Position + 2]
        let value3 = this.buffer[Position + 3]
        let value4 = this.buffer[Position + 4]
        let value5 = this.buffer[Position + 5]
        let value6 = this.buffer[Position + 6]
        let value7 = this.buffer[Position + 7]
        Position += 8
        let value = uint64(value0) << 56 | uint64(value1) << 48 | uint64(value2) << 40 | uint64(value3) << 32 | uint64(
            value4
        ) << 24 | uint64(value5) << 16 | uint64(value6) << 8 | uint64(value7)
        return value
    }

    func ReadString(encoding Encoding?) string {
        if encoding == nil {
            throw ArgumentNullException("encoding")
        }
        var bytes = ReadBinary()
        return encoding.GetString(bytes.Array, bytes.Offset, bytes.Count)
    }

    func ReadList(encoding Encoding)[]string {
        let stringList = ReadString(encoding)
        return if stringList.Length == 0 {
            Array.Empty[string]()
        } else {
            stringList.Split(',')
        }
    }

    func ReadBigInt(lengthInBits bool = false) BigInt {
        var length = ReadUInt32()
        if lengthInBits {
            length = (length + uint32(7)) / uint32(8)
        }
        var data = ReadBinary(length)
        if data.Count == 0 {
            return BigInt.Zero
        } else if lengthInBits {
            return BigInt.FromByteArray(data.ToArray(), unsigned: true)
        } else {
            return BigInt(data)
        }
    }

    func ReadBinary() Microsoft.DevTunnels.Ssh.Buffer {
        let length = ReadUInt32()
        if Available < int64(length) {
            throw EndOfStreamException()
        }
        return ReadBinary(length)
    }

    func ReadBinary(length uint32) Microsoft.DevTunnels.Ssh.Buffer {
        let data = this.buffer.Slice(Position, int32(length))
        Position += int32(length)
        return data
    }

    func Equals(other SshDataReader) bool {
        var other = other
        return this.buffer.Equals(other.Buffer)
    }

    override func Equals(obj object?) bool -> obj is SshDataReader other && Equals(other)

    override func GetHashCode() int32 -> this.buffer.GetHashCode()
}

func (left SshDataReader) operator == (right SshDataReader) bool {
    var left = left
    return left.Equals(right)
}

func (left SshDataReader) operator != (right SshDataReader) bool -> !(left == right)
