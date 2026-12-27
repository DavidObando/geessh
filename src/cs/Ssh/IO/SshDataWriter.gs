// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.IO

import Microsoft.DevTunnels.Ssh
import System
import System.Text

/// Writes SSH-formatted data (bytes, integers, and strings) to a Buffer.
struct SshDataWriter : IEquatable[SshDataWriter] {
    private var buffer Microsoft.DevTunnels.Ssh.Buffer

    init(buffer Microsoft.DevTunnels.Ssh.Buffer) {
        this.buffer = buffer
        Position = 0
    }

    prop Buffer Microsoft.DevTunnels.Ssh.Buffer -> this.buffer
    prop Position int32

    func Write(value bool) {
        Write(
            if value {
                uint8(1)
            } else {
                uint8(0)
            }
        )
    }

    func Write(value uint8) {
        Microsoft.DevTunnels.Ssh.Buffer.Expand(&this.buffer, Position + 1)
        this.buffer[Position] = value
        Position++
    }

    func Write(value uint32) {
        Microsoft.DevTunnels.Ssh.Buffer.Expand(&this.buffer, Position + 4)
        this.buffer[Position + 0] = uint8((value >> 24))
        this.buffer[Position + 1] = uint8((value >> 16))
        this.buffer[Position + 2] = uint8((value >> 8))
        this.buffer[Position + 3] = uint8((value >> 0))
        Position += 4
    }

    func Write(value uint64) {
        Microsoft.DevTunnels.Ssh.Buffer.Expand(&this.buffer, Position + 8)
        this.buffer[Position + 0] = uint8((value >> 56))
        this.buffer[Position + 1] = uint8((value >> 48))
        this.buffer[Position + 2] = uint8((value >> 40))
        this.buffer[Position + 3] = uint8((value >> 32))
        this.buffer[Position + 4] = uint8((value >> 24))
        this.buffer[Position + 5] = uint8((value >> 16))
        this.buffer[Position + 6] = uint8((value >> 8))
        this.buffer[Position + 7] = uint8((value >> 0))
        Position += 8
    }

    func Write(str string?, encoding Encoding?) {
        if str == nil {
            throw ArgumentNullException("str")
        }
        if encoding == nil {
            throw ArgumentNullException("encoding")
        }
        let bytes = encoding.GetBytes(str)
        WriteBinary(bytes)
    }

    func Write(list[]?string, encoding Encoding) {
        Write(
            if list != nil {
                string.Join(",", list)
            } else {
                string.Empty
            },
            encoding
        )
    }

    func Write(value BigInt, lengthInBits bool = false) {
        var value = value
        var data = value.ToBuffer()
        if data.Count == 1 && data[0] == uint8(0) {
            Write(0U)
        } else if lengthInBits {
            // When length is in bits, the bigint is written as unsigned (so no extra leading zero).
            if data[0] == uint8(0) {
                data = data.Slice(1, data.Count - 1)
            }
            var length = uint32((data.Count - 1)) * uint32(8)
            var b = data[0]
            while b > uint8(0) {
                length++
                b >>= 1
            }
            Write(length)
            Write(data)
        } else {
            WriteBinary(data)
        }
    }

    func Write(data Microsoft.DevTunnels.Ssh.Buffer) {
        var data = data
        Microsoft.DevTunnels.Ssh.Buffer.Expand(&this.buffer, Position + data.Count)
        data.CopyTo(this.buffer, Position)
        Position += data.Count
    }

    func WriteBinary(data Microsoft.DevTunnels.Ssh.Buffer) {
        var data = data
        Microsoft.DevTunnels.Ssh.Buffer.Expand(&this.buffer, Position + 4 + data.Count)
        Write(uint32(data.Count))
        data.CopyTo(this.buffer, Position)
        Position += data.Count
    }

    func WriteRandom(count int32) {
        Microsoft.DevTunnels.Ssh.Buffer.Expand(&this.buffer, Position + count)
        SshAlgorithms.Random.GetBytes(this.buffer.Slice(Position, count))
        Position += count
    }

    internal func WriteRaw(data Microsoft.DevTunnels.Ssh.Buffer) {
        var data = data
        Microsoft.DevTunnels.Ssh.Buffer.Expand(&this.buffer, Position + data.Count)
        data.CopyTo(this.buffer, Position)
        Position += data.Count
    }

    func ToBuffer() Microsoft.DevTunnels.Ssh.Buffer {
        return this.buffer.Slice(0, Position)
    }

    func Equals(other SshDataWriter) bool {
        var other = other
        return this.buffer.Equals(other.Buffer)
    }

    override func Equals(obj object?) bool -> obj is SshDataWriter other && Equals(other)

    override func GetHashCode() int32 -> this.buffer.GetHashCode()

    shared {
        internal func Write(buffer Microsoft.DevTunnels.Ssh.Buffer, offset int32, value uint32) {
            var buffer = buffer
            buffer[offset + 0] = uint8((value >> 24))
            buffer[offset + 1] = uint8((value >> 16))
            buffer[offset + 2] = uint8((value >> 8))
            buffer[offset + 3] = uint8((value >> 0))
        }
    }
}

func (left SshDataWriter) operator == (right SshDataWriter) bool {
    var left = left
    return left.Equals(right)
}

func (left SshDataWriter) operator != (right SshDataWriter) bool -> !(left == right)
