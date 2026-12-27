// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.IO

import Microsoft.DevTunnels.Ssh
import System
import System.Collections.Generic
import System.Globalization
import System.Linq
import System.Security.Cryptography

/// Writes data in DER (Distinguished Encoding Rules) format.
/// @remarks Reference: https://letsencrypt.org/docs/a-warm-welcome-to-asn1-and-der/
/// Reference: http://luca.ntop.org/Teaching/Appunti/asn1.html
struct DerWriter : IEquatable[DerWriter] {
    private var buffer Microsoft.DevTunnels.Ssh.Buffer
    private var position int32
    private let dataType DerType

    convenience init(buffer Microsoft.DevTunnels.Ssh.Buffer) {
        init(buffer, DerType.Constructed | DerType.Sequence)
    }

    init(buffer Microsoft.DevTunnels.Ssh.Buffer, dataType DerType) {
        this.buffer = buffer
        this.position = 0
        this.dataType = dataType
    }

    func ToBuffer() Microsoft.DevTunnels.Ssh.Buffer {
        // Move the data over to make space for the type + length prefix.
        let length = this.position
        let lengthSize = GetLengthSize(length)
        Microsoft.DevTunnels.Ssh.Buffer.Expand(&this.buffer, 1 + lengthSize + length)
        Array.Copy(
            this.buffer.Array,
            this.buffer.Offset,
            this.buffer.Array,
            this.buffer.Offset + 1 + lengthSize,
            length
        )
        // Write the type + length prefix.
        this.position = 0
        Write(
            uint8(
                (
                    if this.dataType == default(DerType) {
                        DerType.Constructed | DerType.Sequence
                    } else {
                        this.dataType
                    }
                )
            )
        )
        WriteLength(length)
        let result = this.buffer.Slice(0, this.position + length)
        // Restore the writer buffer to its previous state (without the type + length prefix).
        this.buffer = this.buffer.Slice(1 + lengthSize, length)
        this.position = length
        return result
    }

    func ToArray()[]uint8 {
        return ToBuffer().ToArray()
    }

    func WriteSequence(data DerWriter) {
        var data = data
        Write(data.ToBuffer())
    }

    func WriteTagged(tagId int32, data DerWriter) {
        var data = data
        if tagId > 0xF {
            throw ArgumentOutOfRangeException("tagId")
        }
        Write(uint8((DerType.Tagged | DerType(tagId))))
        WriteLength(data.position)
        Write(data.buffer.Slice(0, data.position))
    }

    func WriteNull() {
        Write(uint8(DerType.Null))
        Write(uint8(0))
    }

    func WriteInteger(value BigInt) {
        var value = value
        Write(uint8(DerType.Integer))
        let data = value.ToBuffer()
        WriteLength(data.Count)
        Write(data)
    }

    func WriteOctetString(data Microsoft.DevTunnels.Ssh.Buffer) {
        Write(uint8(DerType.OctetString))
        WriteLength(data.Count)
        Write(data)
    }

    func WriteBitString(data Microsoft.DevTunnels.Ssh.Buffer) {
        Write(uint8(DerType.BitString))
        WriteLength(1 + data.Count)
        Write(uint8(0))
        Write(data)
    }

    func WriteObjectIdentifier(oidValue Oid?) {
        if oidValue == nil || oidValue.Value == nil {
            throw ArgumentNullException("oidValue")
        }
        let values = oidValue.Value!!
            .Split('.')
            .Select((v string) -> int32.Parse(v, CultureInfo.InvariantCulture))
            .ToArray()
        if values.Length < 2 || values[0] >= 3 || values[1] >= 40 {
            throw ArgumentException("Invalid object identifier", "oidValue")
        }
        Write(uint8(DerType.ObjectIdentifier))
        var length = values.Length - 1
        for var i = 2; i < values.Length; i++ {
            var value = values[i]
            while value > 128 {
                length++
                value /= 128
            }
        }
        WriteLength(length)
        Write(uint8(((values[0] * 40) + values[1])))
        for var i = 2; i < values.Length; i++ {
            var value = values[i]
            if value >= 128 {
                let bytes = Stack[uint8]()
                bytes.Push(uint8((value & 0x7F)))
                while value >= 128 {
                    value /= 128
                    bytes.Push(uint8((0x80 | (value & 0x7F))))
                }
                while bytes.Count > 0 {
                    Write(bytes.Pop())
                }
            } else {
                Write(uint8(value))
            }
        }
    }

    private func Write(value uint8) {
        Microsoft.DevTunnels.Ssh.Buffer.Expand(&this.buffer, this.position + 1)
        this.buffer[this.position] = value
        this.position++
    }

    private func Write(data Microsoft.DevTunnels.Ssh.Buffer) {
        var data = data
        Microsoft.DevTunnels.Ssh.Buffer.Expand(&this.buffer, this.position + data.Count)
        data.CopyTo(this.buffer, this.position)
        this.position += data.Count
    }

    private func WriteLength(length int32) {
        let size = GetLengthSize(length)
        if size > 1 {
            Write(uint8(((size - 1) | 0x80)))
            {
                var i = (size - 2) * 8
                var j = 1
                while i >= 0 {
                    Write(uint8((length >> i)))
                    i -= 8
                    j++
                }
            }
        } else {
            Write(uint8(length))
        }
    }

    func Equals(other DerWriter) bool -> this.dataType == other.dataType && this.buffer.Equals(other.buffer)

    override func Equals(obj object?) bool -> obj is DerWriter other && Equals(other)

    override func GetHashCode() int32 -> this.buffer.GetHashCode()

    shared {
        private func GetLengthSize(length int32) int32 {
            if length > 127 {
                var size = 2
                var val = length
                while (val >>= 8) != 0 {
                    size++
                }
                return size
            } else {
                return 1
            }
        }
    }
}

func (left DerWriter) operator == (right DerWriter) bool {
    var left = left
    return left.Equals(right)
}

func (left DerWriter) operator != (right DerWriter) bool -> !(left == right)
