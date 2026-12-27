// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.IO

import Microsoft.DevTunnels.Ssh
import System
import System.Collections.Generic
import System.Security.Cryptography

/// Reads data in DER (Distinguished Encoding Rules) format.
/// @remarks Reference: https://letsencrypt.org/docs/a-warm-welcome-to-asn1-and-der/
/// Reference: http://luca.ntop.org/Teaching/Appunti/asn1.html
struct DerReader : IEquatable[DerReader] {
    private let buffer Microsoft.DevTunnels.Ssh.Buffer
    private var position int32

    convenience init(buffer Microsoft.DevTunnels.Ssh.Buffer) {
        init(buffer, DerType.Constructed | DerType.Sequence)
    }

    init(buffer Microsoft.DevTunnels.Ssh.Buffer, dataType DerType) {
        this.buffer = buffer
        this.position = 0
        ReadType(dataType)
        let length = ReadLength()
        if length > this.buffer.Count - this.position {
            throw InvalidOperationException("Read out of bounds.")
        }
        this.buffer = this.buffer.Slice(0, this.position + length)
    }

    prop Available int32 {
        get {
            return this.buffer.Count - this.position
        }
    }

    func ReadNull() {
        ReadType(DerType.Null)
        if ReadByte() != uint8(0) {
            throw InvalidOperationException("Expected 0 after Null type.")
        }
    }

    func ReadInteger() BigInt {
        ReadType(DerType.Integer)
        let length = ReadLength()
        let resultBytes = ReadBytes(length)
        let result = BigInt(resultBytes)
        return result
    }

    func ReadOctetString() Microsoft.DevTunnels.Ssh.Buffer {
        ReadType(DerType.OctetString)
        let length = ReadLength()
        let result = ReadBytes(length)
        return result
    }

    func ReadBitString() Microsoft.DevTunnels.Ssh.Buffer {
        ReadType(DerType.BitString)
        let length = ReadLength()
        let padding = ReadByte()
        if padding != uint8(0) {
            throw NotSupportedException("Padded bit strings are not supported.")
        }
        let result = ReadBytes(length - 1)
        return result
    }

    func ReadObjectIdentifier(expected Oid? = nil) Oid {
        ReadType(DerType.ObjectIdentifier)
        let length = ReadLength()
        let end = this.position + length
        let values = List[int32](length + 1)
        let first = ReadByte()
        values.Add(int32(first) / 40)
        values.Add(int32(first) % 40)
        var next = 0
        while this.position < end {
            let b = ReadByte()
            if (int32(b) & 0x80) != 0 {
                next = (next * 128) + (int32(b) & 0x7F)
            } else {
                next = (next * 128) + int32(b)
                values.Add(next)
                next = 0
            }
        }
        if next != 0 {
            throw InvalidOperationException("Invalid OID format.")
        }
        let value = string.Join(".", values)
        if expected != nil && value != expected.Value {
            throw InvalidOperationException("Expected OID ${expected.Value}, found: $value")
        }
        let result = Oid(value)
        return result
    }

    func ReadSequence() DerReader {
        let start = this.position
        ReadType(DerType.Constructed | DerType.Sequence)
        let length = ReadLength()
        this.position += length
        return DerReader(this.buffer.Slice(start, this.position - start))
    }

    func TryReadTagged(tagId int32, out taggedData DerReader) bool {
        if this.position >= this.buffer.Count {
            taggedData = default(DerReader)
            return false
        }
        let type = DerType(this.buffer[this.position])
        if !type.HasFlag(DerType.Tagged) || int32((type & ~DerType.Tagged)) != tagId {
            taggedData = default(DerReader)
            return false
        }
        let start = this.position
        this.position++
        let length = ReadLength()
        this.position += length
        taggedData = DerReader(this.buffer.Slice(start, this.position - start), type)
        return true
    }

    /// Reads the type of the next value in the sequence WITHOUT advancing the reader position.
    func Peek() DerType {
        if this.position >= this.buffer.Count {
            throw InvalidOperationException("Read out of bounds.")
        }
        return DerType(this.buffer[this.position])
    }

    private func ReadByte() uint8 {
        if this.position >= this.buffer.Count {
            throw InvalidOperationException("Read out of bounds.")
        }
        return this.buffer[this.position++]
    }

    private func ReadBytes(length int32) Microsoft.DevTunnels.Ssh.Buffer {
        if this.position + length > this.buffer.Count {
            throw InvalidOperationException("Read out of bounds.")
        }
        let result = this.buffer.Slice(this.position, length)
        this.position += length
        return result
    }

    private func ReadLength() int32 {
        var length int32 = ReadByte()
        if length == 0x80 {
            throw NotSupportedException("Indefinite-length encoding is not supported.")
        }
        if length > 127 {
            let size = length & 0x7f
            // Note: The invalid long form "0xff" (see X.690 8.1.3.5c) will be caught here
            if size > 4 {
                throw InvalidOperationException("DER length is $size and cannot be more than 4 bytes.")
            }
            length = 0
            for var i = 0; i < size; i++ {
                let next int32 = ReadByte()
                length = (length << 8) + next
            }
            if length < 0 {
                throw InvalidOperationException("Corrupted data - negative length found")
            }
        }
        return length
    }

    private func ReadType(expectedType DerType) {
        let type = DerType(ReadByte())
        if type != expectedType {
            throw InvalidOperationException("Expected $expectedType data type, found: $type")
        }
    }

    func Equals(other DerReader) bool -> this.buffer.Equals(other.buffer)

    override func Equals(obj object?) bool -> obj is DerReader other && Equals(other)

    override func GetHashCode() int32 -> this.buffer.GetHashCode()
}

func (left DerReader) operator == (right DerReader) bool {
    var left = left
    return left.Equals(right)
}

func (left DerReader) operator != (right DerReader) bool -> !(left == right)
