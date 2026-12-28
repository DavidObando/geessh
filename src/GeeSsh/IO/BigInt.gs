// Copyright (c) Microsoft. All rights reserved.

package GeeSsh

import System
import System.Collections.Generic
import System.Diagnostics
import System.Numerics

/// Represents a large signed integer as a byte array.
/// @remarks This has two significant advantages for SSH compared to System.Numerics.BigInteger:
/// - The byte order is big-endian (whereas S.N.BI is little-endian), avoiding lots of
/// unnecessary byte-swapping.
/// - The bytes are a slice of an array (a (cref:Buffer)), so less copying is required.
/// This class does not provide all the math operations that S.N.BI does. If necessary for math
/// or other purposes it can be converted to/from S.N.BI using the casting operators.
@DebuggerDisplay("{ToString(),nq}")
struct BigInt : IEquatable[BigInt] {
    private let buffer Buffer

    /// Creates a new BigInt instance from a buffer of signed bytes.
    /// @remarks The first (high) bit of the first (high) byte is the sign bit. Therefore if the
    /// highest byte of an unsigned integer is greater than 127, the bytes must include
    /// a leading zero byte to prevent interpretation as a negative value.
    init(buffer Buffer) {
        if buffer.Count == 0 {
            throw ArgumentException("BigInt buffer length must be greater than zero.", "buffer")
        }
        this.buffer = buffer
    }

    /// Gets a value that indicates the sign of the big integer:
    /// 1 for positive, 0 for zero, -1 for negative.
    prop Sign int32 {
        get {
            let highByte = this.buffer[0]
            if highByte == uint8(0) {
                return if this.buffer.Count > 1 {
                    1
                } else {
                    0
                }
            } else {
                return if (int32(highByte) & 0x80) == 0 {
                    1
                } else {
                    -1
                }
            }
        }
    }

    /// Converts a BigInt to a 32-bit signed integer.
    /// @exception OverflowException The value is out of range.
    func ToInt32() int32 {
        if this.buffer.Count > 4 {
            throw OverflowException("${"BigInt"} value cannot be converted to a 32-bit signed integer.")
        }
        // Sign-extend from the high bit, then accumulate the big-endian two's complement bytes.
        var value int32 = if (int32(this.buffer[0]) & 0x80) != 0 {
            -1
        } else {
            0
        }
        for var i = 0; i < this.buffer.Count; i++ {
            value = (value << 8) | int32(this.buffer[i])
        }
        return value
    }

    /// Converts a BigInt instance to a byte buffer.
    /// @param unsigned True if the returned bytes will be interprted as unsigned.
    /// If false, a positive integer may have a leading zero to prevent it from being
    /// interpreted as negative.
    /// @param length Desired length of the resulting buffer. The value will be zero-
    /// padded to fill the length. Only applies when unsigned is true.
    /// @remarks The returned buffer is a reference to the internal bytes, not a copy.
    /// @exception OverflowException A length was specified that was too small to
    /// hold the value.
    func ToBuffer(unsigned bool = false, length int32 = -1) Buffer {
        if length > 0 && !unsigned {
            throw ArgumentException("Length can only be specified with unsigned.")
        }
        if !unsigned {
            return this.buffer
        } else if Sign < 0 {
            throw InvalidOperationException("Cannot format a negative BigInt as unsigned.")
        } else {
            var result = this.buffer
            if result[0] == uint8(0) && result.Count > 1 && result.Count != length {
                result = result.Slice(1, this.buffer.Count - 1)
            }
            if length > 0 {
                if result.Count > length {
                    throw OverflowException("${"BigInt"} (${result.Count} bytes) is too large for length $length.")
                } else if result.Count < length {
                    let padded = Buffer(length)
                    result.CopyTo(padded, length - result.Count)
                    result = padded
                }
            }
            return result
        }
    }

    /// Converts a BigInt instance to an array of bytes.
    /// @param unsigned True if the returned bytes will be interprted as unsigned.
    /// If false, a positive integer may have a leading zero to prevent it from being
    /// interpreted as negative.
    /// @param length Desired length of the resulting buffer. The value will be zero-
    /// padded to fill the length.
    /// @param littleEndian True if the returned bytes should be swapped to
    /// little-endian order.
    /// @remarks The returned array is a copy of the internal bytes, not a reference.
    func ToByteArray(unsigned bool = false, length int32 = -1, littleEndian bool = false)[]uint8 {
        var bytes = this.ToBuffer(unsigned, length)
        // Buffer.ToArray() may return the internal array itself, so always copy.
        let newBytes = bytes.Copy().Array
        if littleEndian {
            SwapByteOrder(newBytes)
        }
        return newBytes
    }

    override func Equals(obj object?) bool {
        return obj is BigInt otherInt && Equals(otherInt)
    }

    /// Performs a comparison between two big integers in length-constant time.
    func Equals(other BigInt) bool {
        return this.buffer.Equals(other.buffer)
    }

    override func GetHashCode() int32 {
        return this.buffer.GetHashCode()
    }

    override func ToString() string {
        return this.buffer.ToString("BigInt")
    }

    func ToString(name string) string {
        return this.buffer.ToString(name)
    }

    func operator explicit(value BigInt) BigInteger {
        var value = value
        let bytes = value.buffer.Copy().ToArray()
        SwapByteOrder(bytes)
        return BigInteger(bytes)
    }

    func operator explicit(value BigInteger) BigInt {
        let bytes = value.ToByteArray()
        SwapByteOrder(bytes)
        return BigInt(bytes)
    }

    shared {
        private let _zero BigInt = BigInt(Buffer(1))

        prop Zero BigInt {
            get {
                return _zero
            }
        }

        /// Creates a new BigInt from a 32-bit signed integer, using the minimal big-endian
        /// two's complement encoding.
        func FromInt32(value int32) BigInt {
            if value == 0 {
                return BigInt.Zero
            }
            let bytes = []uint8{uint8(value >> 24), uint8(value >> 16), uint8(value >> 8), uint8(value)}
            // Skip leading bytes that only repeat the sign bit of the following byte.
            var start = 0
            while start < bytes.Length - 1 {
                let nextHighBit = (int32(bytes[start + 1]) & 0x80) != 0
                if (bytes[start] == uint8(0) && !nextHighBit) || (bytes[start] == uint8(0xFF) && nextHighBit) {
                    start++
                } else {
                    break
                }
            }
            return BigInt(Buffer.From(bytes, start, bytes.Length - start))
        }

        /// Creates a new BigInt instance from a byte array.
        /// @param bytes Source byte array.
        /// @param unsigned True if the bytes should be interpreted as unsigned. If false,
        /// the high bit of the high byte is the sign bit.
        /// @param littleEndian True if the bytes are in little-endian order
        /// (and therefore need to be swapped).
        func FromByteArray(bytes[]?uint8, unsigned bool = false, littleEndian bool = false) BigInt {
            if bytes == nil {
                throw ArgumentNullException("bytes")
            } else if bytes.Length == 0 {
                throw ArgumentException("BigInt byte array length must be greater than zero.", "bytes")
            }
            let highByte = bytes[
                if littleEndian {
                    bytes.Length - 1
                } else {
                    0
                }
            ]
            let highBit = (int32(highByte) & 0x80) != 0
            let prependZeroCount = if unsigned && highBit {
                1
            } else {
                0
            }
            var skipZeroCount = 0
            var newBytes[]uint8
            if littleEndian {
                // Skip non-significant zeroes at the big end.
                for var i = bytes.Length - 1; i > 0 && bytes[i] == uint8(0); i-- {
                    if (int32(bytes[i - 1]) & 0x80) == 0 {
                        skipZeroCount++
                    }
                }
                newBytes = [bytes.Length + prependZeroCount - skipZeroCount]uint8
                Array.Copy(bytes, 0, newBytes, prependZeroCount, bytes.Length - skipZeroCount)
                SwapByteOrder(newBytes, prependZeroCount, bytes.Length - skipZeroCount)
            } else {
                // Skip non-significant zeroes at the big end.
                for var i = 0; i < bytes.Length - 1 && bytes[i] == uint8(0); i++ {
                    if (int32(bytes[i + 1]) & 0x80) == 0 {
                        skipZeroCount++
                    }
                }
                newBytes = [bytes.Length + prependZeroCount - skipZeroCount]uint8
                Array.Copy(
                    bytes,
                    if littleEndian {
                        0
                    } else {
                        skipZeroCount
                    },
                    newBytes,
                    if littleEndian {
                        0
                    } else {
                        prependZeroCount
                    },
                    bytes.Length - skipZeroCount
                )
            }
            return BigInt(newBytes)
        }

        private func SwapByteOrder(bytes[]uint8, offset int32 = 0, count int32 = -1) {
            var count = count
            if count < 0 {
                count = bytes.Length - offset
            }
            var start = offset
            var end = start + count - 1
            while start < end {
                let temp = bytes[end]
                bytes[end] = bytes[start]
                bytes[start] = temp
                start++
                end--
            }
        }
    }
}

func (left BigInt) operator == (right BigInt) bool {
    var left = left
    return left.Equals(right)
}

func (left BigInt) operator != (right BigInt) bool {
    return !(left == right)
}
