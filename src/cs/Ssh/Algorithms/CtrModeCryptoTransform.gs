// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Algorithms

import Microsoft.DevTunnels.Ssh
import System
import System.Security.Cryptography

// Disable the warning about using unsafe cipher mode 'ECB'.
// ECB cipher mode is indeed weak, but it is not actually used.
// .NET does not have a built-in CTR cipher mode implementation, so
// this class implements CTR mode by building on top of ECB. ECB means
// there is no change to the IV between encrypted blocks. CTR cipher
// mode is one way to resolve that issue, by transforming the IV with
// a "counter" for each block. (CBC is an alternative, which transforms
// the IV using the previous block cipher text instead.) A weakness
// in CTR mode is that it could allow an attacker to change the
// ciphertext (and thus the resulting plaintext) in a way that is
// undetectable by decryption. But that is completely mitigated by a
// message integrity check like HMAC, which is part of the SSH protocol.
open class CtrModeCryptoTransform : ICryptoTransform {
    private let transform ICryptoTransform
    private let iv[]uint8
    private let block[]uint8

    init(algorithm SymmetricAlgorithm?, key Microsoft.DevTunnels.Ssh.Buffer, iv Microsoft.DevTunnels.Ssh.Buffer) {
        var key = key
        var iv = iv
        if algorithm == nil {
            throw ArgumentNullException("algorithm")
        }
        algorithm.Mode = CipherMode.ECB
        algorithm.Padding = PaddingMode.None
        this.transform = algorithm.CreateEncryptor(key.ToArray(), iv.ToArray())
        // Make a copy of the IV because it will be mutated as the counter.
        this.iv = iv.Copy().Array
        this.block = Microsoft.DevTunnels.Ssh.Buffer(algorithm.BlockSize >> 3).Array
        InputBlockSize = algorithm.BlockSize
        OutputBlockSize = algorithm.BlockSize
    }

    prop CanReuseTransform bool -> true
    prop CanTransformMultipleBlocks bool -> true

    prop InputBlockSize int32 {
        get;
    }

    prop OutputBlockSize int32 {
        get;
    }

    func TransformBlock(
        inputBuffer[]?uint8,
        inputOffset int32,
        inputCount int32,
        outputBuffer[]?uint8,
        outputOffset int32
    ) int32 {
        if inputBuffer == nil {
            throw ArgumentNullException("inputBuffer")
        }
        if outputBuffer == nil {
            throw ArgumentNullException("outputBuffer")
        }
        var written = 0
        let bytesPerBlock = InputBlockSize >> 3
        if inputCount % bytesPerBlock != 0 {
            throw ArgumentException("Transform input must be a multiple of block size.")
        }
        for var i = 0; i < inputCount; i += bytesPerBlock {
            // Transform the IV (plus counter for this block), writing into a temporary buffer.
            written += this.transform.TransformBlock(this.iv, 0, bytesPerBlock, this.block, 0)
            // Xor input with the tmporary buffer to produce the CTR-transformed output.
            for var j = 0; j < bytesPerBlock; j++ {
                outputBuffer[outputOffset + i + j] = uint8((this.block[j] ^ inputBuffer[inputOffset + i + j]))
            }
            // Increment the counter that is combined with the IV as a big-endian integer.
            // First increment the last byte, and if it reaches 0 then increment the
            // next-to-last byte, and so on.
            var k = this.iv.Length
            while (k -= 1) >= 0 && (this.iv[k] += 1) == uint8(0) { }
        }
        return written
    }

    private func (ICryptoTransform) TransformFinalBlock(
        inputBuffer[]uint8,
        inputOffset int32,
        inputCount int32
    )[]uint8 {
        // This method is not called anywhere by SSH code.
        throw NotImplementedException()
    }

    func Dispose() {
        Dispose(true)
        GC.SuppressFinalize(this)
    }

    protected open func Dispose(disposing bool) {
        if disposing {
            this.transform.Dispose()
            Array.Clear(this.iv, 0, this.iv.Length)
            Array.Clear(this.block, 0, this.block.Length)
        }
    }
}
