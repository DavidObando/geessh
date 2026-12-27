// Copyright (c) Microsoft. All rights reserved.

package GeeSsh.Algorithms

import GeeSsh
import System

interface IVerifier : IDisposable {
    /// Gets the length in bytes of a digest (signature) expected by this verifier.
    prop DigestLength int32 {
        get;
    }

    /// Checks if a signature is valid against the given data.
    /// @param data Data that was previously signed.
    /// @param signature Signature to be validated.
    /// @returns True if the signature is valid, else false.
    func Verify(data GeeSsh.Buffer, signature GeeSsh.Buffer) bool;
}

interface IMessageVerifier : IVerifier, IHmacInfo { }
