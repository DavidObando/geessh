// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Keys

import System
import System.Collections.Generic
import System.Globalization
import System.Linq
import System.Text
import System.Text.RegularExpressions
import SystemString = System.String

/// Encapsulates formatted (serialized) key data and metadata.
open class KeyData {
    private var hyphenCount int32
    private var quoteHeaders bool
    private var lineLength int32

    internal init(hyphenCount int32 = 5, quoteHeaders bool = false, lineLength int32 = 64) {
        this.hyphenCount = hyphenCount
        this.quoteHeaders = quoteHeaders
        this.lineLength = lineLength
    }

    /// Gets or sets the key type; the use depends on the encoding.
    /// @remarks In PEM encoding, the key type is part of the BEGIN and END markers. For example in
    /// "-----BEGIN RSA PUBLIC KEY-----" the key type is "RSA PUBLIC KEY".
    private var _keyType string = string.Empty

    prop KeyType string {
        get {
            return _keyType
        }
        set {
            _keyType = value
        }
    }

    /// Gets or sets a dictionary of headers containing key metadata.
    /// @remarks In PEM encoding, the headers appear in plaintext before the base64-encoded key.
    private var _headers IDictionary[string, string] = Dictionary[string, string]()

    prop Headers IDictionary[string, string] {
        get {
            return _headers
        }
        set {
            _headers = value
        }
    }

    /// Gets or sets the formatted key bytes.
    private var _data[]uint8 = Array.Empty[uint8]()

    prop Data[]uint8 {
        get {
            return _data
        }
        set {
            _data = value
        }
    }

    func EncodePem() string {
        let hyphens = SystemString('-', this.hyphenCount)
        let separator = (
            if this.hyphenCount < 5 {
                " "
            } else {
                string.Empty
            }
        )
        let quote = (
            if this.quoteHeaders {
                "\""
            } else {
                string.Empty
            }
        )
        let s = StringBuilder()
        {
            let __handler0 IFormatProvider? = CultureInfo.InvariantCulture
            var __handler1 = StringBuilder.AppendInterpolatedStringHandler(6, 5, s, __handler0)
            __handler1.AppendFormatted(hyphens)
            __handler1.AppendFormatted(separator)
            __handler1.AppendLiteral("BEGIN ")
            __handler1.AppendFormatted(KeyType)
            __handler1.AppendFormatted(separator)
            __handler1.AppendFormatted(hyphens)
            s.AppendLine(__handler0, &__handler1)
        }
        for header in Headers {
            // TODO: Wrap the value with \ if it's long.
            {
                let __handler2 IFormatProvider? = CultureInfo.InvariantCulture
                var __handler3 = StringBuilder.AppendInterpolatedStringHandler(2, 4, s, __handler2)
                __handler3.AppendFormatted(header.Key)
                __handler3.AppendLiteral(": ")
                __handler3.AppendFormatted(quote)
                __handler3.AppendFormatted(header.Value)
                __handler3.AppendFormatted(quote)
                s.AppendLine(__handler2, &__handler3)
            }
        }
        let dataBase64 = Convert.ToBase64String(Data)
        for var offset = 0; offset < dataBase64.Length; offset += this.lineLength {
            s.AppendLine(dataBase64.Substring(offset, Math.Min(this.lineLength, dataBase64.Length - offset)))
        }
        {
            let __handler4 IFormatProvider? = CultureInfo.InvariantCulture
            var __handler5 = StringBuilder.AppendInterpolatedStringHandler(4, 5, s, __handler4)
            __handler5.AppendFormatted(hyphens)
            __handler5.AppendFormatted(separator)
            __handler5.AppendLiteral("END ")
            __handler5.AppendFormatted(KeyType)
            __handler5.AppendFormatted(separator)
            __handler5.AppendFormatted(hyphens)
            s.AppendLine(__handler4, &__handler5)
        }
        return s.ToString()
    }

    internal func EncodePemBytes()[]uint8 {
        return Encoding.UTF8.GetBytes(EncodePem())
    }

    internal func EncodeSshPublicKey() string {
        return KeyType + " " + Convert.ToBase64String(Data) +
            (
            if Headers.TryGetValue("Comment", out var comment) {
                " " + comment
            } else {
                string.Empty
            }
        ) +
            Environment.NewLine
    }

    internal func EncodeSshPublicKeyBytes()[]uint8 {
        return Encoding.UTF8.GetBytes(EncodeSshPublicKey())
    }

    shared {
        private let PemRegex Regex = Regex(
            "^-+ *BEGIN (?<name>\\w+( \\w+)*) *-+\\r?\\n" +
                "((?<header>[-_\\w]+: [^\\n]+(\\\\\\r\\n[^\\n]+)*(\\r?\\n)*)*)?" +
                "(?<data>([a-zA-Z0-9/+=]{1,80}\\r?\\n)+)-+ *END \\k<name> *-+",
            RegexOptions.Multiline
        )

        func TryDecodePem(input string, out result KeyData?) bool {
            let match = PemRegex.Match(input)
            if !match.Success {
                result = nil
                return false
            }
            let name = match.Groups["name"].Value
            let headers = match
                .Groups["header"]
                .Captures
                .Cast[Capture]()
                .Select((c Capture) -> ParsePemHeader(c.Value))
                .ToDictionary(
                (kv KeyValuePair[string, string]) -> kv.Key,
                (kv KeyValuePair[string, string]) -> kv.Value,
                StringComparer.OrdinalIgnoreCase
            )
            let base64Data = match.Groups["data"].Value
            var data[]uint8
            try {
                data = Convert.FromBase64String(base64Data)
            } catch (FormatException) {
                result = nil
                return false
            }
            result = KeyData(int32(5), bool(false), int32(64)){KeyType = name, Headers = headers, Data = data}
            return true
        }

        internal func TryDecodePemBytes(input[]uint8, out result KeyData?) bool {
            if input.Length < 3 || input[0] != uint8('-') || input[1] != uint8('-') || input[2] != uint8('-') {
                result = nil
                return false
            }
            var inputString string
            try {
                inputString = Encoding.UTF8.GetString(input)
            } catch (ArgumentException) {
                result = nil
                return false
            }
            return TryDecodePem(inputString, out result)
        }

        private func ParsePemHeader(header string) KeyValuePair[string, string] {
            var header = header
            header = header
                .Replace("\r", string.Empty, StringComparison.Ordinal)
                .Replace("\\\n", string.Empty, StringComparison.Ordinal)
                .TrimEnd('\n')
            var key = header
            var value = string.Empty
            let delimterIndex = header.IndexOf(": ", StringComparison.Ordinal)
            if delimterIndex > 0 {
                key = header.Substring(0, delimterIndex)
                value = header.Substring(delimterIndex + 2)
                if value.Length >= 2 && value[0] == '"' && value[value.Length - 1] == '"' {
                    value = value.Substring(1, value.Length - 2)
                }
            }
            return KeyValuePair[string, string](key, value)
        }
    }
}
