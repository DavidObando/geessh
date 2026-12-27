// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Diagnostics

@DebuggerDisplay("{ToString(),nq}")
abstract class SshMessage {
    abstract prop MessageType uint8 {
        get;
    }

    protected prop RawBytes Microsoft.DevTunnels.Ssh.Buffer

    func Read(ref reader SshDataReader) {
        RawBytes = reader.Buffer
        let number = reader.ReadByte()
        if number != MessageType {
            throw ArgumentException("Message type $number is not valid.")
        }
        OnRead(&reader)
    }

    func Write(ref writer SshDataWriter) {
        if this.RawBytes.Count > 0 {
            // Piped messages are rewritten without re-serialization. This preserves any
            // unparsed extended message data. It assumes no properties of the message
            // have been modified without also updating the serialized bytes.
            writer.WriteRaw(this.RawBytes)
        } else {
            writer.Write(MessageType)
            OnWrite(&writer)
        }
    }

    /// Rewrites the message to its buffer to ensure the buffer has the correct values.
    /// @remarks This should be called after modifying properties of a message that was (potentially)
    /// received, before re-sending it.
    func Rewrite() {
        if this.RawBytes.Count > 0 {
            var writer = SshDataWriter(RawBytes)
            writer.Write(MessageType)
            OnWrite(&writer)
        }
    }

    func ToBuffer() Microsoft.DevTunnels.Ssh.Buffer {
        var writer = SshDataWriter{}
        Write(&writer)
        return writer.ToBuffer()
    }

    func ConvertTo[T SshMessage init()](copy bool = false) T {
        var reader = SshDataReader(
            if copy {
                RawBytes.Copy()
            } else {
                RawBytes
            }
        )
        let message = T()
        message.Read(&reader)
        return message
    }

    protected open func OnRead(ref reader SshDataReader) {
        throw NotSupportedException()
    }

    protected open func OnWrite(ref writer SshDataWriter) {
        throw NotSupportedException()
    }

    open override func ToString() string {
        return GetType().Name
    }

    shared {
        /// Tries to create a message with the given message type code and optional context.
        /// @returns The constructed message object, or null if not a known message type.
        func TryCreate(config SshSessionConfiguration?, messageType uint8, messageContext string?) SshMessage? {
            if config == nil {
                throw ArgumentNullException("config")
            }
            if config.Messages.TryGetValue(messageType, out var type) {
                return cast[SshMessage](Activator.CreateInstance(type)!!)
            } else if messageContext != nil && config.ContextualMessages.TryGetValue(
                (messageType, messageContext),
                out type
            ) {
                return cast[SshMessage](Activator.CreateInstance(type)!!)
            }
            return nil
        }
    }
}
