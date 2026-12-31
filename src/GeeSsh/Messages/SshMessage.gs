package GeeSsh.Messages

import GeeSsh
import GeeSsh.IO
import System
import System.Diagnostics
import System.Diagnostics.CodeAnalysis

@DebuggerDisplay("{ToString(),nq}")
abstract class SshMessage {
    abstract prop MessageType uint8 {
        get;
    }

    protected prop RawBytes GeeSsh.Buffer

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

    func ToBuffer() GeeSsh.Buffer {
        var writer = SshDataWriter{}
        Write(&writer)
        return writer.ToBuffer()
    }

    func ConvertTo[T SshMessage init()](copy bool = false) T {
        var reader = SshDataReader(if copy { RawBytes.Copy() } else { RawBytes })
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
        /// @remarks Built-in messages and messages added with
        /// (cref:SshSessionConfiguration.AddMessage) are created without reflection over the
        /// message type. Applications that enable member-level trimming or NativeAOT must use
        /// (cref:SshSessionConfiguration.AddMessage) to add messages; a message type that is added
        /// directly to (cref:SshSessionConfiguration.Messages) or
        /// (cref:SshSessionConfiguration.ContextualMessages) is created with reflection, which a
        /// trimmed application may not support.
        func TryCreate(config SshSessionConfiguration?, messageType uint8, messageContext string?) SshMessage? {
            if config == nil {
                throw ArgumentNullException("config")
            }
            if config.Messages.TryGetValue(messageType, out var type) {
                return Create(config, type)
            } else if messageContext != nil &&
                config.ContextualMessages.TryGetValue((messageType, messageContext), out type) {
                return Create(config, type)
            }
            return nil
        }

        private func Create(config SshSessionConfiguration, type Type) SshMessage {
            if let factory = config.GetMessageFactory(type) {
                return factory()
            }
            return CreateUnregistered(type)
        }

        /// Creates a message whose type was added directly to the configuration's message
        /// dictionaries instead of with (cref:SshSessionConfiguration.AddMessage).
        @UnconditionalSuppressMessage(
            "Trimming",
            "IL2067:DynamicallyAccessedMembers",
            Justification = "Only reached for message types added directly to SshSessionConfiguration.Messages or ContextualMessages. Built-in messages and messages added with AddMessage use factories. Trimmed and NativeAOT applications must use AddMessage, as documented."
        )
        private func CreateUnregistered(type Type) SshMessage {
            return cast[SshMessage](Activator.CreateInstance(type)!!)
        }
    }
}
