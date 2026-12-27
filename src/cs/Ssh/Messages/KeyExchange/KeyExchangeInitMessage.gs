// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.IO
import System
import System.Linq
import System.Text

@SshMessage("SSH_MSG_KEXINIT", uint8(20))
internal open class KeyExchangeInitMessage : KeyExchangeMessage {
    init() { }

    open override prop MessageType uint8 -> MessageNumber

    /// Random bytes that ensure the complete message cannot be guessed,
    /// because it is an input to deriving the session key.
    prop Cookie Microsoft.DevTunnels.Ssh.Buffer {
        get;
        private set;
    }

    prop KeyExchangeAlgorithms[]?string
    prop ServerHostKeyAlgorithms[]?string
    prop EncryptionAlgorithmsClientToServer[]?string
    prop EncryptionAlgorithmsServerToClient[]?string
    prop MacAlgorithmsClientToServer[]?string
    prop MacAlgorithmsServerToClient[]?string
    prop CompressionAlgorithmsClientToServer[]?string
    prop CompressionAlgorithmsServerToClient[]?string
    prop LanguagesClientToServer[]?string
    prop LanguagesServerToClient[]?string
    prop FirstKexPacketFollows bool
    prop Reserved uint32

    protected open override func OnRead(ref reader SshDataReader) {
        Cookie = reader.ReadBinary(uint32(CookieLength))
        KeyExchangeAlgorithms = reader.ReadList(Encoding.ASCII)
        ServerHostKeyAlgorithms = reader.ReadList(Encoding.ASCII)
        EncryptionAlgorithmsClientToServer = reader.ReadList(Encoding.ASCII)
        EncryptionAlgorithmsServerToClient = reader.ReadList(Encoding.ASCII)
        MacAlgorithmsClientToServer = reader.ReadList(Encoding.ASCII)
        MacAlgorithmsServerToClient = reader.ReadList(Encoding.ASCII)
        CompressionAlgorithmsClientToServer = reader.ReadList(Encoding.ASCII)
        CompressionAlgorithmsServerToClient = reader.ReadList(Encoding.ASCII)
        LanguagesClientToServer = reader.ReadList(Encoding.ASCII)
        LanguagesServerToClient = reader.ReadList(Encoding.ASCII)
        FirstKexPacketFollows = reader.ReadBoolean()
        Reserved = reader.ReadUInt32()
    }

    protected open override func OnWrite(ref writer SshDataWriter) {
        if Cookie.Count != CookieLength {
            Cookie = Microsoft.DevTunnels.Ssh.Buffer(CookieLength)
            SshAlgorithms.Random.GetBytes(Cookie)
        }
        writer.Write(Cookie)
        writer.Write(KeyExchangeAlgorithms, Encoding.ASCII)
        writer.Write(ServerHostKeyAlgorithms, Encoding.ASCII)
        writer.Write(EncryptionAlgorithmsClientToServer, Encoding.ASCII)
        writer.Write(EncryptionAlgorithmsServerToClient, Encoding.ASCII)
        writer.Write(MacAlgorithmsClientToServer, Encoding.ASCII)
        writer.Write(MacAlgorithmsServerToClient, Encoding.ASCII)
        writer.Write(CompressionAlgorithmsClientToServer, Encoding.ASCII)
        writer.Write(CompressionAlgorithmsServerToClient, Encoding.ASCII)
        writer.Write(LanguagesClientToServer, Encoding.ASCII)
        writer.Write(LanguagesServerToClient, Encoding.ASCII)
        writer.Write(FirstKexPacketFollows)
        writer.Write(Reserved)
    }

    prop AllowsNone bool {
        get {
            let IncludesNone = func (algorithms[]?string) bool {
                return algorithms?.Contains("none") == true
            }
            return IncludesNone(KeyExchangeAlgorithms) &&
                IncludesNone(ServerHostKeyAlgorithms) &&
                IncludesNone(EncryptionAlgorithmsClientToServer) &&
                IncludesNone(EncryptionAlgorithmsServerToClient) &&
                IncludesNone(MacAlgorithmsClientToServer) &&
                IncludesNone(MacAlgorithmsServerToClient) &&
                IncludesNone(CompressionAlgorithmsClientToServer) &&
                IncludesNone(CompressionAlgorithmsServerToClient) &&
                !FirstKexPacketFollows
        }
    }

    shared {
        internal const MessageNumber uint8 = uint8(20)
        private const CookieLength int32 = 16

        /// Gets a key-exchange init message that specifies "none" for all algorithms.
        private let _none KeyExchangeInitMessage = CreateNone()

        prop None KeyExchangeInitMessage {
            get {
                return _none
            }
        }

        private func CreateNone() KeyExchangeInitMessage {
            let noneArray = []string{"none"}
            let emptyArray = []string{string.Empty}
            let message = KeyExchangeInitMessage{
                Cookie: Microsoft.DevTunnels.Ssh.Buffer(CookieLength),
                KeyExchangeAlgorithms: noneArray,
                ServerHostKeyAlgorithms: noneArray,
                EncryptionAlgorithmsClientToServer: noneArray,
                EncryptionAlgorithmsServerToClient: noneArray,
                MacAlgorithmsClientToServer: noneArray,
                MacAlgorithmsServerToClient: noneArray,
                CompressionAlgorithmsClientToServer: noneArray,
                CompressionAlgorithmsServerToClient: noneArray,
                LanguagesClientToServer: emptyArray,
                LanguagesServerToClient: emptyArray
            }
            // Save the serialized bytes so that the message doesn't have to be re-serialized every time
            // it is sent.
            message.RawBytes = message.ToBuffer()
            return message
        }
    }
}
