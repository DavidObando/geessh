package GeeSsh.Test

import GeeSsh
import GeeSsh.IO
import GeeSsh.Messages
import System
import System.Collections.Generic
import System.Linq
import Xunit

class SshMessageTests {
    @Fact
    func TryCreateCreatesEveryBuiltInMessage() {
        let config = SshSessionConfiguration()
        let expected = List[(uint8, string?, string)]{
            (uint8(1), nil, "DisconnectMessage"),
            (uint8(2), nil, "IgnoreMessage"),
            (uint8(3), nil, "UnimplementedMessage"),
            (uint8(4), nil, "DebugMessage"),
            (uint8(5), nil, "ServiceRequestMessage"),
            (uint8(6), nil, "ServiceAcceptMessage"),
            (uint8(7), nil, "ExtensionInfoMessage"),
            (uint8(20), nil, "KeyExchangeInitMessage"),
            (uint8(21), nil, "NewKeysMessage"),
            (uint8(30), nil, "KeyExchangeDhInitMessage"),
            (uint8(31), nil, "KeyExchangeDhReplyMessage"),
            (uint8(50), nil, "AuthenticationRequestMessage"),
            (uint8(51), nil, "AuthenticationFailureMessage"),
            (uint8(52), nil, "AuthenticationSuccessMessage"),
            (uint8(60), AuthenticationMethods.PublicKey, "PublicKeyOkMessage"),
            (uint8(60), AuthenticationMethods.KeyboardInteractive, "AuthenticationInfoRequestMessage"),
            (uint8(61), AuthenticationMethods.KeyboardInteractive, "AuthenticationInfoResponseMessage"),
            (uint8(80), nil, "SessionRequestMessage"),
            (uint8(81), nil, "SessionRequestSuccessMessage"),
            (uint8(82), nil, "SessionRequestFailureMessage"),
            (uint8(90), nil, "ChannelOpenMessage"),
            (uint8(91), nil, "ChannelOpenConfirmationMessage"),
            (uint8(92), nil, "ChannelOpenFailureMessage"),
            (uint8(93), nil, "ChannelWindowAdjustMessage"),
            (uint8(94), nil, "ChannelDataMessage"),
            (uint8(96), nil, "ChannelEofMessage"),
            (uint8(97), nil, "ChannelCloseMessage"),
            (uint8(98), nil, "ChannelRequestMessage"),
            (uint8(99), nil, "ChannelSuccessMessage"),
            (uint8(100), nil, "ChannelFailureMessage")
        }
        Assert.Equal(expected.Count, config.Messages.Count + config.ContextualMessages.Count)
        for entry in expected {
            let (number, context, typeName) = entry
            let message = SshMessage.TryCreate(config, number, context)
            Assert.NotNull(message)
            // Some built-in message types are internal, so they are compared by name.
            Assert.Equal("GeeSsh.Messages.$typeName", message!!.GetType().FullName)
            Assert.Equal(number, message!!.MessageType)
        }
        Assert.Null(SshMessage.TryCreate(config, uint8(60), nil))
        Assert.Null(SshMessage.TryCreate(config, uint8(61), AuthenticationMethods.PublicKey))
    }

    @Fact
    func TryCreateCreatesMessageAddedWithAddMessage() {
        let config = SshSessionConfiguration()
        config.AddMessage(typeof(CustomMessage))
        Assert.Equal(typeof(CustomMessage), config.Messages[CustomMessage.Number])
        let message = SshMessage.TryCreate(config, CustomMessage.Number, nil)
        Assert.IsType[CustomMessage](message)
        Assert.NotSame(message, SshMessage.TryCreate(config, CustomMessage.Number, nil))
    }

    @Fact
    func TryCreateCreatesContextualMessageAddedWithAddMessage() {
        let config = SshSessionConfiguration()
        config.AddMessage(typeof(CustomMessage), "custom-context")
        Assert.Equal(typeof(CustomMessage), config.ContextualMessages[(CustomMessage.Number, "custom-context")])
        Assert.IsType[CustomMessage](SshMessage.TryCreate(config, CustomMessage.Number, "custom-context"))
        Assert.Null(SshMessage.TryCreate(config, CustomMessage.Number, nil))
        Assert.Null(SshMessage.TryCreate(config, CustomMessage.Number, "other-context"))
        Assert.Throws[ArgumentNullException](() -> config.AddMessage(typeof(CustomMessage), nil))
    }

    @Fact
    func TryCreateCreatesMessageAddedDirectlyToDictionaries() {
        let config = SshSessionConfiguration()
        config.Messages.Add(CustomMessage.Number, typeof(CustomMessage))
        config.ContextualMessages.Add((CustomMessage.Number, "custom-context"), typeof(OtherCustomMessage))
        Assert.IsType[CustomMessage](SshMessage.TryCreate(config, CustomMessage.Number, nil))
        config.Messages.Remove(CustomMessage.Number)
        Assert.IsType[OtherCustomMessage](SshMessage.TryCreate(config, CustomMessage.Number, "custom-context"))
    }

    @Fact
    func TryCreateUsesTheCurrentDictionaryEntry() {
        let config = SshSessionConfiguration()
        config.Messages[uint8(94)] = typeof(CustomDataMessage)
        Assert.IsType[CustomDataMessage](SshMessage.TryCreate(config, uint8(94), nil))
        config.Messages.Remove(uint8(94))
        Assert.Null(SshMessage.TryCreate(config, uint8(94), nil))
    }

    @Fact
    func TryCreateFailsForMessageWithoutParameterlessConstructor() {
        let config = SshSessionConfiguration()
        config.AddMessage(typeof(NoDefaultConstructorMessage))
        Assert.Throws[MissingMethodException](
            () -> SshMessage.TryCreate(config, NoDefaultConstructorMessage.Number, nil)
        )
    }

    @SshMessage("test-custom", uint8(200))
    private class CustomMessage : SshMessage {
        override prop MessageType uint8 -> Number

        shared {
            const Number uint8 = uint8(200)
        }
    }

    @SshMessage("test-other-custom", uint8(200))
    private class OtherCustomMessage : SshMessage {
        override prop MessageType uint8 -> uint8(200)
    }

    private class CustomDataMessage : ChannelDataMessage { }

    @SshMessage("test-no-default-constructor", uint8(201))
    private class NoDefaultConstructorMessage : SshMessage {
        init(text string) {
            Text = text
        }

        prop Text string

        override prop MessageType uint8 -> Number

        shared {
            const Number uint8 = uint8(201)
        }
    }
}
