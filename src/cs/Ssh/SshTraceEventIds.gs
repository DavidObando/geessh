// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh

shared class SshTraceEventIds {
    private const BaseEventId int32 = 9000
    const UnknownError int32 = BaseEventId + 0
    const StreamReadError int32 = BaseEventId + 1
    const StreamWriteError int32 = BaseEventId + 2
    const StreamCloseError int32 = BaseEventId + 3
    const SendMessageFailed int32 = BaseEventId + 4
    const ReceiveMessageFailed int32 = BaseEventId + 5
    const HandleMessageFailed int32 = BaseEventId + 6
    const ServerAuthenticationFailed int32 = BaseEventId + 7
    const ClientAuthenticationFailed int32 = BaseEventId + 8
    const AuthenticationException int32 = BaseEventId + 9
    const ChannelWindowAdjustFailed int32 = BaseEventId + 10
    const ChannelWaitForWindowAdjust int32 = BaseEventId + 11
    const SessionReconnectInitFailed int32 = BaseEventId + 20
    const ServerSessionReconnectFailed int32 = BaseEventId + 21
    const ClientSessionReconnectFailed int32 = BaseEventId + 22
    const SessionRequestFailed int32 = BaseEventId + 23
    const ChannelRequestFailed int32 = BaseEventId + 24
    const ChannelCloseFailed int32 = BaseEventId + 25
    const ServerListenFailed int32 = BaseEventId + 50
    const PortForwardServerListenFailed int32 = BaseEventId + 51
    const PortForwardRequestInvalid int32 = BaseEventId + 52
    const PortForwardChannelInvalid int32 = BaseEventId + 53
    const PortForwardChannelOpenFailed int32 = BaseEventId + 54
    const PortForwardConnectionFailed int32 = BaseEventId + 55
    const TaskChainError int32 = BaseEventId + 60
    const MetricsError int32 = BaseEventId + 61
    const KeepAliveFailed int32 = BaseEventId + 62
    const KeepAliveRequestReceived int32 = BaseEventId + 63
    const KeepAliveResponseNotReceived int32 = BaseEventId + 64
    const ProtocolVersion int32 = BaseEventId + 100
    const SendingMessage int32 = BaseEventId + 101
    const ReceivingMessage int32 = BaseEventId + 102
    const SendingChannelData int32 = BaseEventId + 103
    const ReceivingChannelData int32 = BaseEventId + 104
    const SessionEncrypted int32 = BaseEventId + 110
    const SessionAuthenticating int32 = BaseEventId + 111
    const SessionAuthenticated int32 = BaseEventId + 112
    const SessionClosing int32 = BaseEventId + 113
    const SessionConnecting int32 = BaseEventId + 114
    const ChannelOpened int32 = BaseEventId + 120
    const ChannelOpenFailed int32 = BaseEventId + 121
    const ChannelEofReceived int32 = BaseEventId + 122
    const ChannelClosed int32 = BaseEventId + 123
    const ServerListening int32 = BaseEventId + 150
    const ServerClientConnected int32 = BaseEventId + 151
    const PortForwardServerListening int32 = BaseEventId + 152
    const PortForwardConnectionAccepted int32 = BaseEventId + 153
    const PortForwardChannelOpened int32 = BaseEventId + 154
    const PortForwardChannelClosed int32 = BaseEventId + 155
    const PortForwardConnectionOpened int32 = BaseEventId + 156
    const PortForwardConnectionClosed int32 = BaseEventId + 157
    const SessionDisconnected int32 = BaseEventId + 160
    const ClientSessionReconnecting int32 = BaseEventId + 161
    const ServerSessionReconnecting int32 = BaseEventId + 162
    const ClientSessionStartReconnecting int32 = BaseEventId + 163
    const AlgorithmNegotiation int32 = BaseEventId + 170
    const DebugMessage int32 = BaseEventId + 200
}
