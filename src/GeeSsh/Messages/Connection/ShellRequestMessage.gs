package GeeSsh.Messages

open class ShellRequestMessage : ChannelRequestMessage {
    init() {
        RequestType = ChannelRequestTypes.Shell
    }
}
