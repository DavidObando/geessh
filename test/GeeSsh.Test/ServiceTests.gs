package GeeSsh.Test

import GeeSsh
import GeeSsh.Events
import GeeSsh.IO
import GeeSsh.Messages
import GeeSsh.Services
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Threading
import System.Threading.Tasks
import Xunit
import Xunit.Sdk

open class ServiceTests : IDisposable {
    private let testConfig TestServiceConfig = TestServiceConfig()
    private let sessionPair SessionPair
    private let clientSession SshClientSession
    private let serverSession SshServerSession
    private var clientClosedSemaphore SemaphoreSlim = SemaphoreSlim(0)
    private var serverClosedSemaphore SemaphoreSlim = SemaphoreSlim(0)
    private var clientClosedEvent SshSessionClosedEventArgs? = nil
    private var serverClosedEvent SshSessionClosedEventArgs? = nil
    private var activatedService SshService? = nil

    init() {
        let clientConfig = SshSessionConfiguration()
        let serverConfig = SshSessionConfiguration()
        clientConfig.Services.Add(typeof(MessageService), nil)
        serverConfig.Services.Add(typeof(TestService1), nil)
        serverConfig.Services.Add(typeof(TestService2), testConfig)
        serverConfig.Services.Add(typeof(TestService3), testConfig)
        serverConfig.Services.Add(typeof(TestService4), nil)
        serverConfig.Services.Add(typeof(TestService5), nil)
        this.sessionPair = SessionPair(serverConfig, clientConfig)
        this.clientSession = sessionPair.ClientSession
        this.serverSession = sessionPair.ServerSession
        this.serverSession.ServiceActivated += (sender object?, e SshService) -> {
            this.activatedService = e
            return
        }
        this.clientSession.Closed += (sender object?, e SshSessionClosedEventArgs) -> {
            this.clientClosedEvent = e
            this.clientClosedSemaphore.Release()
            return
        }
        this.serverSession.Closed += (sender object?, e SshSessionClosedEventArgs) -> {
            this.serverClosedEvent = e
            this.serverClosedSemaphore.Release()
            return
        }
    }

    func Dispose() {
        this.clientSession.Dispose()
        this.serverSession.Dispose()
    }

    private async func CloseSessions() {
        this.sessionPair.ServerStream.Close()
        this.sessionPair.ClientStream.Close()
        await Task
            .WhenAll(this.serverClosedSemaphore.WaitAsync(), this.clientClosedSemaphore.WaitAsync())
            .WithTimeout(ServiceTests.Timeout)
    }

    @Fact
    async func ActivateOnServiceRequest() {
        await this.sessionPair.ConnectAsync().WithTimeout(ServiceTests.Timeout)
        Assert.DoesNotContain(this.serverSession.Services, (s SshService) -> s is TestService1)
        await this.clientSession.RequestServiceAsync(TestService1.Name).WithTimeout(ServiceTests.Timeout)
        Assert.Contains(this.serverSession.Services, (s SshService) -> s is TestService1)
        Assert.IsType[TestService1](this.activatedService)
        let testService = this.serverSession.Services.OfType[TestService1]().Single()
        Assert.Null(testService.Config)
        Assert.False(testService.DisposedTask.IsCompleted)
        await this.CloseSessions()
        await testService.DisposedTask.WithTimeout(ServiceTests.Timeout)
    }

    @Fact
    async func RequestUnavailableServiceFails() {
        await this.sessionPair.ConnectAsync().WithTimeout(ServiceTests.Timeout)
        let ex = await Assert.ThrowsAsync[SshConnectionException](
            () -> this.clientSession.RequestServiceAsync("unavailable-service").WithTimeout(ServiceTests.Timeout)
        )
        Assert.Equal(SshDisconnectReason.ServiceNotAvailable, ex.DisconnectReason)
    }

    @Fact
    async func RequestServiceCancellation() {
        await this.sessionPair.ConnectAsync().WithTimeout(ServiceTests.Timeout)
        this.sessionPair.ServerStream.MockLatency = 60000
        using let cancellationSource = CancellationTokenSource()
        let requestTask = this.clientSession.RequestServiceAsync(TestService1.Name, cancellationSource.Token)
        await Task.Delay(100)
        cancellationSource.Cancel()
        await Assert.ThrowsAnyAsync[OperationCanceledException](() -> requestTask.WithTimeout(ServiceTests.Timeout))
    }

    @Fact
    async func RequestServiceFailsOnDispose() {
        await this.sessionPair.ConnectAsync().WithTimeout(ServiceTests.Timeout)
        this.sessionPair.ServerStream.MockLatency = 60000
        let requestTask = this.clientSession.RequestServiceAsync(TestService1.Name)
        await Task.Delay(100)
        this.clientSession.Dispose()
        await Assert.ThrowsAsync[SshConnectionException](() -> requestTask.WithTimeout(ServiceTests.Timeout))
    }

    @Fact
    async func ActivateOnSessionRequest() {
        await this.sessionPair.ConnectAsync().WithTimeout(ServiceTests.Timeout)
        Assert.DoesNotContain(this.serverSession.Services, (s SshService) -> s is TestService2)
        let request = SessionRequestMessage{RequestType: TestService2.Request, WantReply: true}
        let result = await this.clientSession.RequestAsync(request).WithTimeout(ServiceTests.Timeout)
        Assert.True(result)
        Assert.Contains(this.serverSession.Services, (s SshService) -> s is TestService2)
        Assert.IsType[TestService2](this.activatedService)
        let testService = this.serverSession.Services.OfType[TestService2]().Single()
        Assert.Equal(testConfig, testService.Config)
        Assert.NotNull(testService.RequestMessage)
        await this.CloseSessions()
    }

    @Fact
    async func ActivateOnChannelType() {
        await this.sessionPair.ConnectAsync().WithTimeout(ServiceTests.Timeout)
        Assert.DoesNotContain(this.serverSession.Services, (s SshService) -> s is TestService3)
        let channel = await this
            .clientSession
            .OpenChannelAsync(TestService3.ChannelType)
            .WithTimeout(ServiceTests.Timeout)
        Assert.Contains(this.serverSession.Services, (s SshService) -> s is TestService3)
        Assert.IsType[TestService3](this.activatedService)
        let testService = this.serverSession.Services.OfType[TestService3]().Single()
        Assert.Equal(testConfig, testService.Config)
        Assert.NotNull(testService.Channel)
        await this.CloseSessions()
    }

    @Fact
    async func ActivateOnChannelRequest() {
        await this.sessionPair.ConnectAsync().WithTimeout(ServiceTests.Timeout)
        Assert.DoesNotContain(this.serverSession.Services, (s SshService) -> s is TestService4)
        let channel = await this.clientSession.OpenChannelAsync().WithTimeout(ServiceTests.Timeout)
        Assert.DoesNotContain(this.serverSession.Services, (s SshService) -> s is TestService4)
        let request = ChannelRequestMessage{RequestType: TestService4.Request, WantReply: true}
        await channel.RequestAsync(request).WithTimeout(ServiceTests.Timeout)
        Assert.Contains(this.serverSession.Services, (s SshService) -> s is TestService4)
        Assert.IsType[TestService4](this.activatedService)
        let testService = this.serverSession.Services.OfType[TestService4]().Single()
        Assert.NotNull(testService.RequestMessage)
        await this.CloseSessions()
    }

    @Fact
    async func ActivateOnChannelTypeChannelRequest() {
        await this.sessionPair.ConnectAsync().WithTimeout(ServiceTests.Timeout)
        Assert.DoesNotContain(this.serverSession.Services, (s SshService) -> s is TestService5)
        let channel = await this
            .clientSession
            .OpenChannelAsync(TestService5.ChannelType)
            .WithTimeout(ServiceTests.Timeout)
        Assert.DoesNotContain(this.serverSession.Services, (s SshService) -> s is TestService5)
        let request = ChannelRequestMessage{RequestType: TestService5.Request, WantReply: true}
        await channel.RequestAsync(request).WithTimeout(ServiceTests.Timeout)
        Assert.Contains(this.serverSession.Services, (s SshService) -> s is TestService5)
        Assert.IsType[TestService5](this.activatedService)
        let testService = this.serverSession.Services.OfType[TestService5]().Single()
        Assert.NotNull(testService.Channel)
        Assert.NotNull(testService.RequestMessage)
        await this.CloseSessions()
    }

    @Fact
    async func SendUnimplementedMessage() {
        await this.sessionPair.ConnectAsync().WithTimeout(ServiceTests.Timeout)
        let messageService = this.sessionPair.ClientSession.ActivateService[MessageService]()
        await messageService.SendMessageAsync(ServiceTests.TestMessage(), CancellationToken.None)
        // Wait for open channel response, to ensure the message is processed.
        await this.sessionPair.ClientSession.OpenChannelAsync()
    }

    @Fact
    async func SendDebugMessage() {
        await this.sessionPair.ConnectAsync().WithTimeout(ServiceTests.Timeout)
        let messageService = this.sessionPair.ClientSession.ActivateService[MessageService]()
        await messageService.SendMessageAsync(DebugMessage("test"), CancellationToken.None)
        // Wait for open channel response, to ensure the message is processed.
        await this.sessionPair.ClientSession.OpenChannelAsync()
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    func ActivateServiceWithoutConfig(useAddService bool) {
        let config = SshSessionConfiguration()
        if useAddService {
            config.AddService(typeof(TestService1))
        } else {
            config.Services.Add(typeof(TestService1), nil)
        }
        using let session = SshClientSession(config, TraceSource("test"))
        let service = session.ActivateService[TestService1]()
        Assert.Null(service.Config)
        Assert.Same(service, session.ActivateService[TestService1]())
    }

    @Theory
    @InlineData(true)
    @InlineData(false)
    func ActivateServiceWithConfig(useAddService bool) {
        let config = SshSessionConfiguration()
        if useAddService {
            config.AddService(typeof(TestService1), this.testConfig)
        } else {
            config.Services.Add(typeof(TestService1), this.testConfig)
        }
        using let session = SshClientSession(config, TraceSource("test"))
        let service = session.ActivateService[TestService1]()
        Assert.Same(this.testConfig, service.Config)
    }

    @Theory
    @InlineData(true, false)
    @InlineData(true, true)
    @InlineData(false, false)
    @InlineData(false, true)
    func ActivateServiceWithoutSuitableConstructorThrows(useAddService bool, withConfig bool) {
        let config = SshSessionConfiguration()
        // TestService3 requires a config; TestService1 does not take a string config.
        let serviceType = if withConfig { typeof(TestService1) } else { typeof(TestService3) }
        let serviceConfig object? = if withConfig { "not a TestServiceConfig" } else { nil }
        if useAddService {
            if withConfig {
                config.AddService(typeof(TestService1), serviceConfig)
            } else {
                config.AddService(typeof(TestService3))
            }
        } else {
            config.Services.Add(serviceType, serviceConfig)
        }
        using let session = SshClientSession(config, TraceSource("test"))
        let ex = Assert.Throws[MissingMethodException](
            () -> {
                if withConfig {
                    session.ActivateService[TestService1]()
                } else {
                    session.ActivateService[TestService3]()
                }
                return
            }
        )
        Assert.Equal(
            "SSH service type '${serviceType.Name}' must have a public constructor " +
                "that takes a SshSession parameter, optionally with a config parameter " +
                "matching the type of a provided configuration object.",
            ex.Message
        )
    }

    private class TestServiceConfig { }

    @ServiceActivation(ServiceRequest = "test-service-1")
    private open class TestService1 : SshService {
        private let disposedCompletion TaskCompletionSource[bool] = TaskCompletionSource[bool]()

        init(session SshSession) : base(session) { }

        init(session SshSession, config TestServiceConfig) : base(session) {
            Config = config
        }

        prop Config TestServiceConfig {
            get;
        }

        prop DisposedTask Task[bool] -> this.disposedCompletion.Task

        protected open override func Dispose(disposing bool) {
            this.disposedCompletion.TrySetResult(disposing)
            base.Dispose(disposing)
        }

        shared {
            const Name string = "test-service-1"
        }
    }

    @ServiceActivation(SessionRequest = "test-service-2")
    private open class TestService2 : SshService {
        init(session SshSession) : base(session) { }

        init(session SshSession, config TestServiceConfig) : base(session) {
            Config = config
        }

        prop Config TestServiceConfig {
            get;
        }

        prop RequestMessage SessionRequestMessage {
            get;
            private set;
        }

        protected open override async func OnSessionRequestAsync(
            request SshRequestEventArgs[SessionRequestMessage],
            cancellation CancellationToken
        ) {
            RequestMessage = request.Request
            request.IsAuthorized = true
            if request.Request.WantReply {
                await SendMessageAsync(SessionRequestSuccessMessage(), cancellation)
            }
        }

        shared {
            const Request string = "test-service-2"
        }
    }

    @ServiceActivation(ChannelType = "test-service-3")
    private open class TestService3 : SshService {
        init(session SshSession, config TestServiceConfig) : base(session) {
            Config = config
        }

        prop Config TestServiceConfig {
            get;
        }

        prop Channel SshChannel {
            get;
            private set;
        }

        protected open override func OnChannelOpeningAsync(
            args SshChannelOpeningEventArgs,
            cancellation CancellationToken
        ) Task {
            Channel = args.Channel
            return Task.CompletedTask
        }

        shared {
            const ChannelType string = "test-service-3"
        }
    }

    @ServiceActivation(ChannelRequest = "test-service-4")
    private open class TestService4 : SshService {
        init(session SshSession) : base(session) { }

        prop RequestMessage ChannelRequestMessage {
            get;
            private set;
        }

        prop Channel SshChannel {
            get;
            private set;
        }

        protected open override func OnChannelRequestAsync(
            channel SshChannel,
            request SshRequestEventArgs[ChannelRequestMessage],
            cancellation CancellationToken
        ) Task {
            Channel = channel
            RequestMessage = request.Request
            request.IsAuthorized = true
            return Task.CompletedTask
        }

        shared {
            const Request string = "test-service-4"
        }
    }

    @ServiceActivation(ChannelType = "test-service-5-channel", ChannelRequest = "test-service-5")
    private open class TestService5 : SshService {
        init(session SshSession) : base(session) { }

        prop Channel SshChannel {
            get;
            private set;
        }

        prop RequestMessage ChannelRequestMessage {
            get;
            private set;
        }

        protected open override func OnChannelRequestAsync(
            channel SshChannel,
            request SshRequestEventArgs[ChannelRequestMessage],
            cancellation CancellationToken
        ) Task {
            Channel = channel
            RequestMessage = request.Request
            request.IsAuthorized = true
            return Task.CompletedTask
        }

        shared {
            const ChannelType string = "test-service-5-channel"
            const Request string = "test-service-5"
        }
    }

    /// A test service capable of sending custom message types.
    @ServiceActivation(ServiceRequest = "test-message-service")
    private class MessageService : SshService {
        init(session SshSession) : base(session) { }

        func SendMessageAsync(message SshMessage, cancellation CancellationToken) Task -> base.SendMessageAsync(
            message,
            cancellation
        )

        shared {
            const Name string = "test-message-service"
        }
    }

    private open class TestMessage : SshMessage {
        open override prop MessageType uint8 -> 199

        protected open override func OnRead(ref reader SshDataReader) { }

        protected open override func OnWrite(ref writer SshDataWriter) { }
    }

    shared {
        private let Timeout TimeSpan = TimeSpan.FromSeconds(20)
    }
}
