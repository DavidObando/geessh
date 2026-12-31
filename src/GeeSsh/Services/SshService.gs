package GeeSsh.Services

import GeeSsh
import GeeSsh.Events
import GeeSsh.Messages
import System
import System.Collections.Generic
import System.Diagnostics
import System.Diagnostics.CodeAnalysis
import System.Reflection
import System.Threading
import System.Threading.Tasks

/// Base class for SSH services that handle incoming requests.
/// @remarks Services can be on either the server side or the client side, because either side may
/// send requests to the other's services.
///
/// Service subclasses must have one or more (cref:ServiceActivationAttribute)s
/// applied to them to declare the type(s) of requests that cause the service to be activated.
/// Only one instance of each service type gets activated for a session, even if there are
/// multiple activation rules. After activation, a service remains active for the duration
/// of the session, handling any additional requests, until it is disposed when the session
/// is disposed.
///
/// To enable activation of a service, add the service type with
/// (cref:SshSessionConfiguration.AddService). When a service is activated, the session
/// raises a (cref:SshSession.ServiceActivated) event.
abstract class SshService : IDisposable {
    private var disposed bool

    /// Creates a new instance of an SSH service for a session.
    /// @param session The session that activated the service.
    /// @remarks Subclasses must provide a constructor that takes either a single (cref:SshSession)
    /// parameter, or a session parameter and a configuration parameter. The optional config
    /// object is passed in as a value in the (cref:SshSessionConfiguration.Services)
    /// dictionary. The config object can be any type.
    protected init(session SshSession?) {
        if session == nil {
            throw ArgumentNullException("session")
        }
        Session = session
    }

    /// Gets the session that activated this service.
    prop Session SshSession {
        get;
    }

    /// Gets the session trace source.
    protected prop Trace TraceSource -> Session.Trace

    /// Services that are activated via session requests must override this method to handle
    /// incoming session requests.
    /// @remarks Implementations must set (cref:SshRequestEventArgs{T}.IsAuthorized) or
    /// (cref:SshRequestEventArgs{T}.ResponseTask) to indicate whether the request
    /// was allowed.
    protected open func OnSessionRequestAsync(
        request SshRequestEventArgs[SessionRequestMessage]?,
        cancellation CancellationToken
    ) Task {
        if request == nil {
            throw ArgumentNullException("request")
        }
        Session.OnSessionRequest(request)
        return Task.CompletedTask
    }

    /// Sends any message.
    protected async func SendMessageAsync(message SshMessage, cancellation CancellationToken) {
        await Session.SendMessageAsync(message, cancellation).ConfigureAwait(false)
    }

    /// Services that are activated via channel types must override this method to handle
    /// incoming requests to open a channel.
    /// @remarks Implementations may set (cref:SshChannelOpeningEventArgs.FailureReason) or
    /// (cref:SshChannelOpeningEventArgs.OpeningTask) to block opening of the channel.
    /// The default behavior allows the channel to open.
    ///
    /// Requests on the opened channel will not be directed to (cref:OnChannelRequestAsync)
    /// unless the service also declares activation on specific channel request(s). Otherwise,
    /// an implementation of this method may add any event-handlers to the
    /// (cref:SshChannelOpeningEventArgs.Channel) including a request event handler.
    protected open func OnChannelOpeningAsync(
        request SshChannelOpeningEventArgs?,
        cancellation CancellationToken
    ) Task {
        if request == nil {
            throw ArgumentNullException("request")
        }
        return Session.OnChannelOpeningAsync(request, cancellation, resolveService: false)
    }

    /// Services that are activated via channel requests must override this method to handle
    /// incoming channel requests.
    /// @remarks Implementations must set (cref:SshRequestEventArgs{T}.IsAuthorized) or
    /// (cref:SshRequestEventArgs{T}.ResponseTask) to indicate whether the request
    /// was allowed.
    protected open func OnChannelRequestAsync(
        channel SshChannel,
        request SshRequestEventArgs[ChannelRequestMessage],
        cancellation CancellationToken
    ) Task {
        return Task.CompletedTask
    }

    // G# has no `protected internal`; these wrappers give the session access to the
    // protected service hooks.
    internal func InvokeSessionRequestAsync(
        request SshRequestEventArgs[SessionRequestMessage]?,
        cancellation CancellationToken
    ) Task -> OnSessionRequestAsync(request, cancellation)

    internal func InvokeChannelOpeningAsync(
        request SshChannelOpeningEventArgs?,
        cancellation CancellationToken
    ) Task -> OnChannelOpeningAsync(request, cancellation)

    internal func InvokeChannelRequestAsync(
        channel SshChannel,
        request SshRequestEventArgs[ChannelRequestMessage],
        cancellation CancellationToken
    ) Task -> OnChannelRequestAsync(channel, request, cancellation)

    /// Diposes the service; called when the session is disposing.
    func Dispose() {
        Dispose(true)
        GC.SuppressFinalize(this)
    }

    /// Subclasses may override this method to dispose any resources.
    /// @param disposing True if managed objects are disposed.
    protected open func Dispose(disposing bool) {
        if this.disposed {
            return
        }
        this.disposed = true
        try {
            Disposed?(this, EventArgs.Empty)
        } catch (Exception) {
            // Ignore any exceptions thrown by disposed event handlers.
        }
    }

    /// Event raised when this service is disposed.
    event Disposed EventHandler[EventArgs]

    shared {
        /// Instantiates a service from a service type and optional configuration object.
        /// @remarks Built-in services are constructed directly. Other services use the
        /// constructors that were found when the service type was added with
        /// (cref:SshSessionConfiguration.AddService).
        internal func Activate(session SshSession, serviceType Type, serviceConfig object?) SshService {
            // Construct built-in services non-dynamically (avoiding reflection).
            if serviceType == typeof(KeyExchangeService) {
                return KeyExchangeService(session)
            } else if serviceType == typeof(AuthenticationService) {
                return AuthenticationService(session)
            } else if serviceType == typeof(ConnectionService) {
                return ConnectionService(session)
            } else {
                var constructors []ConstructorInfo
                if !session.Config.TryGetServiceConstructors(serviceType, out constructors) {
                    constructors = GetUnregisteredActivationConstructors(serviceType)
                }
                return DynamicActivate(session, serviceType, serviceConfig, constructors)
            }
        }

        /// Gets the public constructors of a service type that may be used to activate it: those
        /// that take a (cref:SshSession) parameter, optionally followed by a config parameter.
        internal func GetActivationConstructors(
            @DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors) serviceType Type
        ) []ConstructorInfo {
            let constructors = List[ConstructorInfo]()
            for constructor in serviceType.GetConstructors(BindingFlags.Public | BindingFlags.Instance) {
                let parameters = constructor.GetParameters()
                if (parameters.Length == 1 || parameters.Length == 2) &&
                    parameters[0].ParameterType == typeof(SshSession) {
                    constructors.Add(constructor)
                }
            }
            return constructors.ToArray()
        }

        /// Gets the activation constructors of a service type that was added directly to
        /// (cref:SshSessionConfiguration.Services) instead of with
        /// (cref:SshSessionConfiguration.AddService).
        @UnconditionalSuppressMessage(
            "Trimming",
            "IL2067:DynamicallyAccessedMembers",
            Justification = "Only reached for service types added directly to SshSessionConfiguration.Services. Built-in services are constructed directly, and services added with AddService use the constructors found when they were added. Trimmed and NativeAOT applications must use AddService, as documented."
        )
        private func GetUnregisteredActivationConstructors(serviceType Type) []ConstructorInfo {
            return GetActivationConstructors(serviceType)
        }

        private func DynamicActivate(
            session SshSession,
            serviceType Type,
            serviceConfig object?,
            constructors []ConstructorInfo
        ) SshService {
            for constructor in constructors {
                let parameters = constructor.GetParameters()
                if serviceConfig == nil && parameters.Length == 1 {
                    let service = cast[SshService](constructor.Invoke([]object? {session}))
                    return service
                } else if serviceConfig != nil &&
                    parameters.Length == 2 &&
                    parameters[1].ParameterType.IsAssignableFrom(serviceConfig.GetType()) {
                    let service = cast[SshService](constructor.Invoke([]object? {session, serviceConfig}))
                    return service
                }
            }
            throw MissingMethodException(
                "SSH service type '${serviceType.Name}' must have a public constructor " +
                    "that takes a SshSession parameter, optionally with a config parameter " +
                    "matching the type of a provided configuration object."
            )
        }
    }
}
