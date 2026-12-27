// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Services

import System
import System.Collections.Generic
import System.Reflection

/// Attribute that declares how an SSH service gets activated. One or more activation
/// attributes must be applied to subclasses of (cref:SshService).
@AttributeUsage(AttributeTargets.Class, AllowMultiple = true)
class ServiceActivationAttribute : Attribute {
    /// Activate the service when a service request is received for the specified name.
    /// @remarks Only server-side services can be activated using a service request from the client.
    /// (Other activation methods can work in either direction.)
    prop ServiceRequest string?

    /// Activate the service when a session request is received for the specified request type.
    prop SessionRequest string?

    /// Activate the service when a request is received to open a channel of the specified
    /// channel type.
    prop ChannelType string?

    /// Activate the service when a channel request is received for the specified channel
    /// request type.
    /// @remarks If both (cref:ChannelType) and (cref:ChannelRequest) are set,
    /// then the service is activated only when the specified request is received on the
    /// specified channel type.
    prop ChannelRequest string?

    shared {
        /// Locates a service type in configuration, using a predicate to check service
        /// activation attributes.
        /// @param serviceConfigs Service configuration dictionary from
        /// (cref:SshSessionConfiguration.Services)
        /// @param predicate Function to test whether a service activation attribute
        /// matches some condition.
        /// @returns Service type and service configuration object, or (null, null) if
        /// no service type satisfies the predicate.
        internal func FindService(
            serviceConfigs IDictionary[Type, object?],
            predicate Predicate[ServiceActivationAttribute]
        )(ServiceType Type?, ServiceConfig object?) {
            for serviceTypeAndConfig in serviceConfigs {
                let activationAttributes = serviceTypeAndConfig.Key.GetCustomAttributes[ServiceActivationAttribute]()
                var foundAttribute = false
                for activationAttribute in activationAttributes {
                    foundAttribute = true
                    if predicate(activationAttribute) {
                        return (serviceTypeAndConfig.Key, serviceTypeAndConfig.Value)
                    }
                }
                if !foundAttribute {
                    throw MissingMethodException(
                        "SSH service type '${serviceTypeAndConfig.Key.Name}' must have one or more " +
                            "${"ServiceActivationAttribute"}s."
                    )
                }
            }
            return (nil, nil)
        }
    }
}
