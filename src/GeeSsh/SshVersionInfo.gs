// Copyright (c) Microsoft. All rights reserved.

package GeeSsh

import System
import System.Diagnostics
import System.Linq

/// Parses the SSH software name and version from the version string exchanged via the
/// initial packets sent between client and server.
@DebuggerDisplay("{ToString(),nq}")
open class SshVersionInfo {
    private init(versionString string, protocolVersion Version, name string, version Version?) {
        VersionString = versionString
        ProtocolVersion = protocolVersion
        Name = name
        Version = version
    }

    private prop VersionString string {
        get;
    }

    /// Gets the SSH protocol version, currently always "2.0".
    prop ProtocolVersion Version {
        get;
    }

    /// Gets the name of the SSH application or library.
    prop Name string {
        get;
    }

    /// Gets the version of the SSH application or library.
    prop Version Version? {
        get;
    }

    /// Returns the original SSH version string that was parsed.
    open override func ToString() string -> VersionString

    /// Gets a value indicating whether this version info represents some version of
    /// this library.
    prop IsVsSsh bool -> IsVsSshCS || IsVsSshTS

    private prop IsVsSshCS bool -> Name == "Microsoft.VisualStudio.Ssh" ||
        Name == "Microsoft.DevTunnels.Ssh" ||
        Name == "GeeSsh"
    private prop IsVsSshTS bool -> Name == "vs-ssh" || Name == "dev-tunnels-ssh"

    shared {
        /// Attempts to parse an SSH version string into a version info object.
        func TryParse(versionString string?, out versionInfo SshVersionInfo?) bool {
            if versionString == nil {
                throw ArgumentNullException("versionString")
            }
            let versionParts = versionString.Split([]char{'-'}, 3)
            if versionParts.Length != 3 || versionParts[0] != "SSH" {
                versionInfo = nil
                return false
            }
            if !Version.TryParse(versionParts[1], out var protocolVersion) {
                versionInfo = nil
                return false
            }
            var name string
            var version Version?
            let nameAndVersion = versionParts[2]
            let spaceIndex = nameAndVersion.IndexOf(' ')
            let lastUnderscoreBeforeSpace = nameAndVersion.LastIndexOf(
                '_',
                if spaceIndex >= 0 {
                    spaceIndex
                } else {
                    nameAndVersion.Length - 1
                }
            )
            if lastUnderscoreBeforeSpace >= 0 {
                name = nameAndVersion.Substring(0, lastUnderscoreBeforeSpace).Replace('_', ' ')
                // Ignore any non-digit characters after the version.
                var versionNumbers = nameAndVersion.Substring(lastUnderscoreBeforeSpace + 1)
                for var i = 0; i < versionNumbers.Length; i++ {
                    if !char.IsDigit(versionNumbers[i]) && versionNumbers[i] != '.' {
                        versionNumbers = versionNumbers.Substring(0, i)
                        break
                    }
                }
                if !Version.TryParse(versionNumbers, out version) {
                    version = nil
                }
            } else {
                name = nameAndVersion
                version = nil
            }
            versionInfo = SshVersionInfo(versionString, protocolVersion, name, version)
            return true
        }

        /// Gets the version info for the current SSH library.
        func GetLocalVersion() SshVersionInfo {
            let assembly = typeof(SshSession).Assembly
            let assemblyName = assembly.GetName().Name!!
            var assemblyVersion = assembly.GetName().Version!!
            assemblyVersion = Version(assemblyVersion.Major, assemblyVersion.Minor)
            let protocolVersion = Version(2, 0)
            let versionString = "SSH-$protocolVersion-${assemblyName}_$assemblyVersion"
            return SshVersionInfo(versionString, protocolVersion, assemblyName, assemblyVersion)
        }
    }
}
