package Microsoft.DevTunnels.Ssh.Test

import Microsoft.DevTunnels.Ssh
import System
import Xunit

open class VersionTests {
    @Fact
    func GetLocalVersion() {
        let localVersion = SshVersionInfo.GetLocalVersion()
        Assert.Equal("2.0", localVersion.ProtocolVersion.ToString())
        let name string? = typeof(SshSession).Assembly.GetName().Name
        Assert.Equal(name, localVersion.Name)
        Assert.NotNull(localVersion.Version)
    }

    @Fact
    func ParseVsSshCSVersion() {
        let name string? = typeof(SshSession).Assembly.GetName().Name
        let test = "SSH-2.0-${name}_3.0.0"
        Assert.True(SshVersionInfo.TryParse(test, out var result))
        Assert.Equal("2.0", result.ProtocolVersion.ToString())
        Assert.Equal(name, result.Name)
        Assert.Equal("3.0.0", result.Version?.ToString())
        Assert.Equal(test, result.ToString())
    }

    @Fact
    func ParseVsSSHTSVersion() {
        let test = "SSH-2.0-dev-tunnels-ssh_3.0.0"
        Assert.True(SshVersionInfo.TryParse(test, out var result))
        Assert.Equal("2.0", result.ProtocolVersion.ToString())
        Assert.Equal("3.0.0", result.Version?.ToString())
        Assert.Equal(test, result.ToString())
    }

    @Fact
    func ParseOpenSshVersion() {
        let test = "SSH-2.0-OpenSSH_7.7.7"
        Assert.True(SshVersionInfo.TryParse(test, out var result))
        Assert.Equal("2.0", result.ProtocolVersion.ToString())
        Assert.Equal("OpenSSH", result.Name)
        Assert.Equal("7.7.7", result.Version?.ToString())
        Assert.Equal(test, result.ToString())
    }

    @Fact
    func ParseOpenSshForWindowsVersion() {
        let test = "SSH-2.0-OpenSSH_for_Windows_7.7.7"
        Assert.True(SshVersionInfo.TryParse(test, out var result))
        Assert.Equal("2.0", result.ProtocolVersion.ToString())
        Assert.Equal("OpenSSH for Windows", result.Name)
        Assert.Equal("7.7.7", result.Version?.ToString())
        Assert.Equal(test, result.ToString())
    }

    @Fact
    func ParseOpenSshVersionWithExtraInfo() {
        let test = "SSH-2.0-OpenSSH_7.7.7x1 extra"
        Assert.True(SshVersionInfo.TryParse(test, out var result))
        Assert.Equal("2.0", result.ProtocolVersion.ToString())
        Assert.Equal("OpenSSH", result.Name)
        Assert.Equal("7.7.7", result.Version?.ToString())
        Assert.Equal(test, result.ToString())
    }

    @Fact
    func ParseWithNoSoftwareVersion() {
        let test = "SSH-2.0-test_extra"
        Assert.True(SshVersionInfo.TryParse(test, out var result))
        Assert.Equal("2.0", result.ProtocolVersion.ToString())
        Assert.Equal("test", result.Name)
        Assert.Null(result.Version)
        Assert.Equal(test, result.ToString())
    }
}
