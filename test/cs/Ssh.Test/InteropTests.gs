package Microsoft.DevTunnels.Ssh.Test

import Microsoft.DevTunnels.Ssh
import Microsoft.DevTunnels.Ssh.Algorithms
import Microsoft.DevTunnels.Ssh.Events
import Microsoft.DevTunnels.Ssh.Keys
import Microsoft.DevTunnels.Ssh.Messages
import Microsoft.DevTunnels.Ssh.Tcp
import System
import System.Diagnostics
import System.IO
import System.Linq
import System.Net
import System.Net.Sockets
import System.Runtime.InteropServices
import System.Security.Claims
import System.Text
import System.Threading
import System.Threading.Tasks
import Xunit

@file: DefineSymbol("TRACE")

open class InteropTests {
    private let serverRsaKey IKeyPair
    private let clientRsaKey IKeyPair
    private let testPort Lazy[int32] = Lazy[int32](() -> GetAvailableLocalTcpPort())
    private prop TestPort int32 -> this.testPort.Value
    private let jumpPort Lazy[int32] = Lazy[int32](() -> GetAvailableLocalTcpPort())
    private prop JumpPort int32 -> this.jumpPort.Value

    init() {
        TestTS.Switch.Level = SourceLevels.All
        // TestTS.Listeners.Add(TextWriterTraceListener(Console.Out))
        this.clientRsaKey = SshAlgorithms.PublicKey.RsaWithSha512.GenerateKeyPair()
        this.serverRsaKey = SshAlgorithms.PublicKey.RsaWithSha512.GenerateKeyPair()
    }

    /// Starts an ssh server using the library, then launches an external ssh client
    /// and validates that the client can connect, encrypt and authenticate the session,
    /// and send a command.
    /// @remarks This test case will be skipped on Windows if ssh.exe is not found.
    @SkippableTheory(typeof(PlatformNotSupportedException))
    @InlineData("diffie-hellman-group14-sha256", "rsa-sha2-512", "hmac-sha2-512")
    @InlineData("diffie-hellman-group16-sha512", "rsa-sha2-512", "hmac-sha2-512-etm@openssh.com")
    @InlineData("diffie-hellman-group14-sha256", "ecdsa-sha2-nistp384", "hmac-sha2-512")
    @InlineData("diffie-hellman-group14-sha256", "ecdsa-sha2-nistp521", "hmac-sha2-512")
    @InlineData("ecdh-sha2-nistp384", "ecdsa-sha2-nistp384", "hmac-sha2-512")
    @InlineData("ecdh-sha2-nistp521", "ecdsa-sha2-nistp521", "hmac-sha2-512-etm@openssh.com")
    func InteropWithSshClientTool(kexAlg string, pkAlg string, hmacAlg string) Task {
        return InteropWithSshClient(FindSshExePath("ssh"), string.Empty, kexAlg, pkAlg, hmacAlg)
    }

    private async func InteropWithSshClient(
        exePath string,
        prefixArgs string,
        kexAlgorithmName string,
        publicKeyAlgorithmName string,
        hmacAlgorithmName string,
        reconnect bool = false
    ) {
        let config = SshSessionConfiguration()
        config.KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.EcdhNistp521)
        config.PublicKeyAlgorithms.Add(SshAlgorithms.PublicKey.ECDsaSha2Nistp521)
        let kexAlgorithm = config.KeyExchangeAlgorithms.Single((a KeyExchangeAlgorithm?) -> a?.Name == kexAlgorithmName)
        if !kexAlgorithm!!.IsAvailable {
            throw PlatformNotSupportedException("Algorithm '$kexAlgorithmName' is not available.")
        }
        config.KeyExchangeAlgorithms.Clear()
        config.KeyExchangeAlgorithms.Add(kexAlgorithm)
        let pkAlgorithm = config.PublicKeyAlgorithms.Single(
            (a PublicKeyAlgorithm?) -> a?.Name == publicKeyAlgorithmName
        )
        config.PublicKeyAlgorithms.Clear()
        config.PublicKeyAlgorithms.Add(pkAlgorithm)
        let clientKey = if pkAlgorithm is Rsa {
            this.clientRsaKey
        } else {
            pkAlgorithm!!.GenerateKeyPair()
        }
        let serverKey = if pkAlgorithm is Rsa {
            this.serverRsaKey
        } else {
            pkAlgorithm!!.GenerateKeyPair()
        }
        let hmacAlgorithm = config.HmacAlgorithms.Single((a HmacAlgorithm?) -> a?.Name == hmacAlgorithmName)
        config.HmacAlgorithms.Clear()
        config.HmacAlgorithms.Add(hmacAlgorithm)
        if reconnect {
            config.ProtocolExtensions.Add(SshProtocolExtensionNames.SessionReconnect)
            config.ProtocolExtensions.Add(SshProtocolExtensionNames.SessionLatency)
        }
        // Enable AES-GCM for a subset of test cases. Not all, to keep coverage of HMAC algs.
        if publicKeyAlgorithmName.StartsWith("ecdsa-") && SshAlgorithms.Encryption.Aes256Gcm.IsAvailable {
            config.EncryptionAlgorithms.Clear()
            config.EncryptionAlgorithms.Add(SshAlgorithms.Encryption.Aes256Gcm)
        }
        let server = SshServer(config, TestTS)
        server.Credentials = []IKeyPair{serverKey}
        server.ExceptionRaised += (sender object?, ex Exception) -> {
            Assert.Null(ex)
        }
        let serverTask = server.AcceptSessionsAsync(TestPort, IPAddress.Loopback)
        var sshProcess Process? = nil
        let clientKeyFile = Path.GetTempFileName()
        let knownHostsFile = Path.GetTempFileName()
        try {
            let authenticateCompletion = TaskCompletionSource[bool]()
            let requestCompletion = TaskCompletionSource[CommandRequestMessage]()
            let disconnectCompletion = TaskCompletionSource[bool]()
            let reconnectCompletion = TaskCompletionSource[bool]()
            var isFirstSession = true
            var session SshServerSession? = nil
            server.SessionOpened += (_ object?, s SshServerSession) -> {
                if isFirstSession {
                    isFirstSession = false
                } else {
                    // Ignore reconnecting (non-first) server sessions.
                    return
                }
                session = s
                session.Closed += (__ object?, e SshSessionClosedEventArgs) -> {
                    if e.Exception != nil {
                        authenticateCompletion.TrySetException(e.Exception)
                        requestCompletion.TrySetException(e.Exception!!)
                        disconnectCompletion.TrySetException(e.Exception!!)
                        reconnectCompletion.TrySetException(e.Exception!!)
                    } else {
                        disconnectCompletion.TrySetResult(false)
                        reconnectCompletion.TrySetResult(false)
                    }
                    return
                }
                session!!.Disconnected += (_ object?, e EventArgs) -> {
                    disconnectCompletion.TrySetResult(true)
                    return
                }
                session!!.Reconnected += (_ object?, e EventArgs) -> {
                    reconnectCompletion.TrySetResult(true)
                    return
                }
            }
            server.SessionAuthenticating += (__ object?, e SshAuthenticatingEventArgs) -> {
                if e.AuthenticationType == SshAuthenticationType.ClientPublicKey {
                    if e.PublicKey!!.GetPublicKeyBytes().Equals(clientKey.GetPublicKeyBytes()) {
                        e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
                        authenticateCompletion.TrySetResult(true)
                    } else {
                        authenticateCompletion.TrySetResult(false)
                    }
                }
            }
            server.ChannelRequest += (___ object?, e SshRequestEventArgs[ChannelRequestMessage]) -> {
                if e.RequestType == ChannelRequestTypes.Command {
                    let request = e.Request.ConvertTo[CommandRequestMessage]()
                    requestCompletion.TrySetResult(request)
                    e.IsAuthorized = true
                }
            }
            KeyPair.ExportPrivateKeyFile(clientKey, clientKeyFile, nil, KeyFormat.Pkcs1)
            let keyAlg = serverKey.KeyAlgorithmName
            var serverPublicKey = serverKey.GetPublicKeyBytes()
            File.WriteAllText(
                knownHostsFile,
                (
                    `[` +
                        "${IPAddress.Loopback}" +
                        `]:` +
                        "$TestPort" +
                        ` ` +
                        "$keyAlg" +
                        ` ` +
                        "${serverPublicKey.ToBase64()}" +
                        `
`
                )
            )
            let processOutput = StringBuilder()
            let args = prefixArgs +
                " -v" +
                " -o \"IdentityFile=$clientKeyFile\"" +
                " -o \"UserKnownHostsFile=$knownHostsFile\"" +
                (
                if reconnect {
                    " -o \"Reconnect=true\""
                } else {
                    string.Empty
                }
            ) +
                " -p $TestPort" +
                " -l $TestUsername" +
                " ${IPAddress.Loopback} $TestCommand"
            TestTS.TraceInformation("$exePath $args")
            {
                var __handler0 = StringBuilder.AppendInterpolatedStringHandler(1, 2, processOutput)
                __handler0.AppendFormatted(exePath)
                __handler0.AppendLiteral(" ")
                __handler0.AppendFormatted(args)
                processOutput.AppendLine(&__handler0)
            }
            let startInfo = ProcessStartInfo(exePath, args){
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            }
            let dataReceivedHandler DataReceivedEventHandler = (sender object, e DataReceivedEventArgs) -> {
                if e.Data != nil {
                    processOutput.AppendLine(e.Data)
                    TestTS.TraceEvent(TraceEventType.Verbose, 0, e.Data)
                }
            }
            sshProcess = Process.Start(startInfo)
            sshProcess!!.OutputDataReceived += dataReceivedHandler
            sshProcess!!.ErrorDataReceived += dataReceivedHandler
            sshProcess!!.BeginOutputReadLine()
            sshProcess!!.BeginErrorReadLine()
            try {
                let authenticated = await authenticateCompletion.Task.WithTimeout(InteropTests.Timeout)
                Assert.True(authenticated)
                let commandRequest = await requestCompletion.Task.WithTimeout(InteropTests.Timeout)
                Assert.NotNull(commandRequest)
                Assert.Equal(TestCommand, commandRequest.Command)
                if reconnect {
                    Assert.True(await disconnectCompletion.Task.WithTimeout(InteropTests.Timeout))
                    Assert.True(await reconnectCompletion.Task.WithTimeout(InteropTests.Timeout))
                    Assert.Equal(1, session!!.Metrics.Reconnections)
                    Assert.NotEqual(float32(0.0f), session!!.Metrics.LatencyMinMs)
                    Assert.NotEqual(float32(0.0f), session!!.Metrics.LatencyAverageMs)
                    Assert.NotEqual(float32(0.0f), session!!.Metrics.LatencyMaxMs)
                }
            } catch (ex Exception) {
                throw Exception(ex.Message + `
ssh process output follows:
` + processOutput.ToString(), ex)
            }
            sshProcess!!.OutputDataReceived -= dataReceivedHandler
            sshProcess!!.ErrorDataReceived -= dataReceivedHandler
        } finally {
            if sshProcess != nil && !sshProcess.HasExited {
                sshProcess.Kill()
            }
            File.Delete(clientKeyFile)
            File.Delete(knownHostsFile)
            server.Dispose()
            serverTask.WithTimeout(InteropTests.Timeout).Wait()
        }
    }

    /// Launches an external sshd server, then connects to it using the library and
    /// validates that the client can connect, encrypt, and authenticate the session.
    /// @remarks This test case will be skipped on Windows if sshd.exe is not found.
    @SkippableTheory(typeof(PlatformNotSupportedException))
    @InlineData("diffie-hellman-group14-sha256", "rsa-sha2-512", "hmac-sha2-512")
    @InlineData("diffie-hellman-group16-sha512", "rsa-sha2-512", "hmac-sha2-512-etm@openssh.com")
    @InlineData("diffie-hellman-group14-sha256", "ecdsa-sha2-nistp384", "hmac-sha2-512")
    @InlineData("diffie-hellman-group14-sha256", "ecdsa-sha2-nistp521", "hmac-sha2-512")
    @InlineData("ecdh-sha2-nistp384", "ecdsa-sha2-nistp384", "hmac-sha2-512")
    @InlineData("ecdh-sha2-nistp521", "ecdsa-sha2-nistp521", "hmac-sha2-512-etm@openssh.com")
    func InteropWithSshServerTool(kexAlg string, pkAlg string, hmacAlg string) Task {
        return InteropWithSshServer(FindSshExePath("sshd"), string.Empty, kexAlg, pkAlg, hmacAlg)
    }

    private async func InteropWithSshServer(
        exePath string,
        prefixArgs string,
        kexAlgorithmName string,
        publicKeyAlgorithmName string,
        hmacAlgorithmName string,
        reconnect bool = false
    ) {
        var config SshSessionConfiguration
        var pkAlgorithm PublicKeyAlgorithm
        InitializeSshConfiguration(
            kexAlgorithmName,
            publicKeyAlgorithmName,
            hmacAlgorithmName,
            reconnect,
            out config,
            out pkAlgorithm
        )
        let clientKey = if pkAlgorithm is Rsa {
            this.clientRsaKey
        } else {
            pkAlgorithm.GenerateKeyPair()
        }
        let serverKey = if pkAlgorithm is Rsa {
            this.serverRsaKey
        } else {
            pkAlgorithm.GenerateKeyPair()
        }
        let client = DisconnectableSshClient(config, TestTS)
        var sshdProcess Process? = nil
        let configFile = Path.GetTempFileName()
        let hostKeyFile = Path.GetTempFileName()
        let pidFile = Path.GetTempFileName()
        let authorizedKeysFile = Path.GetTempFileName()
        let processOutput = StringBuilder()
        try {
            KeyPair.ExportPrivateKeyFile(serverKey, hostKeyFile, nil, KeyFormat.Pkcs1)
            KeyPair.ExportPublicKeyFile(clientKey, authorizedKeysFile, KeyFormat.Ssh)
            let args = prefixArgs +
                " -D" +
                " -e" +
                " -o \"LogLevel=VERBOSE\"" +
                " -p $TestPort" +
                " -f \"$configFile\"" +
                " -o \"AuthorizedKeysFile=$authorizedKeysFile\"" +
                " -o \"StrictModes=no\"" +
                " -o \"PidFile=$pidFile\"" +
                " -o \"HostKey=$hostKeyFile\"" +
                " -o \"KexAlgorithms=+diffie-hellman-group14-sha256,diffie-hellman-group16-sha512\""
            TestTS.TraceInformation("$exePath $args")
            {
                var __handler1 = StringBuilder.AppendInterpolatedStringHandler(1, 2, processOutput)
                __handler1.AppendFormatted(exePath)
                __handler1.AppendLiteral(" ")
                __handler1.AppendFormatted(args)
                processOutput.AppendLine(&__handler1)
            }
            let startInfo = ProcessStartInfo(exePath, args){
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            }
            let dataReceivedHandler DataReceivedEventHandler = (sender object, e DataReceivedEventArgs) -> {
                if e.Data != nil {
                    processOutput.AppendLine(e.Data)
                    TestTS.TraceEvent(TraceEventType.Verbose, 0, e.Data)
                }
            }
            sshdProcess = Process.Start(startInfo)
            sshdProcess!!.OutputDataReceived += dataReceivedHandler
            sshdProcess!!.ErrorDataReceived += dataReceivedHandler
            sshdProcess!!.BeginOutputReadLine()
            sshdProcess!!.BeginErrorReadLine()
            var session SshClientSession? = nil
            for var i = 0; session == nil; i++ {
                try {
                    session = await client.OpenSessionAsync(IPAddress.Loopback.ToString(), TestPort).WithTimeout(
                        InteropTests.Timeout
                    )
                } catch (ex Exception) when ex is SocketException ||
                    (ex is SshConnectionException ce && ce.DisconnectReason == SshDisconnectReason.ConnectionLost) ||
                    ex.Message.IndexOf("connection", StringComparison.OrdinalIgnoreCase) >= 0 {
                    if i >= 9 {
                        rethrow
                    }
                    // The server probably isn't listening yet. Wait a bit and try again.
                    await Task.Delay(200 * (i + 1))
                }
            }
            session.Authenticating += (_ object?, e SshAuthenticatingEventArgs) -> {
                if e.AuthenticationType == SshAuthenticationType.ServerPublicKey && e.PublicKey!!.GetPublicKeyBytes()
                    .Equals(serverKey.GetPublicKeyBytes()) {
                    e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
                }
            }
            let serverAuthenticated = await session.AuthenticateServerAsync().WithTimeout(InteropTests.Timeout)
            Assert.True(serverAuthenticated)
            let clientAuthenticated = await session.AuthenticateClientAsync(
                SshClientCredentials(Environment.UserName, clientKey)
            )
                .WithTimeout(InteropTests.Timeout)
            Assert.True(clientAuthenticated)
            await ForwardPortToServer(session)
            await ForwardPortFromServer(session)
            if reconnect {
                await ReconnectToServer(client)
                Assert.Equal(1, session.Metrics.Reconnections)
                Assert.NotEqual(float32(0.0f), session.Metrics.LatencyMinMs)
                Assert.NotEqual(float32(0.0f), session.Metrics.LatencyAverageMs)
                Assert.NotEqual(float32(0.0f), session.Metrics.LatencyMaxMs)
            }
        } catch (ex Exception) {
            throw Exception(ex.Message + `
sshd process output follows:
` + processOutput.ToString(), ex)
        } finally {
            client.Dispose()
            if sshdProcess != nil && !sshdProcess.HasExited {
                sshdProcess.Kill()
                sshdProcess.WaitForExit(5000)
                Assert.True(sshdProcess.HasExited)
            }
            File.Delete(hostKeyFile)
            File.Delete(configFile)
            File.Delete(pidFile)
            File.Delete(authorizedKeysFile)
        }
    }

    /// Starts an ssh server using the library, and another sshd service
    /// and uses the VSSsh server as jump host to connect to sshd.
    /// @remarks This test case will be skipped on Windows if ssh.exe is not found.
    @SkippableFact(typeof(PlatformNotSupportedException))
    func InteropJumpHostTest() {
        InteropJumpHost(FindSshExePath("ssh"), FindSshExePath("sshd"))
    }

    private func InteropJumpHost(sshExePath string, sshdExePath string) {
        var config SshSessionConfiguration
        var pkAlgorithm PublicKeyAlgorithm
        InitializeSshConfiguration(
            "diffie-hellman-group14-sha256",
            Rsa.RsaWithSha512,
            "hmac-sha2-512",
            false,
            out config,
            out pkAlgorithm
        )
        let clientKey = if pkAlgorithm is Rsa {
            this.clientRsaKey
        } else {
            pkAlgorithm.GenerateKeyPair()
        }
        let serverKey = if pkAlgorithm is Rsa {
            this.serverRsaKey
        } else {
            pkAlgorithm.GenerateKeyPair()
        }
        let client = DisconnectableSshClient(config, TestTS)
        var sshdProcess Process? = nil
        var sshProcess Process? = nil
        let configFile = Path.GetTempFileName()
        let hostKeyFile = Path.GetTempFileName()
        let pidFile = Path.GetTempFileName()
        let authorizedKeysFile = Path.GetTempFileName()
        let knownHostsFile = Path.GetTempFileName()
        let clientKeyFile = Path.GetTempFileName()
        let sshConfigFile = Path.GetTempFileName()
        let sshdProcessOutput = StringBuilder()
        var sshProcessOutput = StringBuilder()
        try {
            KeyPair.ExportPrivateKeyFile(serverKey, hostKeyFile, nil, KeyFormat.Pkcs1)
            KeyPair.ExportPublicKeyFile(clientKey, authorizedKeysFile, KeyFormat.Ssh)
            let args = " -D" +
                " -e" +
                " -o \"LogLevel=VERBOSE\"" +
                " -p $TestPort" +
                " -f \"$configFile\"" +
                " -o \"AuthorizedKeysFile=$authorizedKeysFile\"" +
                " -o \"StrictModes=no\"" +
                " -o \"PidFile=$pidFile\"" +
                " -o \"HostKey=$hostKeyFile\"" +
                " -o \"KexAlgorithms=+diffie-hellman-group14-sha256,diffie-hellman-group16-sha512\""
            TestTS.TraceInformation("$sshdExePath $args")
            {
                var __handler2 = StringBuilder.AppendInterpolatedStringHandler(1, 2, sshdProcessOutput)
                __handler2.AppendFormatted(sshdExePath)
                __handler2.AppendLiteral(" ")
                __handler2.AppendFormatted(args)
                sshdProcessOutput.AppendLine(&__handler2)
            }
            let startInfo = ProcessStartInfo(sshdExePath, args){
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            }
            let dataReceivedHandler DataReceivedEventHandler = (sender object, e DataReceivedEventArgs) -> {
                if e.Data != nil {
                    sshdProcessOutput.AppendLine(e.Data)
                    TestTS.TraceEvent(TraceEventType.Verbose, 0, e.Data)
                }
            }
            sshdProcess = Process.Start(startInfo)
            sshdProcess!!.OutputDataReceived += dataReceivedHandler
            sshdProcess!!.ErrorDataReceived += dataReceivedHandler
            sshdProcess!!.BeginOutputReadLine()
            sshdProcess!!.BeginErrorReadLine()
            let authenticateCompletion = TaskCompletionSource[bool]()
            let server = SshServer(config, TestTS)
            server.Credentials = []IKeyPair{serverKey}
            server.ExceptionRaised += (sender object?, ex Exception) -> {
                Assert.Null(ex)
            }
            let serverTask = server.AcceptSessionsAsync(JumpPort, IPAddress.Loopback)
            server.SessionAuthenticating += (__ object?, e SshAuthenticatingEventArgs) -> {
                if e.AuthenticationType == SshAuthenticationType.ClientPublicKey {
                    if e.PublicKey!!.GetPublicKeyBytes().Equals(clientKey.GetPublicKeyBytes()) {
                        e.AuthenticationTask = Task.FromResult[ClaimsPrincipal?](ClaimsPrincipal())
                        authenticateCompletion.TrySetResult(true)
                    } else {
                        authenticateCompletion.TrySetResult(false)
                    }
                }
            }
            KeyPair.ExportPrivateKeyFile(clientKey, clientKeyFile, nil, KeyFormat.Pkcs1)
            let keyAlg = serverKey.KeyAlgorithmName
            var serverPublicKey = serverKey.GetPublicKeyBytes()
            File.WriteAllText(
                knownHostsFile,
                (
                    `[` +
                        "${IPAddress.Loopback}" +
                        `]:` +
                        "$TestPort" +
                        ` ` +
                        "$keyAlg" +
                        ` ` +
                        "${serverPublicKey.ToBase64()}" +
                        `
[` +
                        "${IPAddress.Loopback}" +
                        `]:` +
                        "$JumpPort" +
                        ` ` +
                        "$keyAlg" +
                        ` ` +
                        "${serverPublicKey.ToBase64()}" +
                        `
`
                )
            )
            File.WriteAllText(sshConfigFile, (`Host VSSsh
  HostName ` + "${IPAddress.Loopback}" + `
  Port ` + "$JumpPort" + `
  IdentityFile ` + "$clientKeyFile" + `
  UserKnownHostsFile ` + "$knownHostsFile" + `
  User ` + "$TestUsername" + `

`) + (`Host TargetSsh
  HostName ` + "${IPAddress.Loopback}" + `
  Port ` + "$TestPort" + `
  IdentityFile ` + "$clientKeyFile" + `
  UserKnownHostsFile ` + "$knownHostsFile" + `
  ProxyJump VSSsh
`))
            sshProcessOutput = StringBuilder()
            let sshArgs = " -v" + " -F \"$sshConfigFile\"" + " TargetSsh \"echo abc\""
            TestTS.TraceInformation("$sshExePath $sshArgs")
            {
                let __handler3 = sshProcessOutput
                var __handler4 = StringBuilder.AppendInterpolatedStringHandler(1, 2, __handler3)
                __handler4.AppendFormatted(sshExePath)
                __handler4.AppendLiteral(" ")
                __handler4.AppendFormatted(sshArgs)
                __handler3.AppendLine(&__handler4)
            }
            let sshStartInfo = ProcessStartInfo(sshExePath, sshArgs){
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            }
            var foundTestCommand = false
            let sshDataReceivedHandler DataReceivedEventHandler = (sender object, e DataReceivedEventArgs) -> {
                if e.Data != nil {
                    if e.Data!!.Length > 0 && e.Data == "abc" {
                        foundTestCommand = true
                    }
                    sshProcessOutput.AppendLine(e.Data)
                    TestTS.TraceEvent(TraceEventType.Verbose, 0, e.Data)
                }
            }
            sshProcess = Process.Start(sshStartInfo)
            sshProcess!!.OutputDataReceived += sshDataReceivedHandler
            sshProcess!!.ErrorDataReceived += sshDataReceivedHandler
            sshProcess!!.BeginOutputReadLine()
            sshProcess!!.BeginErrorReadLine()
            sshProcess!!.WaitForExit(10000)
            if !sshProcess!!.HasExited {
                throw Exception("SSH Process did not exit")
            }
            // WaitForExit(timeout) does not wait for async output handlers to finish.
            // Call WaitForExit() (no timeout) to flush pending OutputDataReceived events.
            sshProcess!!.WaitForExit()
            if !foundTestCommand {
                throw Exception("Did not execute test command \"echo abc\"")
            }
        } catch (ex Exception) {
            throw Exception(ex.Message + `
sshd process output follows:
` + sshdProcessOutput.ToString() + `
ssh process output follows:
` + sshProcessOutput.ToString(), ex)
        } finally {
            client.Dispose()
            if sshdProcess != nil && !sshdProcess.HasExited {
                sshdProcess.Kill()
                sshdProcess.WaitForExit(5000)
                Assert.True(sshdProcess.HasExited)
            }
            if sshProcess != nil && !sshProcess.HasExited {
                sshProcess.Kill()
                sshProcess.WaitForExit(5000)
                Assert.True(sshProcess.HasExited)
            }
            File.Delete(hostKeyFile)
            File.Delete(configFile)
            File.Delete(pidFile)
            File.Delete(authorizedKeysFile)
            File.Delete(knownHostsFile)
            File.Delete(clientKeyFile)
            File.Delete(sshConfigFile)
        }
    }

    private async func ForwardPortToServer(session SshClientSession?) {
        let serverListener = TcpListener(IPAddress.Loopback, 0)
        serverListener.Start()
        try {
            let serverPort = (cast[IPEndPoint](serverListener.LocalEndpoint)).Port
            using let forwarder = await session!!.ForwardToRemotePortAsync(
                IPAddress.Loopback,
                0,
                IPAddress.Loopback.ToString(),
                serverPort
            )
            let acceptTask = serverListener.AcceptTcpClientAsync()
            using let clientConnection = TcpClient()
            await clientConnection.ConnectAsync(forwarder.LocalIPAddress, forwarder.LocalPort)
            let clientStream = clientConnection.GetStream()
            using let serverConnection = await acceptTask.WithTimeout(InteropTests.Timeout)
            let serverStream = serverConnection.GetStream()
            let writeBuffer = []uint8{1, 2, 3}
            await clientStream.WriteAsync(writeBuffer, 0, writeBuffer.Length)
            await serverStream.WriteAsync(writeBuffer, 0, writeBuffer.Length)
            let readBuffer = [10]uint8
            var count = await serverStream.ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(InteropTests.Timeout)
            Assert.Equal(writeBuffer.Length, count)
            count = await clientStream.ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(InteropTests.Timeout)
            Assert.Equal(writeBuffer.Length, count)
        } finally {
            serverListener.Stop()
        }
    }

    private async func ForwardPortFromServer(session SshClientSession?) {
        let clientListener = TcpListener(IPAddress.Loopback, 0)
        clientListener.Start()
        try {
            let clientPort = (cast[IPEndPoint](clientListener.LocalEndpoint)).Port
            using let forwarder RemotePortForwarder? = await session!!.ForwardFromRemotePortAsync(
                IPAddress.Loopback,
                0,
                IPAddress.Loopback.ToString(),
                clientPort
            )
            let acceptTask = clientListener.AcceptTcpClientAsync()
            using let serverConnection = TcpClient()
            await TestTaskExtensions.WaitUntil(
                async () -> {
                    try {
                        await serverConnection.ConnectAsync(IPAddress.Loopback, forwarder!!.RemotePort)
                        return true
                    } catch {
                        return false
                    }
                }
            )
                .WithTimeout(InteropTests.Timeout)
            let serverStream = serverConnection.GetStream()
            using let clientConnection = await acceptTask.WithTimeout(InteropTests.Timeout)
            let clientStream = clientConnection.GetStream()
            let writeBuffer = []uint8{1, 2, 3}
            await clientStream.WriteAsync(writeBuffer, 0, writeBuffer.Length)
            await serverStream.WriteAsync(writeBuffer, 0, writeBuffer.Length)
            let readBuffer = [10]uint8
            var count = await serverStream.ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(InteropTests.Timeout)
            Assert.Equal(writeBuffer.Length, count)
            count = await clientStream.ReadAsync(readBuffer, 0, readBuffer.Length).WithTimeout(InteropTests.Timeout)
            Assert.Equal(writeBuffer.Length, count)
        } finally {
            clientListener.Stop()
        }
    }

    private async func ReconnectToServer(client DisconnectableSshClient) {
        let session = client.Sessions.Single()
        // Reconnect is not enabled until a few messages are exchanged.
        await TestTaskExtensions.WaitUntil(
            () -> session.ProtocolExtensions?.ContainsKey(SshProtocolExtensionNames.SessionReconnect) == true
        )
            .WithTimeout(InteropTests.Timeout)
        client.Disconnect()
        // Wait for async processing of the disconnection.
        await TestTaskExtensions.WaitUntil(() -> !session.IsConnected).WithTimeout(InteropTests.Timeout)
        Assert.False(session.IsConnected)
        await client.ReconnectSessionAsync(session, IPAddress.Loopback.ToString(), TestPort).WithTimeout(
            InteropTests.Timeout
        )
    }

    private open class DisconnectableSshClient : SshClient {
        private var stream Stream

        init(config SshSessionConfiguration, trace TraceSource) : base(config, trace) { }

        protected open override async func OpenConnectionAsync(
            host string,
            port int32,
            cancellation CancellationToken
        ) Stream {
            this.stream = await base.OpenConnectionAsync(host, port, cancellation)
            return this.stream
        }

        func Disconnect() {
            this.stream.Close()
        }
    }

    shared {
        private let TestTS TraceSource = TraceSource("SessionTests")
        private let Timeout TimeSpan = TimeSpan.FromSeconds(15)
        private const TestUsername string = "testuser"
        private const TestCommand string = "testcommand"

        private func InitializeSshConfiguration(
            kexAlgorithmName string,
            publicKeyAlgorithmName string,
            hmacAlgorithmName string,
            reconnect bool,
            out config SshSessionConfiguration,
            out pkAlgorithm PublicKeyAlgorithm
        ) {
            config = SshSessionConfiguration()
            config.AddService(typeof(PortForwardingService))
            config.KeyExchangeAlgorithms.Add(SshAlgorithms.KeyExchange.EcdhNistp521)
            config.PublicKeyAlgorithms.Add(SshAlgorithms.PublicKey.ECDsaSha2Nistp521)
            let kexAlgorithm = config.KeyExchangeAlgorithms.Single(
                (a KeyExchangeAlgorithm?) -> a?.Name == kexAlgorithmName
            )
            if !kexAlgorithm!!.IsAvailable {
                throw PlatformNotSupportedException("Algorithm '$kexAlgorithmName' is not available.")
            }
            config.KeyExchangeAlgorithms.Clear()
            config.KeyExchangeAlgorithms.Add(kexAlgorithm)
            pkAlgorithm = config.PublicKeyAlgorithms.Single(
                (a PublicKeyAlgorithm?) -> a?.Name == publicKeyAlgorithmName
            )!!
            config.PublicKeyAlgorithms.Clear()
            config.PublicKeyAlgorithms.Add(pkAlgorithm)
            let hmacAlgorithm = config.HmacAlgorithms.Single((a HmacAlgorithm?) -> a?.Name == hmacAlgorithmName)
            config.HmacAlgorithms.Clear()
            config.HmacAlgorithms.Add(hmacAlgorithm)
            if reconnect {
                config.ProtocolExtensions.Add(SshProtocolExtensionNames.SessionReconnect)
                config.ProtocolExtensions.Add(SshProtocolExtensionNames.SessionLatency)
            }
            // Enable AES-GCM for a subset of test cases. Not all, to keep coverage of HMAC algs.
            if publicKeyAlgorithmName.StartsWith("ecdsa-") && SshAlgorithms.Encryption.Aes256Gcm.IsAvailable {
                config.EncryptionAlgorithms.Clear()
                config.EncryptionAlgorithms.Add(SshAlgorithms.Encryption.Aes256Gcm)
            }
        }

        private func FindSshExePath(name string) string {
            if !RuntimeInformation.IsOSPlatform(OSPlatform.Windows) {
                let pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty
                for dir in pathEnv.Split(Path.PathSeparator) {
                    if !string.IsNullOrEmpty(dir) {
                        let dirAndName = Path.Combine(dir, name)
                        if File.Exists(dirAndName) {
                            return dirAndName
                        }
                    }
                }
                throw PlatformNotSupportedException(name + "executable not found.")
            } else {
                //
                // var devPath = $@"D:\openssh-portable\bin\x64\Debug\{name}.exe";
                // if (File.Exists(devPath))
                // {
                // return devPath;
                // }
                //
                // OpenSSH tools are not typically in %PATH% on Windows.
                // Look for them in common installation locations.
                let relativePath = "OpenSSH\\$name.exe"
                for specialFolder in[]Environment
                    .SpecialFolder{
                    Environment.SpecialFolder.System,
                    Environment.SpecialFolder.ProgramFiles,
                    Environment.SpecialFolder.ProgramFilesX86
                } {
                    let sshPath = Path.Combine(Environment.GetFolderPath(specialFolder), relativePath)
                    if File.Exists(sshPath) {
                        return sshPath
                    }
                }
                throw PlatformNotSupportedException(
                    name +
                        ".exe not found. Install OpenSSH from " +
                        "https://github.com/PowerShell/Win32-OpenSSH/wiki/Install-Win32-OpenSSH"
                )
            }
        }

        private func GetAvailableLocalTcpPort() int32 {
            // Get any available local tcp port
            let listener = TcpListener(IPAddress.Loopback, 0)
            listener.Start()
            let port = (cast[IPEndPoint](listener.LocalEndpoint)).Port
            listener.Stop()
            return port
        }
    }
}
