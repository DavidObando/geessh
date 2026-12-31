using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using GeeSsh;
using GeeSsh.Algorithms;
using GeeSsh.Events;
using GeeSsh.IO;
using GeeSsh.Keys;
using GeeSsh.Messages;
using GeeSsh.Services;
using GeeSsh.Tcp;

namespace GeeSsh.AotSmoke;

/// <summary>
/// Exercises the GeeSsh libraries in a trimmed or NativeAOT app. Exits non-zero on any failure.
/// </summary>
public static class Program
{
    private const byte SshMsgChannelData = 94;
    private static readonly TimeSpan OverallTimeout = TimeSpan.FromSeconds(20);

    public static async Task<int> Main()
    {
        try
        {
            await RunAsync().WaitAsync(OverallTimeout);
            Console.WriteLine("PASS: all smoke checks succeeded.");
            return 0;
        }
        catch (TimeoutException)
        {
            Console.Error.WriteLine($"FAIL: the smoke checks did not finish within {OverallTimeout.TotalSeconds} s.");
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"FAIL: {ex}");
            return 1;
        }
    }

    private static async Task RunAsync()
    {
        var (clientKey, serverKey) = CheckKeyRoundTrip();
        CheckCustomMessages();
        await CheckSessionAsync(clientKey, serverKey);
    }

    private static (IKeyPair ClientKey, IKeyPair ServerKey) CheckKeyRoundTrip()
    {
        var algorithm = SshAlgorithms.PublicKey.ECDsaSha2Nistp256;
        var clientKey = algorithm.GenerateKeyPair();
        var serverKey = algorithm.GenerateKeyPair();

        var exported = KeyPair.ExportPrivateKey(clientKey);
        var imported = KeyPair.ImportKey(exported);
        Check(imported.HasPrivateKey, "the imported key has a private key");
        Check(
            imported.GetPublicKeyBytes() == clientKey.GetPublicKeyBytes(),
            "the imported key matches the exported key");

        const string passphrase = "smoke-test";
        var encrypted = KeyPair.ExportPrivateKey(clientKey, passphrase, KeyFormat.OpenSsh);
        var decrypted = KeyPair.ImportKey(encrypted, passphrase);
        Check(
            decrypted.GetPublicKeyBytes() == clientKey.GetPublicKeyBytes(),
            "the passphrase-protected key round trips");

        Pass("ECDSA key generation and private key export/import");
        return (decrypted, serverKey);
    }

    private static void CheckCustomMessages()
    {
        var config = new SshSessionConfiguration();
        config.AddMessage(typeof(SmokeMessage));
        config.AddMessage(typeof(SmokeContextMessage), SmokeContextMessage.Context);

        var created = SshMessage.TryCreate(config, SmokeMessage.Number, null);
        Check(created is SmokeMessage, "TryCreate creates the custom message");

        var original = new SmokeMessage { Text = "hello" };
        var reader = new SshDataReader(original.ToBuffer());
        created!.Read(ref reader);
        Check(((SmokeMessage)created).Text == "hello", "the custom message reads its data");

        var contextual = SshMessage.TryCreate(config, SmokeContextMessage.Number, SmokeContextMessage.Context);
        Check(contextual is SmokeContextMessage, "TryCreate creates the contextual custom message");
        Check(
            SshMessage.TryCreate(config, SmokeContextMessage.Number, null) is null,
            "the contextual message is not created without its context");

        Check(
            SshMessage.TryCreate(config, SshMsgChannelData, null) is ChannelDataMessage,
            "TryCreate creates a built-in message");

        Pass("custom messages registered with AddMessage");
    }

    private static async Task CheckSessionAsync(IKeyPair clientKey, IKeyPair serverKey)
    {
        var serverConfig = new SshSessionConfiguration();
        serverConfig.AddService(typeof(PortForwardingService));
        serverConfig.AddService(typeof(SmokeService));
        serverConfig.AddService(typeof(SmokeConfigService), new SmokeServiceConfig("configured"));

        var clientConfig = new SshSessionConfiguration();
        clientConfig.AddService(typeof(PortForwardingService));

        var trace = new TraceSource("GeeSsh.AotSmoke", SourceLevels.Warning);
        using var server = new SshServer(serverConfig, trace);
        server.Credentials = new SshServerCredentials(serverKey);
        server.SessionAuthenticating += (_, e) =>
        {
            var authorized =
                (e.AuthenticationType == SshAuthenticationType.ClientPublicKeyQuery ||
                 e.AuthenticationType == SshAuthenticationType.ClientPublicKey) &&
                e.Username == "smoke" &&
                e.PublicKey?.GetPublicKeyBytes() == clientKey.GetPublicKeyBytes();
            e.AuthenticationTask = Task.FromResult<ClaimsPrincipal?>(authorized ? new ClaimsPrincipal() : null);
        };
        var serverExceptions = new StringBuilder();
        server.ExceptionRaised += (_, ex) =>
        {
            lock (serverExceptions)
            {
                serverExceptions.AppendLine(ex.ToString());
            }
        };

        var serverPort = GetAvailablePort();
        var acceptTask = server.AcceptSessionsAsync(serverPort, IPAddress.Loopback);

        using var client = new SshClient(clientConfig, trace);
        var session = await ConnectWithRetryAsync(client, serverPort, acceptTask);
        // The server host key is only known after an encrypted key exchange.
        var serverKeyVerified = false;
        session.Authenticating += (_, e) =>
        {
            var trusted =
                e.AuthenticationType == SshAuthenticationType.ServerPublicKey &&
                e.PublicKey?.GetPublicKeyBytes() == serverKey.GetPublicKeyBytes();
            serverKeyVerified |= trusted;
            e.AuthenticationTask = Task.FromResult<ClaimsPrincipal?>(trusted ? new ClaimsPrincipal() : null);
        };

        Check(
            await session.AuthenticateAsync(new SshClientCredentials("smoke", clientKey)),
            "the client authenticates with its public key");
        Check(serverKeyVerified, "the client verified the server host key from the encrypted key exchange");
        Pass("encrypted session over loopback TCP with public key authentication");

        var serverSession = server.Sessions.Single();
        var serverChannelTask = serverSession.AcceptChannelAsync();
        var clientChannel = await session.OpenChannelAsync();
        var serverChannel = await serverChannelTask;
        var echoTask = EchoAsync(serverChannel);
        using (var stream = new SshStream(clientChannel))
        {
            await CheckRoundTripAsync(stream, "channel data over SshStream");
        }
        await echoTask;
        Pass("channel data round trip over SshStream");

        var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        try
        {
            var echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;
            var tcpEchoTask = AcceptAndEchoAsync(echoListener);
            using (var forwarded = await session.StreamToRemotePortAsync("127.0.0.1", echoPort))
            {
                await CheckRoundTripAsync(forwarded, "data forwarded to a remote port");
            }
            await tcpEchoTask;
        }
        finally
        {
            echoListener.Stop();
        }
        Pass("TCP port forwarding with StreamToRemotePortAsync");

        Check(
            await session.RequestAsync(new SessionRequestMessage { RequestType = SmokeService.RequestType, WantReply = true }),
            "the custom service handles its session request");
        Check(
            await session.RequestAsync(new SessionRequestMessage { RequestType = SmokeConfigService.RequestType, WantReply = true }),
            "the custom service with a config object handles its session request");
        Check(
            serverSession.GetService<SmokeService>() is not null,
            "the custom service is activated");
        Check(
            serverSession.GetService<SmokeConfigService>()?.Config.Value == "configured",
            "the custom service is activated with its config object");
        Pass("custom services registered with AddService");

        await session.CloseAsync(SshDisconnectReason.ByApplication);
        lock (serverExceptions)
        {
            Check(serverExceptions.Length == 0, $"the server raised no exceptions: {serverExceptions}");
        }
    }

    private static async Task<SshClientSession> ConnectWithRetryAsync(SshClient client, int port, Task acceptTask)
    {
        for (var attempt = 1; ; attempt++)
        {
            if (acceptTask.IsFaulted)
            {
                await acceptTask;
            }

            try
            {
                return await client.OpenSessionAsync("127.0.0.1", port);
            }
            catch (SocketException) when (attempt < 50)
            {
                // The server may not be listening yet.
                await Task.Delay(100);
            }
        }
    }

    private static async Task CheckRoundTripAsync(Stream stream, string description)
    {
        var data = Encoding.UTF8.GetBytes($"geessh smoke: {description}");
        await stream.WriteAsync(data);
        await stream.FlushAsync();
        var received = new byte[data.Length];
        await stream.ReadExactlyAsync(received);
        Check(received.AsSpan().SequenceEqual(data), $"{description} round trips");
    }

    private static async Task EchoAsync(SshChannel channel)
    {
        using var stream = new SshStream(channel);
        await EchoAsync(stream);
    }

    private static async Task AcceptAndEchoAsync(TcpListener listener)
    {
        using var tcpClient = await listener.AcceptTcpClientAsync();
        await EchoAsync(tcpClient.GetStream());
    }

    private static async Task EchoAsync(Stream stream)
    {
        var buffer = new byte[4096];
        int count;
        while ((count = await stream.ReadAsync(buffer)) > 0)
        {
            await stream.WriteAsync(buffer.AsMemory(0, count));
            await stream.FlushAsync();
        }
    }

    private static int GetAvailablePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static void Check(bool condition, string description)
    {
        if (!condition)
        {
            throw new InvalidOperationException($"Check failed: {description}");
        }
    }

    private static void Pass(string description) => Console.WriteLine($"ok: {description}");
}

[SshMessage("geessh-smoke", Number)]
public sealed class SmokeMessage : SshMessage
{
    public const byte Number = 192;

    public string Text { get; set; } = string.Empty;

    public override byte MessageType => Number;

    protected override void OnRead(ref SshDataReader reader) => Text = reader.ReadString(Encoding.UTF8);

    protected override void OnWrite(ref SshDataWriter writer) => writer.Write(Text, Encoding.UTF8);
}

[SshMessage("geessh-smoke-context", Number)]
public sealed class SmokeContextMessage : SshMessage
{
    public const byte Number = 193;
    public const string Context = "geessh-smoke-context";

    public override byte MessageType => Number;

    protected override void OnRead(ref SshDataReader reader)
    {
    }

    protected override void OnWrite(ref SshDataWriter writer)
    {
    }
}

[ServiceActivation(SessionRequest = RequestType)]
public sealed class SmokeService : SshService
{
    public const string RequestType = "geessh-smoke-service";

    public SmokeService(SshSession session)
        : base(session)
    {
    }

    protected override Task OnSessionRequestAsync(
        SshRequestEventArgs<SessionRequestMessage>? request,
        CancellationToken cancellation)
    {
        request!.IsAuthorized = true;
        return Task.CompletedTask;
    }
}

public sealed record SmokeServiceConfig(string Value);

[ServiceActivation(SessionRequest = RequestType)]
public sealed class SmokeConfigService : SshService
{
    public const string RequestType = "geessh-smoke-config-service";

    public SmokeConfigService(SshSession session, SmokeServiceConfig config)
        : base(session)
    {
        Config = config;
    }

    public SmokeServiceConfig Config { get; }

    protected override Task OnSessionRequestAsync(
        SshRequestEventArgs<SessionRequestMessage>? request,
        CancellationToken cancellation)
    {
        request!.IsAuthorized = Config.Value == "configured";
        return Task.CompletedTask;
    }
}
