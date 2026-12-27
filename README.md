# geessh

An implementation of the Secure Shell (SSH2) client and server protocol, written in
[G#](https://github.com/DavidObando/gsharp) for .NET.

> **Disclaimer:** geessh is a port of
> [microsoft/dev-tunnels-ssh](https://github.com/microsoft/dev-tunnels-ssh) from C# to G#.
> It is an independent project and is not affiliated with, endorsed by, or supported by
> Microsoft. The original C# code is copyright (c) Microsoft Corporation and is used under
> the terms of the MIT license; see [LICENSE](LICENSE).

The port was produced with G#'s [`cs2gs`](https://www.nuget.org/packages/Gsharp.Cs2Gs)
migration tool, followed by manual fixes where the translation needed help.

## Features
 - SSH over any .NET `Stream` (including but not limited to a TCP socket stream)
 - Configurable, extensible, negotiated algorithms for key-exchange, encryption,
   integrity (HMAC), and public-key authentication
 - Channel multiplexing, with ability to stream data to/from channels
 - Extensible session and channel request handling
 - Public/private key import and export (OpenSSH, PKCS#1, PKCS#8, SSH2, JWK)
 - TCP client/server helpers and port forwarding
 - Compatible with common SSH software (tested against OpenSSH)

## Projects

| Project | Description |
| ------- | ----------- |
| [`src/GeeSsh`](src/GeeSsh) | SSH core protocol and crypto |
| [`src/GeeSsh.Keys`](src/GeeSsh.Keys) | SSH public/private key import/export |
| [`src/GeeSsh.Tcp`](src/GeeSsh.Tcp) | SSH TCP connections and port forwarding |
| [`test/GeeSsh.Test`](test/GeeSsh.Test) | xUnit tests |
| [`bench/GeeSsh.Benchmark`](bench/GeeSsh.Benchmark) | Benchmarks |

## Requirements
 - [.NET 11 SDK](https://dotnet.microsoft.com/download) (see [global.json](global.json))
 - The G# SDK (`Gsharp.NET.Sdk`) is restored automatically from nuget.org.

## Build and test

```sh
dotnet build GeeSsh.slnx -c Release
dotnet test test/GeeSsh.Test/GeeSsh.Test.gsproj -c Release
```

Some interop tests launch the OpenSSH `ssh`/`sshd` executables and are skipped when they
are not available.

## License
[MIT](LICENSE)
