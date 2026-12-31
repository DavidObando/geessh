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
| [`test/GeeSsh.AotSmoke`](test/GeeSsh.AotSmoke) | C# NativeAOT and trimming smoke test (built only in CI's AOT job) |
| [`bench/GeeSsh.Benchmark`](bench/GeeSsh.Benchmark) | Benchmarks |

## Requirements
 - [.NET 11 SDK](https://dotnet.microsoft.com/download) (see [global.json](global.json))
 - The G# SDK (`Gsharp.NET.Sdk`) is restored automatically from nuget.org. Its version is pinned
   once for all projects in the `msbuild-sdks` section of [global.json](global.json).

## Build and test

```sh
dotnet build GeeSsh.slnx -c Release
dotnet test test/GeeSsh.Test/GeeSsh.Test.gsproj -c Release
```

Some interop tests launch the OpenSSH `ssh`/`sshd` executables and are skipped when they
are not available.

## Trimming and NativeAOT

`GeeSsh`, `GeeSsh.Keys`, and `GeeSsh.Tcp` are trim-safe and NativeAOT-compatible
(`IsAotCompatible`). Apps that use them can publish with `PublishTrimmed` or `PublishAot`
without trim or AOT warnings from the libraries.

Register custom messages and services with `SshSessionConfiguration.AddMessage` and
`SshSessionConfiguration.AddService`. Adding types directly to the `Messages`,
`ContextualMessages`, or `Services` dictionaries still works in apps that are not trimmed, but
is not supported in trimmed or NativeAOT apps, because the trimmer cannot keep those types'
constructors.

To check it locally, publish and run the smoke test:

```sh
dotnet publish test/GeeSsh.AotSmoke -c Release -r <rid> -p:PublishAot=true -o out/smoke/aot
./out/smoke/aot/GeeSsh.AotSmoke
```

NativeAOT publishing on macOS with a Homebrew .NET may need `LIBRARY_PATH` to include the
Homebrew `openssl@3`, `brotli`, and `zstd` lib directories, for example
`LIBRARY_PATH="$(brew --prefix openssl@3)/lib:$(brew --prefix brotli)/lib:$(brew --prefix zstd)/lib"`.

## Releases

Versions come from [Nerdbank.GitVersioning](https://github.com/dotnet/Nerdbank.GitVersioning) and
[version.json](version.json). To publish a release, push a `v*` tag that matches the version
`dotnet nbgv get-version -v SimpleVersion` reports for the tagged commit on `main`, for example
`v1.0.3`, or `v1.0.3-beta.1` for a prerelease:

```sh
dotnet tool restore
tag="v$(dotnet nbgv get-version -v SimpleVersion)"
git tag "$tag" && git push origin "$tag"
```

The tag build packs `GeeSsh`, `GeeSsh.Keys`, and `GeeSsh.Tcp`, verifies them, pushes them to
nuget.org with trusted publishing, and publishes a GitHub release with the packages attached.

## License
[MIT](LICENSE)
