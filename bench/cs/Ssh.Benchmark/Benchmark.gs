package Microsoft.DevTunnels.Ssh.Benchmark

import Microsoft.DevTunnels.Ssh
import System
import System.Collections.Generic
import System.Diagnostics
import System.Linq
import System.Net
import System.Net.Sockets
import System.Threading.Tasks

abstract class Benchmark : IAsyncDisposable {
    protected init(title string, category string = "", tags IDictionary[string, string]? = nil) {
        Title = title
        Category = category
        Tags = tags ?? Dictionary[string, string]()
        Measurements = Dictionary[string, IList[decimal]]()
        HigherIsBetter = Dictionary[string, bool]()
    }

    prop Title string {
        get;
    }

    prop Category string {
        get;
    }

    prop Tags IDictionary[string, string] {
        get;
    }

    prop Measurements IDictionary[string, IList[decimal]] {
        get;
    }

    prop HigherIsBetter IDictionary[string, bool] {
        get;
    }

    open func VerifyAsync() Task -> Task.CompletedTask

    protected open func RunAsync(stopwatch Stopwatch) Task;

    protected func AddMeasurement(measurement string, value float64) {
        AddMeasurement(measurement, decimal(value))
    }

    protected func AddMeasurement(measurement string, value decimal) {
        if !Measurements.TryGetValue(measurement, out var measurements) {
            measurements = List[decimal]()
            Measurements.Add(measurement, measurements)
        }
        measurements.Add(value)
    }

    private func ReportTitle() {
        if Console.BackgroundColor == ConsoleColor.Black {
            Console.ForegroundColor = ConsoleColor.Yellow
        }
        Console.Write("# " + Title)
        Console.ResetColor()
        Console.Write(" ")
    }

    private func ReportResults() {
        Console.WriteLine()
        for measurementPair in Measurements {
            let measurement = measurementPair.Key
            let measurements = measurementPair.Value
            if !HigherIsBetter.TryGetValue(measurement, out var higherIsBetter) {
                higherIsBetter = true
            }
            let min = measurements.Min()
            let minIndex = measurements.IndexOf(min)
            let max = measurements.Max()
            let maxIndex = measurements.IndexOf(max)
            let refinedMeasurements = measurements.Where((m decimal, i int32) -> i != minIndex && i != maxIndex)
                .ToList()
            let allEqual = (min == max)
            Console.Write("{0,-24}", measurement)
            for value in measurements {
                if !allEqual &&
                    value == (
                    if higherIsBetter {
                        min
                    } else {
                        max
                    }
                ) {
                    Console.ForegroundColor = ConsoleColor.Red
                } else if !allEqual &&
                    value == (
                    if higherIsBetter {
                        max
                    } else {
                        min
                    }
                ) {
                    Console.ForegroundColor = ConsoleColor.Green
                }
                Console.Write(" {0,8:F2}", value)
                Console.ResetColor()
            }
            if refinedMeasurements.Count > 0 {
                let average = refinedMeasurements.Average()
                Console.ForegroundColor = ConsoleColor.Blue
                Console.Write("     Average: {0,8:F2}", average)
                Console.ResetColor()
            }
            Console.WriteLine()
        }
        Console.WriteLine()
    }

    open func DisposeAsync() ValueTask;
    shared {
        async func Main(args[]string) {
            var nameList List[string]? = nil
            var runCount = 7
            var jsonPath string? = nil
            var verify = false
            for arg in args {
                if arg.StartsWith("--json=") {
                    jsonPath = arg.Substring("--json=".Length)
                } else if arg == "--verify" {
                    verify = true
                } else if int32.TryParse(arg, out var runCountArg) {
                    runCount = runCountArg
                } else {
                    if nameList == nil {
                        nameList = List[string]()
                    }
                    nameList.Add(arg)
                }
            }
            let jsonWriter JsonResultWriter? = if jsonPath != nil {
                JsonResultWriter()
            } else {
                default(JsonResultWriter?)
            }
            let t = TimeSpan.FromSeconds(2)
            let benchmarks = Dictionary[string, () -> Benchmark]()
            benchmarks.Add(
                "session",
                func () Benchmark {
                    return SessionSetupBenchmark(withLatency: false)
                }
            )
            benchmarks.Add(
                "session-with-latency",
                func () Benchmark {
                    return SessionSetupBenchmark(withLatency: true)
                }
            )
            benchmarks.Add(
                "encrypted-10",
                func () Benchmark {
                    return ThroughputBenchmark(t, messageSize: 10, withEncryption: true)
                }
            )
            benchmarks.Add(
                "encrypted-200",
                func () Benchmark {
                    return ThroughputBenchmark(t, messageSize: 200, withEncryption: true)
                }
            )
            benchmarks.Add(
                "encrypted-50000",
                func () Benchmark {
                    return ThroughputBenchmark(t, messageSize: 50_000, withEncryption: true)
                }
            )
            benchmarks.Add(
                "encrypted-1000000",
                func () Benchmark {
                    return ThroughputBenchmark(t, messageSize: 1_000_000, withEncryption: true)
                }
            )
            benchmarks.Add(
                "unencrypted-10",
                func () Benchmark {
                    return ThroughputBenchmark(t, messageSize: 10, withEncryption: false)
                }
            )
            benchmarks.Add(
                "unencrypted-200",
                func () Benchmark {
                    return ThroughputBenchmark(t, messageSize: 200, withEncryption: false)
                }
            )
            benchmarks.Add(
                "unencrypted-50000",
                func () Benchmark {
                    return ThroughputBenchmark(t, messageSize: 50_000, withEncryption: false)
                }
            )
            benchmarks.Add(
                "unencrypted-1000000",
                func () Benchmark {
                    return ThroughputBenchmark(t, messageSize: 1_000_000, withEncryption: false)
                }
            )
            benchmarks.Add(
                "portforward-ipv4",
                func () Benchmark {
                    return PortForwardBenchmark(IPAddress.Loopback, IPAddress.Loopback.ToString())
                }
            )
            benchmarks.Add(
                "portforward-ipv4-localhost",
                func () Benchmark {
                    return PortForwardBenchmark(IPAddress.Loopback, "localhost")
                }
            )
            benchmarks.Add(
                "portforward-ipv6",
                func () Benchmark {
                    return PortForwardBenchmark(IPAddress.IPv6Loopback, IPAddress.IPv6Loopback.ToString())
                }
            )
            benchmarks.Add(
                "portforward-ipv6-localhost",
                func () Benchmark {
                    return PortForwardBenchmark(IPAddress.IPv6Loopback, "localhost")
                }
            )
            // Encryption benchmarks
            benchmarks.Add(
                "enc-aes256gcm-1024",
                func () Benchmark {
                    return EncryptionBenchmark(SshAlgorithms.Encryption.Aes256Gcm, 1024)
                }
            )
            benchmarks.Add(
                "enc-aes256gcm-32768",
                func () Benchmark {
                    return EncryptionBenchmark(SshAlgorithms.Encryption.Aes256Gcm, 32768)
                }
            )
            benchmarks.Add(
                "enc-aes256gcm-65536",
                func () Benchmark {
                    return EncryptionBenchmark(SshAlgorithms.Encryption.Aes256Gcm, 65536)
                }
            )
            benchmarks.Add(
                "enc-aes256cbc-32768",
                func () Benchmark {
                    return EncryptionBenchmark(SshAlgorithms.Encryption.Aes256Cbc, 32768)
                }
            )
            benchmarks.Add(
                "enc-aes256ctr-32768",
                func () Benchmark {
                    return EncryptionBenchmark(SshAlgorithms.Encryption.Aes256Ctr, 32768)
                }
            )
            // HMAC benchmarks
            benchmarks.Add(
                "hmac-sha256",
                func () Benchmark {
                    return HmacBenchmark(SshAlgorithms.Hmac.HmacSha256)
                }
            )
            benchmarks.Add(
                "hmac-sha512",
                func () Benchmark {
                    return HmacBenchmark(SshAlgorithms.Hmac.HmacSha512)
                }
            )
            benchmarks.Add(
                "hmac-sha256-etm",
                func () Benchmark {
                    return HmacBenchmark(SshAlgorithms.Hmac.HmacSha256Etm)
                }
            )
            benchmarks.Add(
                "hmac-sha512-etm",
                func () Benchmark {
                    return HmacBenchmark(SshAlgorithms.Hmac.HmacSha512Etm)
                }
            )
            // KEX benchmarks
            benchmarks.Add(
                "kex-ecdh-p256",
                func () Benchmark {
                    return KeyExchangeBenchmark(SshAlgorithms.KeyExchange.EcdhNistp256)
                }
            )
            benchmarks.Add(
                "kex-ecdh-p384",
                func () Benchmark {
                    return KeyExchangeBenchmark(SshAlgorithms.KeyExchange.EcdhNistp384)
                }
            )
            benchmarks.Add(
                "kex-ecdh-p521",
                func () Benchmark {
                    return KeyExchangeBenchmark(SshAlgorithms.KeyExchange.EcdhNistp521)
                }
            )
            benchmarks.Add(
                "kex-dh-group14",
                func () Benchmark {
                    return KeyExchangeBenchmark(SshAlgorithms.KeyExchange.DHGroup14Sha256)
                }
            )
            benchmarks.Add(
                "kex-dh-group16",
                func () Benchmark {
                    return KeyExchangeBenchmark(SshAlgorithms.KeyExchange.DHGroup16Sha512)
                }
            )
            // Keygen benchmarks
            benchmarks.Add(
                "keygen-rsa-2048",
                func () Benchmark {
                    return KeygenBenchmark(SshAlgorithms.PublicKey.RsaWithSha256, 2048)
                }
            )
            benchmarks.Add(
                "keygen-rsa-4096",
                func () Benchmark {
                    return KeygenBenchmark(SshAlgorithms.PublicKey.RsaWithSha256, 4096)
                }
            )
            benchmarks.Add(
                "keygen-ecdsa-p256",
                func () Benchmark {
                    return KeygenBenchmark(SshAlgorithms.PublicKey.ECDsaSha2Nistp256, 256)
                }
            )
            benchmarks.Add(
                "keygen-ecdsa-p384",
                func () Benchmark {
                    return KeygenBenchmark(SshAlgorithms.PublicKey.ECDsaSha2Nistp384, 384)
                }
            )
            benchmarks.Add(
                "keygen-ecdsa-p521",
                func () Benchmark {
                    return KeygenBenchmark(SshAlgorithms.PublicKey.ECDsaSha2Nistp521, 521)
                }
            )
            // Signature benchmarks
            benchmarks.Add(
                "sig-rsa-sha256",
                func () Benchmark {
                    return SignatureBenchmark(SshAlgorithms.PublicKey.RsaWithSha256, 2048)
                }
            )
            benchmarks.Add(
                "sig-rsa-sha512",
                func () Benchmark {
                    return SignatureBenchmark(SshAlgorithms.PublicKey.RsaWithSha512, 2048)
                }
            )
            benchmarks.Add(
                "sig-ecdsa-p256",
                func () Benchmark {
                    return SignatureBenchmark(SshAlgorithms.PublicKey.ECDsaSha2Nistp256, 256)
                }
            )
            benchmarks.Add(
                "sig-ecdsa-p384",
                func () Benchmark {
                    return SignatureBenchmark(SshAlgorithms.PublicKey.ECDsaSha2Nistp384, 384)
                }
            )
            benchmarks.Add(
                "sig-ecdsa-p521",
                func () Benchmark {
                    return SignatureBenchmark(SshAlgorithms.PublicKey.ECDsaSha2Nistp521, 521)
                }
            )
            // Protocol serialization benchmarks
            benchmarks.Add(
                "msg-channel-data",
                func () Benchmark {
                    return ChannelDataSerializationBenchmark()
                }
            )
            benchmarks.Add(
                "msg-channel-open",
                func () Benchmark {
                    return ChannelOpenSerializationBenchmark()
                }
            )
            benchmarks.Add(
                "msg-kex-init",
                func () Benchmark {
                    return KeyExchangeInitSerializationBenchmark()
                }
            )
            // Protocol KEX cycle benchmark
            benchmarks.Add(
                "kex-cycle-ecdh-p384",
                func () Benchmark {
                    return KexCycleBenchmark()
                }
            )
            let stopwatch = Stopwatch()
            ServerPort = GetAvailableTcpPort()
            for benchmarkPair in benchmarks {
                let benchmarkName = benchmarkPair.Key
                let benchmarkFunc = benchmarkPair.Value
                if nameList != nil && !nameList.Contains(benchmarkName) {
                    continue
                }
                let benchmark = benchmarkFunc()
                try {
                    benchmark.ReportTitle()
                    // Warmup run (not recorded).
                    try {
                        await benchmark.RunAsync(stopwatch)
                    } catch { }
                    benchmark.Measurements.Clear()
                    for var i = 0; i < runCount; i++ {
                        await Task.Delay(TimeSpan.FromMilliseconds(100))
                        stopwatch.Restart()
                        try {
                            await benchmark.RunAsync(stopwatch)
                            Console.Write(".")
                        } catch (ex Exception) when !(ex is OutOfMemoryException) {
                            Console.Error.WriteLine((`
Run ` + "${i + 1}" + ` of '` + "$benchmarkName" + `' failed: ` + "${ex.Message}"))
                        }
                    }
                    benchmark.ReportResults()
                    var verificationResult JsonResultWriter.VerificationResult? = nil
                    if verify {
                        try {
                            await benchmark.VerifyAsync()
                            Console.WriteLine("  Verified OK")
                            verificationResult = JsonResultWriter.VerificationResult{Passed: true}
                        } catch (ex Exception) when !(ex is OutOfMemoryException) {
                            Console.Error.WriteLine("  VERIFICATION FAILED: ${ex.Message}")
                            verificationResult = JsonResultWriter.VerificationResult{Passed: false, Error: ex.Message}
                        }
                    }
                    jsonWriter?.AddBenchmark(benchmark, verificationResult)
                } catch (ex Exception) when !(ex is OutOfMemoryException) {
                    Console.Error.WriteLine((`
Benchmark '` + "$benchmarkName" + `' failed: ` + "${ex.Message}"))
                } finally {
                    await benchmark.DisposeAsync()
                }
            }
            if jsonWriter != nil {
                jsonWriter.Write(jsonPath, runCount)
                Console.WriteLine("JSON results written to $jsonPath")
            }
        }

        protected prop ServerPort int32 {
            get;
            private set;
        }

        private func GetAvailableTcpPort() int32 {
            // Get any available local tcp port
            let l = TcpListener(IPAddress.Loopback, 0)
            l.Start()
            let port = (cast[IPEndPoint](l.LocalEndpoint)).Port
            l.Stop()
            return port
        }
    }
}
