package Microsoft.DevTunnels.Ssh.Benchmark

import System
import System.Collections.Generic
import System.Diagnostics
import System.IO
import System.Linq
import System.Runtime.InteropServices
import System.Text.Json
import System.Text.Json.Serialization

internal class JsonResultWriter {
    private let suites List[SuiteResult] = List[SuiteResult]()

    func AddBenchmark(benchmark Benchmark, verificationResult VerificationResult? = nil) {
        let metrics = List[MetricResult]()
        for measurementPair in benchmark.Measurements {
            let name = measurementPair.Key
            let values = measurementPair.Value
            // Extract unit from measurement name, e.g. "Connect time (ms)" → name="Connect time", unit="ms"
            var unit = ""
            var metricName = name
            let parenStart = name.LastIndexOf('(')
            let parenEnd = name.LastIndexOf(')')
            if parenStart >= 0 && parenEnd > parenStart {
                unit = name.Substring(parenStart + 1, parenEnd - parenStart - 1)
                metricName = name.Substring(0, parenStart).TrimEnd()
            }
            if !benchmark.HigherIsBetter.TryGetValue(name, out var higherIsBetter) {
                higherIsBetter = true
            }
            metrics.Add(
                MetricResult{
                    Name: metricName,
                    Unit: unit,
                    Values: values.Select((v decimal) -> Math.Round(float64(v), 6)).ToArray(),
                    HigherIsBetter: higherIsBetter
                }
            )
        }
        suites.Add(
            SuiteResult{
                Category: benchmark.Category,
                Name: benchmark.Title,
                Tags: Dictionary[string, string](benchmark.Tags),
                Metrics: metrics,
                Verification: verificationResult
            }
        )
    }

    func Write(path string?, runCount int32) {
        let result = ResultFile{
            Metadata: MetadataResult{
                Platform: "cs",
                PlatformVersion: RuntimeInformation.FrameworkDescription,
                Os: GetOsString(),
                Timestamp: DateTime.UtcNow.ToString("o"),
                RunCount: runCount,
                GitCommit: GetGitCommit()
            },
            Suites: suites.ToArray()
        }
        let options = JsonSerializerOptions{
            WriteIndented: true,
            PropertyNamingPolicy: JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition: JsonIgnoreCondition.WhenWritingNull
        }
        let json = JsonSerializer.Serialize(result, options)
        let dir string? = Path.GetDirectoryName(path)
        if !string.IsNullOrEmpty(dir) {
            Directory.CreateDirectory(dir)
        }
        File.WriteAllText(path!!, json)
    }

    private class ResultFile {
        prop Metadata MetadataResult
        prop Suites[]SuiteResult
    }

    private class MetadataResult {
        prop Platform string
        prop PlatformVersion string
        prop Os string
        prop Timestamp string
        prop RunCount int32
        prop GitCommit string
    }

    private class SuiteResult {
        prop Category string
        prop Name string
        prop Tags Dictionary[string, string]
        prop Metrics List[MetricResult]
        prop Verification VerificationResult?
    }

    class VerificationResult {
        prop Passed bool
        prop Error string
    }

    private class MetricResult {
        prop Name string
        prop Unit string
        prop Values[]float64
        prop HigherIsBetter bool
    }

    shared {
        private func GetOsString() string {
            var os string
            if RuntimeInformation.IsOSPlatform(OSPlatform.OSX) {
                os = "darwin"
            } else if RuntimeInformation.IsOSPlatform(OSPlatform.Linux) {
                os = "linux"
            } else {
                os = "win"
            }
            let arch = RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant()
            return "$os-$arch"
        }

        private func GetGitCommit() string {
            try {
                let process = Process{
                    StartInfo: ProcessStartInfo{
                        FileName: "git",
                        Arguments: "rev-parse HEAD",
                        RedirectStandardOutput: true,
                        UseShellExecute: false,
                        CreateNoWindow: true
                    }
                }
                process.Start()
                let commit = process.StandardOutput.ReadToEnd().Trim()
                process.WaitForExit()
                return commit
            } catch {
                return "unknown"
            }
        }
    }
}
