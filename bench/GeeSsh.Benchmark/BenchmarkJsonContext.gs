package GeeSsh.Benchmark

import System.Text.Json.Serialization

// Source-generated (reflection-free) serialization metadata for the --json output, so it works under NativeAOT.
@JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
)
@JsonSerializable(typeof(JsonResultWriter.ResultFile))
internal partial class BenchmarkJsonContext : JsonSerializerContext { }
