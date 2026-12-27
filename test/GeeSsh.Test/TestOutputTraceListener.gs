import Microsoft
import System
import System.Diagnostics
import System.Text
import Xunit.Abstractions

/// A trace listener that writes to Xunit's test output.
open class TestOutputTraceListener : TraceListener {
    private let lineBuilder StringBuilder = StringBuilder()

    init(testOutput ITestOutputHelper) {
        TestOutput = Requires.NotNull(testOutput, "testOutput")
    }

    prop TestOutput ITestOutputHelper {
        get;
    }

    open override func Write(message string) {
        lock this.lineBuilder {
            this.lineBuilder.Append(message)
        }
    }

    open override func WriteLine(message string) {
        lock this.lineBuilder {
            this.lineBuilder.Append(message)
            try {
                TestOutput.WriteLine(this.lineBuilder.ToString())
            } catch (InvalidOperationException) {
                // This can happen if the test has already completed.

            }
            this.lineBuilder.Clear()
        }
    }
}
