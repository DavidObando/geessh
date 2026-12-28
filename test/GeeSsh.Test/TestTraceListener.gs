package GeeSsh.Test

import System
import System.Collections.Generic
import System.Diagnostics

internal class TestTraceListener : TraceListener {
    init() {
        EventIds = HashSet[int32]()
        Events = List[KeyValuePair[int32, string]]()
    }

    prop EventIds ISet[int32] {
        get;
    }

    prop Events List[KeyValuePair[int32, string]] {
        get;
    }

    prop EventCallback Action[int32, string]?

    override func TraceEvent(
        eventCache TraceEventCache,
        source string,
        eventType TraceEventType,
        id int32,
        message string
    ) {
        var message = message
        if EventIds.Contains(id) {
            message = message.Replace(Environment.NewLine, "\n")
            Events.Add(KeyValuePair[int32, string](id, message))
            EventCallback?(id, message)
        }
    }

    override func Write(message string) {
        throw NotSupportedException()
    }

    override func WriteLine(message string) {
        throw NotSupportedException()
    }
}
