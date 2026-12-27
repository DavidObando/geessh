// Copyright (c) Microsoft. All rights reserved.

package Microsoft.DevTunnels.Ssh.Messages

import System

@AttributeUsage(AttributeTargets.Class, Inherited = true, AllowMultiple = false)
class SshMessageAttribute : Attribute {
    init(name string, number uint8) {
        if string.IsNullOrEmpty(name) {
            throw ArgumentNullException("name")
        }
        Name = name
        Number = number
    }

    prop Name string {
        get;
        private set;
    }

    prop Number uint8 {
        get;
        private set;
    }
}
