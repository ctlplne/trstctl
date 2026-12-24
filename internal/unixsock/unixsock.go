// SPDX-License-Identifier: BUSL-1.1

// Package unixsock checks the length of a Unix domain socket path before
// anything tries to listen or connect on it.
package unixsock

import (
	"fmt"
	"runtime"
)

// MaxPathBytes is the longest socket path this system accepts, without the
// terminating zero byte: macOS has room for 104 bytes with it, Linux for 108.
func MaxPathBytes() int {
	if runtime.GOOS == "linux" {
		return 107
	}
	return 103
}

// CheckPath refuses a path that does not fit a socket address, with an error
// that says what to change. what names the setting, for example "signer.socket".
func CheckPath(what, path string) error {
	if len(path) <= MaxPathBytes() {
		return nil
	}
	return fmt.Errorf("%s is %d bytes long, but a Unix socket path may have at most %d bytes on this system "+
		"(104 on macOS and 108 on Linux, each counting the end byte); use a shorter path, such as /run/trstctl/signer.sock: %s",
		what, len(path), MaxPathBytes(), path)
}
