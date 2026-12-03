// SPDX-License-Identifier: BUSL-1.1
//go:build !windows

package windependents

// hostIdentity has no source off Windows: the digests are produced on Windows
// hosts, and other platforms only exercise them in tests.
func hostIdentity() ([]byte, bool) { return nil, false }
