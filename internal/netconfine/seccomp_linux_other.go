// SPDX-License-Identifier: BUSL-1.1

//go:build linux && !amd64 && !arm64

package netconfine

// The confined command's system-call filter is written for x86-64 and arm64.
// On another architecture a command is not confined at all rather than
// confined without it.
const (
	seccompSupported = false
	seccompAuditArch = 0
)
