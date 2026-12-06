// SPDX-License-Identifier: BUSL-1.1

package netconfine

// seccompAuditArch is AUDIT_ARCH_AARCH64, the architecture value the kernel
// reports for a native call on this build.
const (
	seccompSupported = true
	seccompAuditArch = 0xC00000B7
)
