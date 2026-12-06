// SPDX-License-Identifier: BUSL-1.1

package netconfine

// seccompAuditArch is AUDIT_ARCH_X86_64, the architecture value the kernel
// reports for a native call on this build.
const (
	seccompSupported = true
	seccompAuditArch = 0xC000003E
)
