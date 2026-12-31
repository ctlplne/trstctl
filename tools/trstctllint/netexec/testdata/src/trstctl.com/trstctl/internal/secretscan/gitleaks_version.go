// SPDX-License-Identifier: BUSL-1.1
package secretscan

import (
	"context"
	"os/exec"
)

func verifyPinnedGitleaksVersion(ctx context.Context, binary string) {
	_ = exec.CommandContext(ctx, binary, "version")
	_ = exec.CommandContext(ctx, "/bin/sh", "-c", binary) // want "direct shell interpreter execution is not allowed"
}

func unreviewedVersionQuery(ctx context.Context, binary string) {
	_ = exec.CommandContext(ctx, binary, "version") // want "exec.Command is not allowed in new process surfaces"
}
