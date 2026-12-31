// SPDX-License-Identifier: BUSL-1.1
package secretscan

import (
	"context"
	"os/exec"
)

func verifyPinnedGitleaksVersionElsewhere(ctx context.Context, binary string) {
	_ = exec.CommandContext(ctx, binary, "version") // want "exec.Command is not allowed in new process surfaces"
}
