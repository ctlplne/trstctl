// SPDX-License-Identifier: BUSL-1.1
package other

import (
	"context"
	"os/exec"
)

func verifyPinnedGitleaksVersion(ctx context.Context, binary string) {
	_ = exec.CommandContext(ctx, binary, "version") // want "exec.Command is not allowed in new process surfaces"
}
