// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ErrGitleaksVersionMismatch means the resolved executable did not prove the
// supported version. Its output is never copied into a returned diagnostic.
var ErrGitleaksVersionMismatch = errors.New("secretscan: incompatible Gitleaks version")

// verifyPinnedGitleaksVersion runs before input is passed to a scanner. A bad
// version response must not manufacture evidence for a different rule set.
func verifyPinnedGitleaksVersion(ctx context.Context, binary string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	version := exec.CommandContext(ctx, binary, "version") // #nosec G204 -- resolved executable, fixed metadata query before scan input (CWE-78)
	version.Env = sanitizedGitleaksEnv(os.Environ())
	version.WaitDelay = 250 * time.Millisecond
	var reported limitedBuffer
	version.Stdout = &reported
	err := version.Run()
	if err == nil && !reported.truncated &&
		strings.TrimPrefix(strings.TrimSpace(reported.buf.String()), "v") == strings.TrimPrefix(GitleaksPinnedVersion, "v") {
		return nil
	}
	detail := fmt.Sprintf("install checksum-verified Gitleaks %s with tools/gitleaks/install.sh, or configure its absolute path outside every scan root", GitleaksPinnedVersion)
	if ctx.Err() != nil {
		return fmt.Errorf("%w: %s: %w", ErrGitleaksVersionMismatch, detail, ctx.Err())
	}
	return fmt.Errorf("%w: %s", ErrGitleaksVersionMismatch, detail)
}
