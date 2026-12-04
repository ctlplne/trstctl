// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// N0244: a clone that grows its checkout past the bound is cancelled.
func TestN0244CloneGrowthIsBounded(t *testing.T) {
	dir := t.TempDir()
	ctx, stop := watchDirGrowth(context.Background(), dir, 1024, 10*time.Millisecond)
	defer stop()
	if err := os.WriteFile(filepath.Join(dir, "pack"), make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher did not cancel an oversized checkout")
	}
	if !stop() {
		t.Fatal("the watcher did not report the limit")
	}
	if gitGrowthDir("", []string{"clone", "--", "u", "/tmp/x"}) != "/tmp/x" || gitGrowthDir("/d", []string{"fetch"}) != "/d" || gitGrowthDir("/d", []string{"checkout"}) != "" {
		t.Fatal("the watched directory is wrong")
	}
}
