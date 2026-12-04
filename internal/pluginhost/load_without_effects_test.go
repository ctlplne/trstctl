// SPDX-License-Identifier: BUSL-1.1

package pluginhost_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/pluginhost"
)

// C0195: a module that is not yet approved loads with its start code unable to
// write a file, though its grant allows it; the same module loaded normally
// still writes (the positive control).
func TestLoadWithoutEffectsRefusesStartCodeWritesC0195(t *testing.T) {
	for _, withoutEffects := range []bool{false, true} {
		ctx := context.Background()
		if withoutEffects {
			ctx = pluginhost.WithoutLoadEffects(ctx)
		}
		h := pluginhost.New()
		t.Cleanup(func() { _ = h.Close(context.Background()) })
		dir := t.TempDir()
		target := filepath.Join(dir, "canary")
		guest := startWriteGuest(target)
		tp, sign := trustedSigner(t)
		grant := pluginhost.NewGrant(pluginhost.CapFSWrite).WithPathPrefix(pluginhost.CapFSWrite, dir)
		p, err := h.LoadVerified(ctx, testID, guest, signAs(sign, guest), tp, grant)
		if err != nil {
			t.Fatalf("without effects=%v: load: %v", withoutEffects, err)
		}
		_ = p.Close(context.Background())
		_, readErr := os.ReadFile(target) // #nosec G304 -- owned canary under t.TempDir (CWE-22).
		wrote := readErr == nil
		if !withoutEffects && !wrote {
			t.Fatalf("positive control: a normal load did not run the start code: %v", readErr)
		}
		if withoutEffects && (wrote || !errors.Is(readErr, os.ErrNotExist)) {
			t.Fatalf("the load probe wrote a file for an unapproved module (read=%v)", readErr)
		}
	}
}
