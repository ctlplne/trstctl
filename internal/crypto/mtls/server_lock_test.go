// SPDX-License-Identifier: BUSL-1.1

package mtls

import (
	"path/filepath"
	"testing"
	"time"
)

// Two processes that make the built-in certificate at the same time must take turns.
func TestSelfSignedStateLockMakesProcessesTakeTurns(t *testing.T) {
	state := filepath.Join(t.TempDir(), "tls", "internal-server.pem")
	first, err := lockSelfSignedState(state)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{})
	go func() {
		second, err := lockSelfSignedState(state)
		if err == nil {
			second()
		}
		close(got)
	}()
	select {
	case <-got:
		t.Fatal("a second process took the lock while the first held it")
	case <-time.After(200 * time.Millisecond):
	}
	first()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the second process never got the lock after the first let go")
	}
}
