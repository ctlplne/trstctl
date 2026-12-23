// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"testing"
	"time"
)

// A terminal read that waits for output returns as soon as the server stops
// ending long reads, not when its wait runs out.
func TestStoppingTheServerEndsAWaitingTerminalRead(t *testing.T) {
	svc := &pamService{browser: newPAMBrowser()}
	svc.browser.terminals["t1"] = &pamTerminal{
		id: "t1", tenantID: "ten", sessionID: "s1", opener: "me", signal: make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.ReadPAMTerminal(context.Background(), "ten", "s1", "t1", "me", 0, pamTerminalWaitMax)
		done <- err
	}()
	select {
	case <-done:
		t.Fatal("the read returned before the server stopped")
	case <-time.After(200 * time.Millisecond):
	}
	svc.browser.stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("read after stop: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the terminal read kept waiting after the server stopped")
	}
}
