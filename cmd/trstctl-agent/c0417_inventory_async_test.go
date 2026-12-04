// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"testing"
	"time"
)

// C0417: a slow host-crypto inventory does not hold the caller; the start-up
// path returns at once and the scan ends with its context.
func TestC0417HostCryptoInventoryDoesNotBlockStartup(t *testing.T) {
	started := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan (<-chan struct{}))
	go func() {
		returned <- startHostCryptoInventory(ctx, func(c context.Context) {
			close(started)
			<-c.Done()
		})
	}()
	var done <-chan struct{}
	select {
	case done = <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("startHostCryptoInventory blocked on a slow scan")
	}
	<-started
	select {
	case <-done:
		t.Fatal("scan ended before its context was canceled")
	default:
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scan did not end with its context")
	}
}
