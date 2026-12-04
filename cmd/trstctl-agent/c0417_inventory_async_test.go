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

// C0417: the other start-up inventories also run off the start-up path, in
// order, and stop with their context.
func TestC0417OtherInventoriesRunOffTheStartupPath(t *testing.T) {
	release := make(chan struct{})
	second := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	returned := make(chan (<-chan struct{}))
	go func() {
		returned <- startInventorySteps(ctx, []inventoryStep{
			{"slow", func(context.Context) error { <-release; return nil }},
			{"next", func(context.Context) error { close(second); return nil }},
		})
	}()
	var done <-chan struct{}
	select {
	case done = <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("startInventorySteps blocked on a slow scan")
	}
	select {
	case <-second:
		t.Fatal("steps ran out of order")
	default:
	}
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("inventory sequence did not finish")
	}
	select {
	case <-second:
	default:
		t.Fatal("second step did not run")
	}
}
