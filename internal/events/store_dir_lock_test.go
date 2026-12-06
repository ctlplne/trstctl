// SPDX-License-Identifier: BUSL-1.1

package events_test

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

// A second embedded broker on a running broker's store directory used to open,
// load the same head and assign the same next sequence, so one event replaced
// the other on disk. The directory now has one writer at a time.
func TestEmbeddedStoreHasOneWriter(t *testing.T) {
	cfg := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}
	first, err := events.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.Open(context.Background(), cfg); !errors.Is(err, events.ErrEmbeddedStoreInUse) {
		_ = first.Close()
		t.Fatalf("second open on a store in use: err = %v, want ErrEmbeddedStoreInUse", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	// Closing the broker frees the directory for the next process.
	next, err := events.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open after the first broker closed: %v", err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}
