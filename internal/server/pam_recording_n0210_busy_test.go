// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"fmt"
	"testing"

	"trstctl.com/trstctl/internal/objectstore"
	"trstctl.com/trstctl/internal/store"
)

// N0210: the object store's busy refusal reaches the API as the retryable
// datastore-busy error, never as a missing chunk.
func TestN0210ObjectStoreBusyIsRetryable(t *testing.T) {
	err := recordingStoreBusy(fmt.Errorf("get: %w", objectstore.ErrBusy))
	if err == nil || !store.IsBusy(err) {
		t.Fatalf("busy refusal = %v, want a retryable busy error", err)
	}
	if recordingStoreBusy(errors.New("no such key")) != nil || recordingStoreBusy(objectstore.ErrDigest) != nil {
		t.Fatal("a non-busy error was reported as busy")
	}
}
