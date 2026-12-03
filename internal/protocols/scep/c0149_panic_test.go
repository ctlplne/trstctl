// SPDX-License-Identifier: BUSL-1.1

package scep

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/bulkhead"
)

// C0149: a panicking pooled task must release the waiter with an error.
func TestC0149RunBoundedSurvivesPanickingTask(t *testing.T) {
	pool := bulkhead.New(bulkhead.Config{Name: "c0149", Workers: 1, Queue: 1})
	defer pool.Close()
	s := &Server{pool: pool}
	errc := make(chan error, 1)
	go func() {
		_, err := s.runBounded(context.Background(), func(context.Context) ([]byte, error) { panic("boom") })
		errc <- err
	}()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("panicking task returned no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runBounded blocked after a task panic")
	}
}
