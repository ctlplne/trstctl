// SPDX-License-Identifier: BUSL-1.1

package netscan

import (
	"context"
	"sync/atomic"
	"syscall"
	"testing"
)

// C0553: a host name whose dial the reserved-range control refuses is reported
// as blocked and fires the blocked-target hook, like a literal reserved IP.
func TestC0553HostnameRefusalIsBlockedAndFiresHook(t *testing.T) {
	var hooked atomic.Int32
	s := New(NewMemorySink(),
		WithDialControl(func(string, string, syscall.RawConn) error { return nil }),
		WithBlockedTargetHook(func(context.Context, BlockedTarget) { hooked.Add(1) }))
	defer s.Close()
	rep := s.Scan(t.Context(), []string{"localhost:9"})
	if rep.Blocked != 1 || rep.Failed != 0 || hooked.Load() != 1 {
		t.Fatalf("blocked=%d failed=%d hooks=%d results=%+v", rep.Blocked, rep.Failed, hooked.Load(), rep.TargetResults)
	}
}
