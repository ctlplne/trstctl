// SPDX-License-Identifier: BUSL-1.1

package recordset_test

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/dns/recordset"
)

// A service with no condition on its writes lets another writer replace ours. The change is
// made again until the set holds it, and not for ever.
func TestSettleRepairsAChangeThatAnotherWriterUndid(t *testing.T) {
	writes, held := 0, false
	change := func() error { writes++; held = writes > 1; return nil }
	holds := func() (bool, error) { return held, nil }
	if err := recordset.Settle(change, holds); err != nil || writes != 2 {
		t.Fatalf("writes = %d, %v; want a second write that holds", writes, err)
	}
	writes = 0
	err := recordset.Settle(func() error { writes++; return nil }, func() (bool, error) { return false, nil })
	if !errors.Is(err, recordset.ErrContested) || writes != 3 {
		t.Fatalf("writes = %d, %v; want three and then an error", writes, err)
	}
}
