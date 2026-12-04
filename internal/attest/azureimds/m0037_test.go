// SPDX-License-Identifier: BUSL-1.1

package azureimds

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// M0037: a trust source's max age refuses an Azure document created longer
// ago than that, and one with no createdOn to measure.
func TestM0037AzureCreatedOnWindow(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	mk := func(created string) ([]byte, []byte) {
		stamp := ""
		if created != "" {
			stamp = `,"timeStamp":{"createdOn":"` + created + `","expiresOn":"12/02/26 12:00:00 -0000"}`
		}
		doc := []byte(`{"vmId":"vm-1","subscriptionId":"sub-1"` + stamp + `}`)
		sig, root, err := crypto.SignCMS(doc)
		if err != nil {
			t.Fatal(err)
		}
		return sig, root
	}
	for _, c := range []struct {
		name, created string
		maxAge        time.Duration
		ok            bool
	}{
		{"recent", "12/01/26 11:30:00 -0000", time.Hour, true},
		{"too old", "11/30/26 11:00:00 -0000", time.Hour, false},
		{"old but no max age", "11/01/26 11:00:00 -0000", 0, true},
		{"no createdOn with max age", "", time.Hour, false},
		{"future", "12/02/26 11:00:00 -0000", time.Hour, false},
		{"malformed", "yesterday", time.Hour, false},
	} {
		sig, root := mk(c.created)
		a := &Attestor{Roots: [][]byte{root}, MaxAge: c.maxAge, Now: func() time.Time { return now }}
		if _, err := a.Attest(context.Background(), sig); (err == nil) != c.ok {
			t.Errorf("%s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}
}
