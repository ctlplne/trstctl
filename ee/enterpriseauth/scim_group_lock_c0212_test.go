// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/authz"
)

// TestC0212SCIMGroupAddRunsUnderTheProjectionLock pins that adding a member to
// a mapped group waits for the same projection lock role removal takes, so a
// stale read of the member's roles cannot be written back over a concurrent
// removal.
func TestC0212SCIMGroupAddRunsUnderTheProjectionLock(t *testing.T) {
	const scimToken = "c0212-scim-token-one" // #nosec G101 -- fabricated fixture credential (CWE-798)
	d := newA207Deployment(t, scimToken, map[string]string{"payments-ops": "viewer"}, authz.AccessRoleAssign)
	user := map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": "bob@example.com", "displayName": "Bob", "active": true}
	created := doSCIM(t, d.ts, http.MethodPost, "/scim/v2/Users", scimToken, "c0212-user", user)
	if created.Code != http.StatusCreated {
		t.Fatalf("create user = %d %s", created.Code, created.Body)
	}
	bob := scimID(t, created.Body.Bytes())

	done := make(chan int, 1)
	err := d.st.WithProjectionLock(context.Background(), func(context.Context) error {
		go func() {
			done <- doSCIM(t, d.ts, http.MethodPost, "/scim/v2/Groups", scimToken, "c0212-group", a207Group("payments-ops", bob)).Code
		}()
		select {
		case code := <-done:
			t.Errorf("group add finished (%d) while another writer held the projection lock", code)
		case <-time.After(1500 * time.Millisecond):
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != http.StatusCreated {
			t.Fatalf("group add after the lock was released = %d", code)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("group add never finished after the lock was released")
	}
}
