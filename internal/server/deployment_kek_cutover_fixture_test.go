// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/storetest"
)

// newServedDeploymentKEKCutoverStore gives rotation tests a verified,
// disposable database login cutover on their private PostgreSQL socket.
func newServedDeploymentKEKCutoverStore(t *testing.T) *store.Store {
	t.Helper()
	admin := newServerTestStore(t)
	dsn := serverTestPostgresDSN(t)
	cutover := storetest.ProvisionRewrapCutover(t, admin, dsn)
	cr029AllowDisposablePeerLogin(t, admin, dsn, cutover.Cutover.NewLoginRole)
	st, err := store.Open(t.Context(), cutover.DSN, store.WithRewrapFleetCutover(cutover.Cutover))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.RequireRewrapFleetCutover(t.Context(), cutover.Cutover); err != nil {
		t.Fatalf("disposable fleet cutover: %v", err)
	}
	return st
}
