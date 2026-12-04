// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// N0037: a deployment key rotation that stops on one tenant's unreadable
// sealed value records which tenant it was, so the operator can repair that
// tenant and resume instead of searching every tenant's data.
func TestN0037FailedDeploymentRotationNamesTheTenant(t *testing.T) {
	ctx := context.Background()
	st := v2nd4CutoverStore(t)
	log, auditKey, setAdmission := v2nd4HistoryLog(t, st)
	const tenant = "b2d4b2d4-0000-4000-8000-000000000037"
	registerServerTestTenant(t, st, log, tenant, "n0037-rotation-names-tenant")
	local, err := kek.LoadOrCreate(filepath.Join(t.TempDir(), "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(local.Destroy)
	nextPath := filepath.Join(t.TempDir(), "n0037-next.key")
	if err := os.WriteFile(nextPath, bytes.Repeat([]byte{0x37}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := tenantseal.NewLocalWrapperRegistry([]tenantseal.LocalWrapper{{ID: "n0037-next", Path: nextPath}})
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := tenantseal.NewDeploymentKeyring(local, st, registry)
	if err != nil {
		t.Fatal(err)
	}
	access, err := tenantseal.NewAccess(st, keyring, registry)
	if err != nil {
		t.Fatal(err)
	}
	setAdmission(access)
	rotation, err := tenantseal.NewDeploymentRotation(st, log, keyring, registry,
		tenantseal.WithDeploymentSettle(0), tenantseal.WithDeploymentHistoryRewriteOptions(historyRewriteProofOptions(st, auditKey)...))
	if err != nil {
		t.Fatal(err)
	}
	// A stored credential whose container carries the sealed-value magic and
	// nothing readable after it.
	if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO credentials (id, tenant_id, scope, ref, name, sealed)
			VALUES (gen_random_uuid(), $1, 'connector', 'n0037', 'password', $2)`, tenant, append([]byte("CSL1"), bytes.Repeat([]byte{0xff}, 48)...))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rotation.Begin(ctx, tenant, tenantseal.WrapperRef{Kind: tenantseal.WrapperKindLocalFile, ID: "n0037-next"}); err != nil {
		t.Fatal(err)
	}
	for step := 0; step < 50; step++ {
		_, _ = rotation.Step(ctx)
		state, found, err := rotation.Status(ctx)
		if err != nil || !found {
			t.Fatalf("status found=%t err=%v", found, err)
		}
		if state.OperationStatus == store.DeploymentKEKOperationCompleted {
			t.Fatal("the rotation completed over an unreadable sealed credential")
		}
		if state.LastErrorCode != "" {
			if state.LastErrorCode != "hot_state_rewrap_failed" || !strings.Contains(state.LastError, "tenant "+tenant) {
				t.Fatalf("failure = %s %q, want hot_state_rewrap_failed naming tenant %s", state.LastErrorCode, state.LastError, tenant)
			}
			return
		}
	}
	t.Fatal("the rotation recorded no failure in 50 steps")
}
