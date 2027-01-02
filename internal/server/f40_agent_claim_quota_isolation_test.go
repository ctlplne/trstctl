// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"net/url"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/store"
)

// Candidate-only test: baseline RED installs only the concurrency test file.
// The owned DSN changes connection defaults, never the PostgreSQL server or
// shared pool setting. An exact row trigger inspects the actual claim UPDATE
// transaction, so merely configuring a pretend policy cannot satisfy it.
func TestF40QuotaClaimOverridesRepeatableReadConnectionDefault(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleNetwork}, []string{"revocation.probe"}, withIsolatedTenant)
	f40EnqueueQuotaProbes(t, h, 3)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dsn, err := url.Parse(serverTestPostgresDSN(t))
	if err != nil || (dsn.Scheme != "postgres" && dsn.Scheme != "postgresql") {
		t.Fatal("owned quota fixture needs a PostgreSQL URL")
	}
	query := dsn.Query()
	query.Set("default_transaction_isolation", "repeatable read")
	// pgx preserves literal + in startup parameters; encode this GUC space as a URI escape.
	dsn.RawQuery = strings.ReplaceAll(query.Encode(), "+", "%20")
	owned, err := store.Open(ctx, dsn.String())
	if err != nil {
		t.Fatalf("open owned repeatable-read Store: %T", err)
	}
	defer owned.Close()
	checkDefault := func() {
		t.Helper()
		var level string
		if err := owned.SystemPool().QueryRow(ctx, `SELECT current_setting('default_transaction_isolation') FROM tenants WHERE tenant_id=$1`, h.tenant).Scan(&level); err != nil || level != "repeatable read" {
			t.Fatalf("owned connection default=%q err=%v", level, err)
		}
	}
	checkDefault()
	var ids []int64
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM outbox WHERE tenant_id=$1 AND destination='revocation.probe' ORDER BY id`, h.tenant)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 3 {
		t.Fatalf("isolation fixture has %d rows, want3", len(ids))
	}
	name := "f40_isolation_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	function := pgx.Identifier{"public", name}.Sanitize()
	trigger := pgx.Identifier{name}.Sanitize()
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := h.store.SystemPool().Exec(cleanup, "DROP TRIGGER IF EXISTS "+trigger+" ON public.outbox; DROP FUNCTION IF EXISTS "+function+"()"); err != nil {
			t.Errorf("remove exact isolation trigger/function: %v", err)
		}
	}()
	if _, err := uuid.Parse(h.tenant); err != nil {
		t.Fatal(err)
	}
	statement := fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $f40$
 DECLARE expected text;
 BEGIN
  IF NEW.tenant_id='%s'::uuid AND NEW.claim_attempts>OLD.claim_attempts THEN
   IF NEW.id=%d THEN expected='repeatable read';
   ELSIF NEW.id=%d THEN expected='read committed';
   ELSE RAISE EXCEPTION 'unexpected quota fixture claim'; END IF;
   IF current_setting('transaction_isolation')<>expected THEN
    RAISE EXCEPTION 'actual claim isolation differs: got %% expected %%', current_setting('transaction_isolation'), expected;
   END IF;
  END IF;
  RETURN NEW;
 END; $f40$;
 CREATE TRIGGER %s BEFORE UPDATE ON public.outbox FOR EACH ROW EXECUTE FUNCTION %s()`, function, h.tenant, ids[0], ids[1], trigger, function)
	if _, err := h.store.SystemPool().Exec(ctx, statement); err != nil {
		t.Fatal(err)
	}
	agentID := agentRowID(h.tenant, h.agent)
	legacy, err := owned.ClaimAgentJobs(ctx, h.tenant, agentID, []string{"revocation.probe"}, []string{mtls.AgentRoleNetwork}, 1, time.Minute, time.Now())
	if err != nil || len(legacy) != 1 || legacy[0].ID != ids[0] {
		t.Fatalf("legacy default-isolation claim failed: count=%d err=%v", len(legacy), err)
	}
	ended, err := owned.FailAgentJobTerminally(ctx, h.tenant, agentID, legacy[0].ID, legacy[0].ClaimAttempts, "quota isolation fixture finished", time.Now())
	if err != nil || !ended {
		t.Fatalf("release exact legacy fixture claim: accepted=%v err=%v", ended, err)
	}
	claimed, err := owned.ClaimAgentJobsWithQuota(ctx, h.tenant, agentID, []string{"revocation.probe"}, []string{mtls.AgentRoleNetwork}, 1, 1, time.Minute, time.Now())
	if err != nil || len(claimed) != 1 || claimed[0].ID != ids[1] {
		t.Fatalf("quota claim did not use fresh READ COMMITTED under RR default: count=%d err=%v", len(claimed), err)
	}
	checkDefault()
}
