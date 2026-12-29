// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/jose"
)

// An erasure whose last step fails once is asked for again, with the same request and the same
// key. The request names the person, so the repetition knows the name as well as the first
// attempt did and leaves it in no stored answer.
func TestServedErasureAskedForAgainFindsTheNameInSentences(t *testing.T) {
	ctx := context.Background()
	const acme = "11111111-1111-1111-1111-111111111111"
	st := newServerTestStore(t)
	auditKey, err := jose.GenerateRSASigningKey("cut-erasure-audit")
	if err != nil {
		t.Fatal(err)
	}
	log, protection, err := openConfiguredEventSourceFixture(t, eventProtectionRuntimeConfigFixture(t), st, auditKey, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = protection.Close() }()
	registerServerTestTenant(t, st, log, acme, "acme")
	officer := seedServedAPIToken(t, ctx, st, acme, "privacy-officer", []string{"*"})
	srv, err := Build(ctx, Deps{Store: st, Log: log, AuditSigningKey: auditKey, eventProtection: protection})
	if err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	run := func(text string, args ...any) {
		t.Helper()
		if _, err := st.SystemPool().Exec(ctx, text, args...); err != nil {
			t.Fatal(err)
		}
	}
	left := func(key string) string {
		t.Helper()
		var answer string
		if err := st.WithTenant(ctx, acme, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT convert_from(result, 'UTF8') FROM idempotency_keys WHERE tenant_id = $1 AND key = $2`, acme, key).Scan(&answer)
		}); err != nil {
			t.Fatal(err)
		}
		return answer
	}
	for _, tc := range []struct {
		person string
		fails  bool
	}{{"carol@acme.example", false}, {"dave@acme.example", true}} {
		if code, raw := doBearer(t, ts, http.MethodPost, "/api/v1/owners", officer, "owner-"+tc.person, map[string]string{"kind": "user", "name": "Somebody", "email": tc.person}); code != http.StatusCreated {
			t.Fatalf("owner: %d %s", code, raw)
		}
		run(`INSERT INTO idempotency_keys (tenant_id, key, status, result, completed_at) VALUES ($1, $2, 'completed', $3, now())`,
			acme, "answer-"+tc.person, []byte(`{"s":200,"b":{"detail":"the renewal was stopped by `+tc.person+` after a call","by":"`+tc.person+`"}}`))
		reviewed := reviewedErasure(t, ts, officer, map[string]string{"subject": tc.person, "reason": "asked to be erased"})
		if tc.fails {
			// The database refuses the last step once, as a full disk or a failover does.
			run(`CREATE FUNCTION test_refuse_answer() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the disk is full'; END $$`)
			run(`CREATE TRIGGER test_refuse_answer BEFORE UPDATE ON idempotency_keys FOR EACH ROW WHEN (OLD.key LIKE 'answer-%') EXECUTE FUNCTION test_refuse_answer()`)
			code, raw := doBearer(t, ts, http.MethodPost, "/api/v1/privacy/subject-erasures", officer, "erase-"+tc.person, reviewed)
			t.Logf("first attempt: %d %.200s", code, raw)
			run(`DROP TRIGGER test_refuse_answer ON idempotency_keys`)
			run(`DROP FUNCTION test_refuse_answer()`)
			if code < 500 {
				t.Fatal("the first attempt did not fail")
			}
		}
		code, raw := doBearer(t, ts, http.MethodPost, "/api/v1/privacy/subject-erasures", officer, "erase-"+tc.person, reviewed)
		answer := left("answer-" + tc.person)
		t.Logf("erased, first attempt fails=%v: %d %.120s; the stored answer now: %s", tc.fails, code, raw, answer)
		if strings.Contains(answer, tc.person) {
			t.Errorf("the erasure answers %d and the stored answer still names %s", code, tc.person)
		}
	}
}
