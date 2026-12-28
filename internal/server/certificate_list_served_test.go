// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

type countedRequestKey struct{}

// requestStatements records what the database is sent for a request that carries
// countedRequestKey. Work of the control plane beside the request is not counted.
type requestStatements struct {
	mu         sync.Mutex
	sql        []string
	roundTrips int
}

func (r *requestStatements) record(ctx context.Context, trips int, sql ...string) {
	if ctx.Value(countedRequestKey{}) == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roundTrips += trips
	r.sql = append(r.sql, sql...)
}

func (r *requestStatements) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	r.record(ctx, 1, q.SQL)
	return ctx
}

func (*requestStatements) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (r *requestStatements) TraceBatchStart(ctx context.Context, _ *pgx.Conn, b pgx.TraceBatchStartData) context.Context {
	var sql []string
	for _, q := range b.Batch.QueuedQueries {
		sql = append(sql, q.SQL)
	}
	r.record(ctx, 1, sql...)
	return ctx
}

func (*requestStatements) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}

func (*requestStatements) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

// The certificate list is one of the busiest answers of the control plane, and it
// becomes slower with every read that is added beside it. This test holds the work of
// one request still: a new statement, round trip or column has to be chosen, not
// picked up by accident. The list must also keep saying what the certificate's own
// record says, field by field, although it does not read every column.
func TestServedCertificateListReadsOnlyWhatItAnswers(t *testing.T) {
	statements := &requestStatements{}
	h := newServedHarnessWithOwnedStore(t, config.Protocols{}, nil, newServerTestStore(t, store.WithQueryTracer(statements)))
	registerServedTenant(t, h, "list cost")
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write")
	for i := range 3 {
		name := fmt.Sprintf("list-%d.example.test", i)
		if code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates", token, name,
			map[string]any{"pem": servedCloudCertPEM(t, name), "source": "import"}); code != http.StatusCreated {
			t.Fatalf("import %s = %d %s", name, code, body)
		}
	}

	get := func(path string, counted bool) []byte {
		t.Helper()
		ctx := t.Context()
		if counted {
			ctx = context.WithValue(ctx, countedRequestKey{}, true)
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Tenant-ID", h.tenant)
		res := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, res.Code, res.Body)
		}
		return res.Body.Bytes()
	}
	get("/api/v1/certificates?limit=100", false)
	raw := get("/api/v1/certificates?limit=100", true)

	const wantStatements, wantRoundTrips = 36, 10
	statements.mu.Lock()
	sent, trips := append([]string(nil), statements.sql...), statements.roundTrips
	statements.mu.Unlock()
	if len(sent) != wantStatements || trips != wantRoundTrips {
		for i, sql := range sent {
			t.Logf("%2d %.140s", i+1, strings.Join(strings.Fields(sql), " "))
		}
		t.Errorf("one list request sent %d statements in %d round trips, want %d in %d. A read added to the list costs every page of the inventory",
			len(sent), trips, wantStatements, wantRoundTrips)
	}

	const wantColumns = "id::text, tenant_id::text, owner_id::text, subject, sans, issuer, serial, " +
		"fingerprint, key_algorithm, not_before, not_after, deployment_location, source, " +
		"certificate_der, issuance_idempotency_key, CASE WHEN octet_length(certificate_der) > 0 THEN NULL ELSE certificate_pem END, created_at, " +
		"status, replaces_id::text, revoked_at, revocation_reason, renewed_at, alerted_at, " +
		"key_origin, key_storage, key_exportable, key_generated_by, " +
		"observed_by, observed_kind, last_seen_at, issuance_request_binding, broker_issuance, issuance_event_id, validity_anchor, issuing_external_ca_id, " +
		"key_origin_derivation, key_origin_proof_event_id, enrollment_protocol, " +
		"key_bits, signature_algorithm, issuance_profile, " +
		"replaced_at_address, replaced_at, replaced_by_fingerprint, proposed_owner_id::text"
	var columns []string
	for _, sql := range sent {
		text := strings.Join(strings.Fields(sql), " ")
		if before, _, page := strings.Cut(text, " FROM certificates WHERE tenant_id = $1 AND id > $2"); page {
			columns = append(columns, strings.TrimPrefix(before, "SELECT "))
		}
	}
	if len(columns) != 1 || columns[0] != wantColumns {
		t.Errorf("the page of the list reads these columns:\n%q\nwant\n%q", columns, wantColumns)
	}

	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil || len(list.Items) != 3 {
		t.Fatalf("list: %v %s", err, raw)
	}
	for _, item := range list.Items {
		var one map[string]any
		if err := json.Unmarshal(get("/api/v1/certificates/"+item["id"].(string), false), &one); err != nil {
			t.Fatal(err)
		}
		for field, value := range item {
			if !reflect.DeepEqual(value, one[field]) {
				t.Errorf("%s of %v: the list says %v, the certificate says %v", field, item["subject"], value, one[field])
			}
		}
	}
}
