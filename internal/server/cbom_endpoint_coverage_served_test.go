// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
)

type servedCBOMOutcome struct {
	Location     string     `json:"location"`
	Status       string     `json:"status"`
	AttemptID    string     `json:"attempt_id"`
	AttemptedAt  time.Time  `json:"attempted_at"`
	LastObserved *time.Time `json:"last_observed_at"`
	Reason       string     `json:"reason"`
	NextStep     string     `json:"next_step"`
	Owner        string     `json:"owner"`
	Reconciled   bool       `json:"reconciled"`
}

func TestServedCBOMIncludesUnassessedEndpointAndSignedCoverage(t *testing.T) {
	key, err := jose.GenerateRSASigningKey("cbom-coverage")
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, withCBOMLoopbackEgress, func(d *Deps) { d.AuditSigningKey = key })
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:write", "discovery:read", "risk:read", "audit:read", "egress:private")
	good := httptest.NewTLSServer(http.NotFoundHandler())
	defer good.Close()
	// Keep the second address reserved. It is offline during the first request.
	late := httptest.NewUnstartedServer(http.NotFoundHandler())
	defer late.Close()
	a, b := good.Listener.Addr().String(), late.Listener.Addr().String()
	scan := func(id string, addresses ...string) []servedCBOMOutcome {
		t.Helper()
		code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/cbom/scans", tok, id, map[string]any{
			"tls_endpoints": addresses, "allow_private_endpoint": true, "private_egress_cidrs": []string{"127.0.0.1/32"},
		})
		var out struct {
			Coverage []servedCBOMOutcome `json:"tls_coverage"`
		}
		if code != 201 || json.Unmarshal(body, &out) != nil || len(out.Coverage) == 0 {
			t.Fatalf("scan HTTP %d, expected named coverage, got %d rows", code, len(out.Coverage))
		}
		return out.Coverage
	}
	read := func() map[string]servedCBOMOutcome {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodGet, "/api/v1/cbom/assets", tok, nil)
		var out struct {
			Coverage []servedCBOMOutcome `json:"tls_coverage"`
			Items    []struct {
				Location string `json:"location"`
			} `json:"items"`
		}
		if code != 200 || json.Unmarshal(body, &out) != nil || len(out.Coverage) != 2 {
			t.Fatalf("inventory HTTP %d, got %d coverage rows", code, len(out.Coverage))
		}
		m := map[string]servedCBOMOutcome{}
		for _, item := range out.Coverage {
			m[item.Location] = item
		}
		for _, asset := range out.Items {
			if rec := m[asset.Location]; rec.Status == "unassessed" && rec.LastObserved == nil {
				t.Fatal("invented an asset for an unobserved service")
			}
		}
		return m
	}
	first := scan("mixed", a, b, a)
	if len(first) != 2 || first[0].AttemptID == "" || first[0].AttemptID != first[1].AttemptID {
		t.Fatal("missing normalized per-request coverage")
	}
	if again := scan("mixed", a, b, a); !reflect.DeepEqual(again, first) {
		t.Fatal("retry changed the saved attempt")
	}
	current := read()
	absent := current[b]
	if current[a].Status != "observed" || current[a].Reconciled || current[a].LastObserved == nil || absent.Status != "unassessed" || absent.AttemptedAt.IsZero() || absent.LastObserved != nil || absent.Reason == "" || absent.NextStep == "" || absent.Owner != "unknown" || absent.AttemptID != first[0].AttemptID {
		t.Fatalf("bad mixed result %+v", current)
	}
	limited := seedScopedToken(t, h.store, h.tenant, "risk:read")
	if code, _ := secretsReq(t, h, http.MethodGet, "/api/v1/cbom/assets", limited, nil); code != 403 {
		t.Fatalf("risk-only coverage HTTP %d", code)
	}
	code, pin := secretsReq(t, h, http.MethodGet, "/api/v1/audit/verification-keys", tok, nil)
	if code != 200 {
		t.Fatalf("key lookup HTTP %d", code)
	}
	const path = "/api/v1/cbom/export/cyclonedx"
	if code, raw := secretsReq(t, h, http.MethodGet, path, limited, nil); code != 200 || bytes.Contains(raw, []byte("trstctl:coverage:tls_endpoint")) || bytes.Contains(raw, []byte(b)) {
		t.Fatalf("restricted export HTTP %d, unexpected coverage disclosure", code)
	}
	keys, err := jose.ParseJWKSet(pin)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"1.6", "1.7"} {
		code, raw := secretsReq(t, h, http.MethodGet, path+"?spec_version="+version, tok, nil)
		var res struct {
			BOM    json.RawMessage `json:"bom"`
			Signed string          `json:"signed_bom"`
		}
		if code != 200 || json.Unmarshal(raw, &res) != nil {
			t.Fatalf("export %s HTTP %d", version, code)
		}
		signed, err := keys.VerifyArtifact(res.Signed, jose.ArtifactCBOMCycloneDX)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = keys.VerifyJSF(res.BOM); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Metadata struct {
				Properties []struct{ Name, Value string }
			}
		}
		if err := json.Unmarshal(signed, &doc); err != nil {
			t.Fatal(err)
		}
		rows := map[string]servedCBOMOutcome{}
		for _, prop := range doc.Metadata.Properties {
			if prop.Name == "trstctl:coverage:tls_endpoint" {
				var row servedCBOMOutcome
				if err := json.Unmarshal([]byte(prop.Value), &row); err != nil {
					t.Fatal(err)
				}
				rows[row.Location] = row
			}
		}
		if !reflect.DeepEqual(rows, current) {
			t.Fatalf("%s signed coverage differs from inventory %+v", version, rows)
		}
	}
	late.StartTLS()
	retry := scan("recover", b)
	if len(retry) != 1 || retry[0].Location != b || retry[0].Status != "observed" || !retry[0].Reconciled {
		t.Fatal("retry did not cover exactly the recovered endpoint")
	}
	after := read()
	if !reflect.DeepEqual(after[a], current[a]) || after[b].LastObserved == nil || after[b].AttemptID == absent.AttemptID {
		t.Fatal("recovery overwrote the wrong history")
	}
	late.Close()
	scan("lost-again", b)
	lost := read()[b]
	if lost.Status != "unassessed" || lost.LastObserved == nil || !lost.LastObserved.Equal(*after[b].LastObserved) || lost.Reconciled || lost.AttemptID == after[b].AttemptID {
		t.Fatal("older facts passed as current evidence")
	}
}
