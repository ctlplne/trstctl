// SPDX-License-Identifier: BUSL-1.1

package evaluate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

func TestEvaluatorFollowsOnlyTheExactSigningResult(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	der, err := crypto.SelfSignedTransportCert(key, "host.example.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	// The server writes a serial in whole bytes, so one in sixteen has a zero that the parsed
	// certificate has not.
	serial := "0" + info.SerialNumber
	for _, tc := range []struct{ name, request, state, status, fingerprint, refusal string }{
		{"host", "a + b", "issued", "issued", info.SHA256Fingerprint, ""},
		{"other request", "other", "issued", "issued", info.SHA256Fingerprint, "does not match this identity and request"},
		{"other leaf", "a + b", "issued", "issued", "wrong", "does not match the recorded issuance"},
		{"no proof", "a + b", "unavailable", "issuance_unconfirmed", "", "unconfirmed"},
		{"failure while polling", "a + b", "pending", "issuance_failed", "", "issuance_failed"},
		{"missing result while polling", "a + b", "pending", "issuance_unconfirmed", "", "issuance_unconfirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/identities/host/issuance-result":
					if r.Method != http.MethodGet || r.URL.Query().Get("request_key") != "a + b" {
						t.Error("wrong request lookup")
					}
					body := map[string]any{"state": tc.state, "identity_id": "host", "request_key": tc.request}
					if tc.state == "issued" {
						body["certificate"] = map[string]string{"id": "cert", "serial": serial, "fingerprint": tc.fingerprint, "key_origin": "host_agent"}
						body["certificate_pem"] = string(crypto.EncodeCertificatePEM(der))
					}
					_ = json.NewEncoder(w).Encode(body)
				case "/api/v1/identities/host":
					_ = json.NewEncoder(w).Encode(map[string]string{"status": tc.status})
				default:
					t.Errorf("unexpected substitute for issuance evidence: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			j := journey{identity: "host", api: &apiClient{base: srv.URL, http: srv.Client()}, opts: Options{Now: time.Now, Timeout: time.Second}}
			cert, err := j.awaitIssuance(t.Context(), "a + b", "issue")
			if tc.refusal != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refusal) || cert.ID != "" {
					t.Fatalf("certificate=%q error=%v, want refusal %q", cert.ID, err, tc.refusal)
				}
				return
			}
			if err != nil || cert.KeyOrigin != "host_agent" || cert.Fingerprint != info.SHA256Fingerprint || cert.ID != "cert" {
				t.Fatalf("wrong signing result id=%q error=%v", cert.ID, err)
			}
		})
	}
}

func TestEvaluationRequiresExplicitCurrentOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, match, want string
	}{
		{"missing", `[]`, "owners create"},
		{"no metadata", `[{"id":"a","name":"ops"}]`, "application_id"},
		{"expired", `[{"id":"a","name":"ops","ownership_complete":true,"ownership_current":false}]`, "owners attest"},
		{"ambiguous", `[{"id":"a","name":"ops","ownership_complete":true,"ownership_current":true},{"id":"b","name":"ops","ownership_complete":true,"ownership_current":true}]`, "multiple"},
		{"current", `[{"id":"a","name":"ops","ownership_complete":true,"ownership_current":true}]`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/v1/owners" {
					t.Errorf("evaluation must never create, edit or attest an owner implicitly: %s %s", r.Method, r.URL.Path)
					http.Error(w, "unexpected mutation", http.StatusBadRequest)
					return
				}
				if r.URL.Query().Get("cursor") == "" {
					_, _ = w.Write([]byte(`{"items":[{"id":"other","name":"Ops"}],"next_cursor":"page two"}`))
					return
				}
				if r.URL.Query().Get("cursor") != "page two" {
					t.Error("wrong owner cursor")
				}
				_, _ = w.Write([]byte(`{"items":` + tc.match + `}`))
			}))
			defer srv.Close()
			j := journey{pack: &Pack{}, api: &apiClient{base: srv.URL, http: srv.Client()}, opts: Options{Owner: "ops", Now: time.Now}}
			j.step(t.Context(), StepOwnership, j.own)
			j.step(t.Context(), StepIssuance, func(_ context.Context, _ *Step) error {
				if tc.want != "" {
					t.Error("attempted issuance before ownership was ready")
				}
				return nil
			})
			step := j.pack.Steps[0]
			if tc.want != "" {
				if step.Status != StatusFail || !strings.Contains(step.Detail, tc.want) || j.ownerID != "" || j.pack.Steps[1].Status != StatusSkipped {
					t.Fatalf("unexpected evidence: %+v", j.pack.Steps)
				}
			} else if step.Status != StatusPass || j.ownerID != "a" || step.Evidence["owner_id"] != "a" || strings.Contains(step.Detail, "owns the identity") {
				t.Fatalf("wrong owner evidence: %+v", step)
			}
		})
	}
}
