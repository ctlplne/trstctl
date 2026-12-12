// SPDX-License-Identifier: BUSL-1.1

package entrust_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/entrust"
	boundaryca "trstctl.com/trstctl/internal/crypto/ca"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// The v1 enrollment body and chain contain base64 DER. The certificate
// must belong to the requested key, DNS names, validity window and CA chain.
func TestNativeGatewayEnrollment(t *testing.T) {
	root, err := boundaryca.NewAuthority("CA Gateway test authority")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Destroy()
	names := []string{"gateway.example.test", "www.gateway.example.test"}
	csr := entrustCSR(t, names[0], names)
	otherCSR := entrustCSR(t, names[0], names)
	issue := func(csr []byte, ttl time.Duration) [][]byte {
		issued, err := root.IssueFromCSR(csr, ttl)
		if err != nil {
			t.Fatal(err)
		}
		chain, err := certinfo.CertificateChainDER(issued.CertificatePEM)
		if err != nil {
			t.Fatal(err)
		}
		return chain
	}
	chain := issue(csr, time.Hour)
	wrongKey := issue(otherCSR, time.Hour)
	longLeaf := issue(csr, 5*time.Hour)
	for _, tc := range []struct {
		name     string
		chain    [][]byte
		reason   string
		success  bool
		pending  bool
		lifetime time.Duration
	}{
		{name: "immediate", chain: chain, success: true, lifetime: 2 * time.Hour},
		{name: "account default lifetime", chain: chain, success: true},
		{name: "wrong key", chain: wrongKey, lifetime: 2 * time.Hour},
		{name: "wrong issuing chain", chain: [][]byte{chain[0], wrongKey[0]}},
		{name: "unrequested alternate name", chain: chain, reason: "omit one name"},
		{name: "different response serial", chain: chain, reason: "different serial"},
		{name: "outside requested lifetime", chain: longLeaf, lifetime: 2 * time.Hour},
		{name: "pending issuance requires reconciliation", chain: chain, pending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info, err := certinfo.InspectDER(tc.chain[0])
			if err != nil {
				t.Fatal(err)
			}
			requested := names
			if tc.reason == "omit one name" {
				requested = names[:1]
			}
			var polls atomic.Int32
			const enrollments = "/v1/certificate-authorities/team/enrollments"
			mux := http.NewServeMux()
			complete := func(w http.ResponseWriter) {
				serial := info.SerialNumber
				if tc.reason == "different serial" {
					serial = "0"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"type": "EnrollmentResponse", "enrollment": map[string]any{"status": "ACCEPTED", "id": "order-1", "serialNumber": serial, "body": tc.chain[0], "chain": []map[string]any{{"certificateData": tc.chain[1]}}}})
			}
			mux.HandleFunc("POST "+enrollments, func(w http.ResponseWriter, r *http.Request) {
				var input struct {
					CSR                               []byte
					ProfileID                         string
					RequiredFormat                    struct{ Format string }
					IncludeCA                         bool
					SubjectVariables                  []struct{ Type, Value string }
					SubjectAltNames                   []struct{ Type, Value string }
					OptionalCertificateRequestDetails struct{ ValidityPeriod string }
				}
				if json.NewDecoder(r.Body).Decode(&input) != nil || !bytes.Equal(input.CSR, csr) || input.ProfileID != "web" || input.RequiredFormat.Format != "X509" || !input.IncludeCA || len(input.SubjectVariables) != 1 || input.SubjectVariables[0].Type != "cn" || input.SubjectVariables[0].Value != names[0] || len(input.SubjectAltNames) != len(requested) {
					t.Error("enrollment lost its requested public identity, format or profile")
					w.WriteHeader(400)
					return
				}
				for i, n := range input.SubjectAltNames {
					if n.Type != "dNSName" || n.Value != requested[i] {
						t.Error("wrong SAN in request")
					}
				}
				interval := input.OptionalCertificateRequestDetails.ValidityPeriod
				if tc.lifetime == 0 && interval != "" {
					t.Error("unexpected lifetime override")
				}
				if tc.lifetime > 0 {
					from, to, ok := strings.Cut(interval, "/")
					a, err1 := time.Parse(time.RFC3339, from)
					b, err2 := time.Parse(time.RFC3339, to)
					if !ok || err1 != nil || err2 != nil || b.Sub(a) != tc.lifetime {
						t.Error("wrong requested interval")
					}
				}
				if tc.pending {
					_ = json.NewEncoder(w).Encode(map[string]any{"enrollment": map[string]string{"id": "order-1", "status": "PENDING"}})
					return
				}
				complete(w)
			})
			mux.HandleFunc("GET "+enrollments+"/order-1", func(w http.ResponseWriter, _ *http.Request) { polls.Add(1); complete(w) })
			srv := httptest.NewTLSServer(mux)
			defer srv.Close()
			issuer := entrust.New(entrust.Config{BaseURL: srv.URL, CAID: "team", ProfileID: "web", GatewayV1: true}, entrust.WithHTTPClient(srv.Client()), entrust.WithPollInterval(time.Millisecond))
			cert, err := issuer.Issue(t.Context(), ca.IssueRequest{CSR: csr, DNSNames: requested, TTL: tc.lifetime})
			if tc.pending && (err == nil || !strings.Contains(err.Error(), "reconcile")) {
				t.Fatalf("pending enrollment: %v", err)
			}
			if tc.success != (err == nil) {
				t.Fatalf("issuance error = %v", err)
			}
			if tc.success {
				got, err := certinfo.CertificateChainDER(cert.CertificatePEM)
				if err != nil || len(got) != 2 || !bytes.Equal(got[0], chain[0]) || !bytes.Equal(got[1], chain[1]) {
					t.Fatal("received a different chain")
				}
			}
			if polls.Load() != 0 {
				t.Fatalf("polls=%d", polls.Load())
			}
		})
	}
}

func TestNativeGatewayRevocationRequiresMatchingPublicRecord(t *testing.T) {
	root, err := boundaryca.NewAuthority("CA readback")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Destroy()
	csr := entrustCSR(t, "read.example.test", []string{"read.example.test"})
	issued, err := root.IssueFromCSR(csr, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := certinfo.LeafDER(issued.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.InspectDER(leaf)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, status, reason string
		data                 []byte
		code                 int
		ok                   bool
	}{
		{"exact prior revocation", "revoked", "keyCompromise", leaf, 1, true},
		{"account gives no bytes", "normal", "", nil, 1, false},
		{"account gives other certificate", "normal", "", root.CertificatePEM(), 1, false},
		{"account gives different reason", "revoked", "superseded", leaf, 1, false},
		{"hold cannot stand for revocation", "held", "", leaf, 6, false},
		{"unhold cannot stand for revocation", "normal", "", leaf, 8, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/certificate-authorities/team/certificates/"+info.SerialNumber {
					t.Error("unexpected upstream action")
					w.WriteHeader(400)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"certificate": map[string]any{"status": tc.status, "serialNumber": info.SerialNumber, "certificateData": tc.data, "revocationInfo": map[string]string{"reason": tc.reason}}})
			}))
			defer srv.Close()
			issuer := entrust.New(entrust.Config{BaseURL: srv.URL, CAID: "team", ProfileID: "web", GatewayV1: true}, entrust.WithHTTPClient(srv.Client()))
			err := issuer.Revoke(t.Context(), ca.RevokeRequest{Serial: info.SerialNumber, CertificatePEM: issued.CertificatePEM, ReasonCode: tc.code})
			if (err == nil) != tc.ok {
				t.Fatalf("revocation error = %v", err)
			}
		})
	}
}
