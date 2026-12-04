// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
)

type internalErrorAttestor struct{}

func (internalErrorAttestor) Method() string { return "k8s_sat" }

func (internalErrorAttestor) Attest(context.Context, []byte) (attest.Attestation, error) {
	return attest.Attestation{}, errors.New("decoder frame goroutine 7 [running]: /build/internal/crypto/pkcs7safe.go:49")
}

// N0143: a rejected proof's internal error text is not returned to the caller.
func TestN0143AttestedRejectionReturnsAClosedReason(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AttestedIssuance = AttestedIssuanceConfig{Enabled: true, TrustDomain: "served.test", DefaultTTL: 10 * time.Minute,
			MaxTTL: time.Hour, Attestors: []attest.Attestor{internalErrorAttestor{}}}
	})
	token := seedScopedTokenSubject(t, h.store, h.tenant, "n0143-owner", "certs:issue", "certs:read")
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attested-issuance", token, "n0143-reject", map[string]any{
		"method": "k8s_sat", "payload_base64": base64.StdEncoding.EncodeToString([]byte("proof")),
		"public_key_pem": servedAttestedPublicKeyPEM(t), "ttl_seconds": 600})
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", status, body)
	}
	if strings.Contains(string(body), "goroutine") || strings.Contains(string(body), "pkcs7safe") {
		t.Fatalf("response carries internal error text: %s", body)
	}
}
