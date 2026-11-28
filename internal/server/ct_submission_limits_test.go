// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/ctlog/ctlogtest"
)

func TestCTSubmissionRejectsExcessSubmissionWork(t *testing.T) {
	certDER, _, err := ctlogtest.IssueCert("ct-limit", "ct-limit.example.com")
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	logs := make([]string, 17)
	for i := range logs {
		logs[i] = fmt.Sprintf("https://ct.example.com/%d", i)
	}
	chain := make([]string, 11)
	for i := range chain {
		chain[i] = certPEM
	}
	for _, tc := range []struct {
		name string
		req  api.CTLogSubmissionRequest
	}{
		{"log count", api.CTLogSubmissionRequest{CertificatePEM: certPEM, Logs: logs}},
		{"chain count", api.CTLogSubmissionRequest{CertificatePEM: certPEM, Logs: logs[:1], ChainPEM: chain}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (&servedCTSubmissionService{}).SubmitCertificateTransparency(context.Background(), "tenant", "request-key", tc.req)
			if err == nil || !strings.Contains(err.Error(), "invalid CT submission") {
				t.Fatalf("submission work limit = %v, want a client-facing validation error", err)
			}
		})
	}
}

func TestCTSubmissionBoundsSerializedCertificateWork(t *testing.T) {
	if _, _, err := decodeCertificatePEMOrBase64(base64.StdEncoding.EncodeToString(make([]byte, 65<<10)), "certificate_pem"); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("certificate decode size limit = %v", err)
	}
	chain := [][]byte{make([]byte, 32<<10)}
	if err := validateCTSubmissionWork(16, make([]byte, 32<<10), nil, chain); err == nil {
		t.Fatal("repeated certificate data exceeded the queued-event budget")
	}
	if err := validateCTSubmissionWork(1, make([]byte, 32<<10), nil, chain); err != nil {
		t.Fatalf("single log within budget: %v", err)
	}
	if err := validateCTSubmissionWork(1, make([]byte, 65<<10), nil, nil); err == nil {
		t.Fatal("oversized certificate exceeded the decoded-data budget")
	}
}
