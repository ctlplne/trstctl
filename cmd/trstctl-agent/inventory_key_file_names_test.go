// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent"
	agentdiscovery "trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

type keptReports struct {
	agent.ChannelClient
	reports []*agent.InventoryRequest
}

func (k *keptReports) ReportInventory(_ context.Context, req *agent.InventoryRequest) (*agent.InventoryResponse, error) {
	k.reports = append(k.reports, req)
	return &agent.InventoryResponse{Recorded: len(req.Findings)}, nil
}

// The move list puts a key file beside a certificate file by four names that the agent's two
// scans write: the two source kinds, the kind of a key finding and the public key. This holds
// them to the names the control plane reads.
func TestCertificateAndKeyScansNameOneKeyFileAsTheMoveListReadsIt(t *testing.T) {
	combined := filepath.Join(t.TempDir(), "identity.pem")
	if _, err := mtls.LoadOrCreateSelfSignedServerCert(combined, []string{"web.names.test"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(combined) // #nosec G304 -- a file of this test (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	split := bytes.Index(pem, []byte("-----BEGIN PRIVATE KEY"))
	if split < 0 {
		t.Fatal("the fixture holds no key")
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "web.crt"), filepath.Join(dir, "web.key")
	for path, data := range map[string][]byte{certPath: pem[:split], keyPath: pem[split:]} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sent := &keptReports{}
	if err := reportFilesystemInventory(t.Context(), nil, sent, []string{dir}); err != nil {
		t.Fatal(err)
	}
	if err := reportPrivateKeyInventory(t.Context(), nil, sent, []string{dir}); err != nil {
		t.Fatal(err)
	}
	if len(sent.reports) != 2 || len(sent.reports[0].Findings) != 1 || len(sent.reports[1].Findings) != 1 {
		t.Fatalf("reports: %+v", sent.reports)
	}
	certificate, key := sent.reports[0].Findings[0], sent.reports[1].Findings[0]
	if sent.reports[0].SourceKind != agentdiscovery.SourceFilesystem || sent.reports[1].SourceKind != agentdiscovery.SourcePrivateKey ||
		key.Kind != agentdiscovery.FindingKindPrivateKey || certificate.Ref != certPath || key.Ref != keyPath ||
		certificate.Metadata[agentdiscovery.MetadataSPKI] == "" || certificate.Metadata[agentdiscovery.MetadataSPKI] != key.Fingerprint {
		t.Fatalf("the two scans do not name one key file: certificate %+v key %+v", certificate, key)
	}
}
