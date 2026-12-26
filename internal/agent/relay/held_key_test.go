// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

type provingChannel struct {
	renewChannel
	proofs []transport.HeldKeyProof
	asked  [][]byte
}

func (p *provingChannel) SignJobCSRWithHeldKeyProof(_ context.Context, _ int64, _ int, csrDER, _ []byte, proof transport.HeldKeyProof) ([]byte, []byte, string, error) {
	// The agent wipes its request buffer with the key, so the test keeps a copy.
	p.proofs, p.asked = append(p.proofs, proof), append(p.asked, bytes.Clone(csrDER))
	return nil, nil, "", transport.HeldKeyRefusedError("stop after the request")
}

// The host signs with the key file it is about to replace, and asks for nothing when that
// file is not the key of the certificate it reported, is a link, or is gone.
func TestAHostAsksForACertificateOnlyWhenItCanProveTheKey(t *testing.T) {
	t.Parallel()
	pair := func() (cert, key []byte) {
		t.Helper()
		der, err := crypto.GeneratePKCS8(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := crypto.LockedKeyFromPKCS8(der)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(signer.Destroy)
		ca, err := crypto.SelfSignedHierarchyCA(signer, crypto.HierarchyCAProfile{CommonName: "api.example.test", TTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.CertificateDER}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	cert, key := pair()
	otherCert, otherKey := pair()
	info, err := certinfo.Inspect(cert)
	if err != nil {
		t.Fatal(err)
	}
	demand := transport.HeldKeyDemand{CertificateSHA256: info.SHA256Fingerprint, Organization: "org", Agent: "agent"}
	for _, test := range []struct {
		name      string
		cert, key []byte
		link      bool
		detail    string
	}{
		{name: "holds it", cert: cert, key: key, detail: transport.HostHeldKeyRefusedDetail},
		{name: "another key", cert: cert, key: otherKey, detail: transport.HostHeldKeyNotHeldDetail},
		{name: "another certificate", cert: otherCert, key: otherKey, detail: transport.HostHeldKeyChangedDetail},
		{name: "no key file", cert: cert, detail: transport.HostHeldKeyUnreadableDetail},
		{name: "a link", cert: cert, key: key, link: true, detail: transport.HostHeldKeyUnreadableDetail},
		{name: "encrypted", cert: cert, key: pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")}), detail: transport.HostHeldKeyEncryptedDetail},
	} {
		dir := t.TempDir()
		certPath, keyPath := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
		if err := os.WriteFile(certPath, test.cert, 0o600); err != nil {
			t.Fatal(err)
		}
		if test.key != nil {
			at := keyPath
			if test.link {
				at = filepath.Join(dir, "real.pem")
				if err := os.Symlink(at, keyPath); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(at, test.key, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		ch := &provingChannel{}
		ch.jobs = []relay.Job{renewJob(t, relay.DeployIntent{
			Connector: "nginx", Target: "web01", SubjectCommonName: "api.example.test", SubjectDNSNames: []string{"api.example.test"},
			TargetConfig: renewTargetConfig(t, certPath, keyPath), HeldKey: &demand,
		})}
		if _, err := relay.RunOnceWithHost(context.Background(), ch, http.DefaultClient,
			connector.LocalOpsConfig{AllowedRoots: []string{dir}}, 4, 60); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if ch.signCalls != 0 {
			t.Fatalf("%s: a request left the host without a proof", test.name)
		}
		if len(ch.reports) != 1 || ch.reports[0].detail != test.detail {
			t.Fatalf("%s: reports = %+v, want %q", test.name, ch.reports, test.detail)
		}
		if test.detail != transport.HostHeldKeyRefusedDetail {
			if len(ch.proofs) != 0 {
				t.Fatalf("%s: the host sent a proof", test.name)
			}
			continue
		}
		if len(ch.proofs) != 1 {
			t.Fatalf("%s: proofs = %d", test.name, len(ch.proofs))
		}
		statement := transport.HeldKeyStatement(demand, 77, 1, ch.asked[0])
		if err := crypto.VerifyHeldKeyProof(ch.proofs[0].CertificateDER, statement, ch.proofs[0].Signature); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if installed, err := os.ReadFile(keyPath); err != nil || string(installed) != string(test.key) { // #nosec G304 -- a file in the test's own folder (CWE-22)
			t.Fatalf("%s: a refused request changed the key file", test.name)
		}
	}
}
