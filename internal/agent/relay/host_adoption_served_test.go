// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

type adoptionChannel struct {
	fakeChannel
	fingerprint string
	leaf        []byte
}

func (ch *adoptionChannel) ReportJobResultWithAdoption(ctx context.Context, id int64, attempt int, outcome, detail, evidence, fp string, leaf []byte) (bool, error) {
	ch.fingerprint = fp
	ch.leaf = bytes.Clone(leaf)
	return ch.ReportJobResult(ctx, id, attempt, outcome, detail, evidence)
}

// The loopback listener reads the files written by the host connector on each
// handshake. The NGINX reload action and the job channel are stand-ins.
func TestHostAdoptionServesOriginalChainAfterRollback(t *testing.T) {
	const name = "api.example.test"
	oldCert, oldKey, oldIssuer, oldFP := hostServerCredentialWithChain(t, name)
	nextCert, nextKey, nextIssuer, nextFP := hostServerCredentialWithChain(t, name)
	oldChain := append(bytes.Clone(oldCert), oldIssuer...)
	nextChain := append(bytes.Clone(nextCert), nextIssuer...)
	root := t.TempDir()
	profile := hostProfileForNginx(t, root)
	certPath, keyPath := filepath.Join(root, "server.crt"), filepath.Join(root, "server.key")
	config := mustJSON(t, map[string]string{"cert_path": certPath, "key_path": keyPath})
	if err := os.WriteFile(certPath, oldChain, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, oldKey, 0600); err != nil {
		t.Fatal(err)
	}
	files, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := files.Close(); err != nil {
			t.Error(err)
		}
	}()
	listener, err := tlsprobe.NewSwitchingTestServer(func() ([]byte, []byte, bool) {
		cert, readCert := files.ReadFile("server.crt")
		key, readKey := files.ReadFile("server.key")
		defer secret.Wipe(key)
		if readCert != nil || readKey != nil {
			return nil, nil, false
		}
		switch {
		case bytes.Equal(key, oldKey):
			return cert, oldKey, true
		case bytes.Equal(key, nextKey):
			return cert, nextKey, true
		default:
			return nil, nil, false
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	check := func(stage string, want []byte) {
		t.Helper()
		observed, err := tlsprobe.Probe(t.Context(), listener.Addr, tlsprobe.WithServerName(name))
		if err != nil {
			t.Fatal(err)
		}
		ders, err := certinfo.CertificateChainDER(want)
		if err != nil {
			t.Fatal(err)
		}
		if len(ders) != 2 || len(observed.PeerCertificates) != len(ders) {
			t.Fatalf("%s sent %d certificates, want the original pair of leaf and issuer", stage, len(observed.PeerCertificates))
		}
		for i, der := range ders {
			if !bytes.Equal(der, observed.PeerCertificates[i]) {
				t.Fatalf("%s sent a different certificate at position %d", stage, i)
			}
		}
	}
	open := func() *relay.HostRollbackStore {
		state, err := relay.NewHostRollbackStore(filepath.Join(root, "state"), "tenant-a")
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	check("initial", oldChain)
	ch := &adoptionChannel{fakeChannel: fakeChannel{
		jobs: []relay.Job{intentJob(t, 21, relay.DeployIntent{
			Connector: "nginx", Target: "edge", TargetID: "target-a", TargetConfig: config, Fingerprint: nextFP, VerifyAddress: listener.Addr, VerifyServerName: name,
		})}, material: map[string][]byte{"credential.cert_pem": nextCert, "credential.key_pem": nextKey, "credential.chain_pem": nextIssuer},
	}}
	if _, err := relay.RunOnceWithSelfUpgradeAndHostRollback(t.Context(), ch, http.DefaultClient, profile, nil, nil, open(), 1, 30); err != nil {
		t.Fatal(err)
	}
	if len(ch.reports) != 1 || ch.reports[0].outcome != transport.OutcomeVerified {
		t.Fatal("first deploy missing a verified receipt")
	}
	if !bytes.Equal(ch.leaf, oldCert) || ch.fingerprint != oldFP {
		t.Fatal("adoption receipt must contain exactly the old leaf and fingerprint")
	}
	check("after deploy", nextChain)
	// A report can be lost after the target and encrypted file have changed.
	// Redeliver the original job after reopening the ledger. A different
	// payload or job ID must never inherit that adoption receipt.
	for _, tc := range []struct {
		name                                 string
		payloadChange, idChange, wantReceipt bool
	}{
		{"same job", false, false, true}, {"different job", false, true, false}, {"changed payload", true, false, false},
	} {
		job := ch.jobs[0]
		job.Attempt++
		if tc.idChange {
			job.JobID += 100
		}
		if tc.payloadChange {
			job.Payload = append(bytes.Clone(job.Payload), ' ')
		}
		retry := &adoptionChannel{fakeChannel: fakeChannel{jobs: []relay.Job{job}, material: ch.material}}
		if _, err := relay.RunOnceWithSelfUpgradeAndHostRollback(t.Context(), retry, http.DefaultClient, profile, nil, nil, open(), 1, 30); err != nil {
			t.Fatal(err)
		}
		if len(retry.reports) != 1 || retry.reports[0].outcome != transport.OutcomeVerified {
			t.Fatalf("%s lost verified deployment", tc.name)
		}
		if tc.wantReceipt {
			if retry.fingerprint != oldFP || !bytes.Equal(retry.leaf, oldCert) {
				t.Errorf("%s lost the original adoption receipt on redelivery", tc.name)
			}
		} else if retry.fingerprint != "" || len(retry.leaf) != 0 {
			t.Errorf("%s incorrectly inherited an adoption receipt", tc.name)
		}
	}
	undo := &fakeChannel{jobs: []relay.Job{rollbackJob(t, 22, relay.RollbackIntent{
		Connector: "nginx", Target: "edge", TargetID: "target-a", TargetConfig: config, PredecessorFingerprint: oldFP, VerifyAddress: listener.Addr, VerifyServerName: name,
	})}}
	if _, err := relay.RunOnceWithSelfUpgradeAndHostRollback(t.Context(), undo, http.DefaultClient, profile, nil, nil, open(), 1, 30); err != nil {
		t.Fatal(err)
	}
	if undo.redeemed != 0 || len(undo.confirmations) != 1 || len(undo.reports) != 1 || undo.reports[0].outcome != transport.OutcomeVerified || undo.reports[0].evidence == "" {
		t.Fatal("rollback must confirm its job and return verified evidence without another redemption")
	}
	check("after rollback", oldChain)
}
