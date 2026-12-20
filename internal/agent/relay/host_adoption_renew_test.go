// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
)

type renewAdoptionChannel struct {
	renewChannel
	receiptCount     int
	seenLeaf         []byte
	prior, successor string
}

func (ch *renewAdoptionChannel) ReportHostRenewResultWithAdoption(ctx context.Context, jobID int64, attempt int, outcome, detail, evidence, fingerprint string, record custody.Record, connector, target, binding, prior string, leaf []byte) (bool, error) {
	ch.receiptCount++
	ch.seenLeaf = bytes.Clone(leaf)
	ch.prior, ch.successor = prior, fingerprint
	if ch.receiptCount == 1 {
		return false, errors.New("test connection interrupted before acknowledgement")
	}
	return ch.ReportHostRenewResultWithCustody(ctx, jobID, attempt, outcome, detail, evidence, fingerprint, record, connector, target, binding)
}

func TestHostAdoptionRenewalRetryKeepsTheOldChainAndSignsOnlyOnce(t *testing.T) {
	const name = "service.example.test"
	cert, key, issuer, fp := hostServerCredentialWithChain(t, name)
	chain := append(bytes.Clone(cert), issuer...)
	root := t.TempDir()
	certPath, keyPath := filepath.Join(root, "server.crt"), filepath.Join(root, "server.key")
	if err := os.WriteFile(certPath, chain, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key, 0600); err != nil {
		t.Fatal(err)
	}
	intent := relay.DeployIntent{Connector: "nginx", Target: "edge", TargetID: "target-a", SubjectCommonName: name, SubjectDNSNames: []string{name}, TargetConfig: renewTargetConfig(t, certPath, keyPath)}
	job := renewJob(t, intent)
	ch := &renewAdoptionChannel{renewChannel: renewChannel{certPEM: []byte("ISSUED-LEAF\n")}}
	open := func() *relay.HostRollbackStore {
		state, err := relay.NewHostRollbackStore(filepath.Join(root, "rollback"), "tenant-a")
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	var replacement string
	for attempt := 1; attempt <= 2; attempt++ {
		job.Attempt = attempt
		ch.jobs = []relay.Job{job}
		if _, err := relay.RunOnceWithSelfUpgradeAndHostRollback(t.Context(), ch, http.DefaultClient, hostProfileForNginx(t, root), nil, nil, open(), 1, 30); err != nil {
			t.Fatal(err)
		}
		if ch.signCalls != 1 || ch.redeemed != 0 || ch.receiptCount != attempt || ch.prior != fp || !bytes.Equal(ch.seenLeaf, cert) {
			t.Fatalf("attempt %d signing calls=%d redemptions=%d adopted receipts=%d", attempt, ch.signCalls, ch.redeemed, ch.receiptCount)
		}
		if ch.successor == "" || ch.successor == fp || ch.successor != ch.fpr || (attempt == 2 && ch.successor != replacement) {
			t.Fatal("lost or changed the signed successor")
		}
		replacement = ch.successor
	}
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeExecuted {
		t.Fatal("expected one acknowledged installation without a listener claim")
	}
	pending, err := open().LoadHostRenewPending("nginx", "target-a", job.JobID, crypto.SHA256Hex(job.Payload))
	if err != nil || pending != nil {
		t.Fatal("acknowledgement did not release the pending renewal")
	}
	restored := false
	if err := open().Restore("nginx", "target-a", fp, func(savedCert, savedKey []byte) (bool, error) {
		restored = bytes.Equal(savedCert, chain) && bytes.Equal(savedKey, key)
		return restored, nil
	}); err != nil || !restored {
		t.Fatalf("rollback after renewal retry: %v", err)
	}
}
