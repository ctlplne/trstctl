// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/auditsink"
)

// C0093: BeforeSign sees the verified identity and the requested key before
// the CA signs, and its refusal issues and audits nothing.
func TestC0093AttestedSSHBeforeSignCanRefuse(t *testing.T) {
	rec := &auditsink.Recorder{}
	iss, _ := newAttestedIssuer(t, rec)
	key := subjectKey(t)
	refuse := errors.New("bound to a different public key")
	var seen attest.Attestation
	var seenKey []byte
	iss.cfg.BeforeSign = func(_ context.Context, att attest.Attestation, publicKey []byte) error {
		seen, seenKey = att, publicKey
		return refuse
	}
	req := AttestedRequest{Method: "k8s_sat", Payload: []byte("genuine"), SubjectPublicKey: key,
		Approver: "security-approver", Principals: []string{"web"}}
	if _, _, err := iss.Issue(context.Background(), req); !errors.Is(err, refuse) {
		t.Fatalf("Issue = %v, want the hook's refusal", err)
	}
	if seen.Subject != "ns/default/sa/web" || !bytes.Equal(seenKey, key) {
		t.Fatalf("hook saw subject %q and a different key", seen.Subject)
	}
	if rec.Count("ssh.attested_cert.issued") != 0 {
		t.Fatal("a refused request was audited as issued")
	}
	iss.cfg.BeforeSign = func(context.Context, attest.Attestation, []byte) error { return nil }
	if _, _, err := iss.Issue(context.Background(), req); err != nil {
		t.Fatalf("Issue after the hook allowed it: %v", err)
	}
}
