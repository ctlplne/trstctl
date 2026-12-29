// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// tokenEnroller signs what a bootstrap token asks for, or refuses the token.
type tokenEnroller struct {
	ca      *mtls.CA
	refusal error
	tokens  []string
}

func (e *tokenEnroller) EnrollBootstrap(_ context.Context, token, csrDER []byte) ([]byte, error) {
	e.tokens = append(e.tokens, string(token))
	if e.refusal != nil {
		return nil, e.refusal
	}
	return e.ca.SignClientCSR(csrDER, time.Hour)
}

func (e *tokenEnroller) EnrollRenewal(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("this test renews nothing")
}

// A token on the host brings an agent back once its certificate has ended. Before that it
// is not spent, and without one, or with one the control plane refuses, the agent starts
// with what it has: the control plane may still let it renew.
func TestAgentUsesANewTokenOnceItsCertificateHasEnded(t *testing.T) {
	ca, err := mtls.NewCA("ended-identity-ca")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	o := agentOptions{commonName: "edge-1", keyPath: filepath.Join(dir, "agent.key"), certPath: filepath.Join(dir, "agent.crt"), tokenFile: filepath.Join(dir, "token")}
	enrolled := func(life time.Duration) *mtls.AgentIdentity {
		t.Helper()
		identity, err := mtls.GenerateAgentKey(o.commonName)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := identity.CSR()
		if err != nil {
			t.Fatal(err)
		}
		chain, err := ca.SignClientCSR(csr, life)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(identity.UseCertificate(chain), identity.Save(o.keyPath, o.certPath)); err != nil {
			t.Fatal(err)
		}
		return identity
	}
	start := func(e *tokenEnroller) *agent.Agent {
		t.Helper()
		token, err := bootstrapTokenForRun(o, e.ca.BundlePEM())
		if err != nil {
			t.Fatal(err)
		}
		a, err := bootstrapAgent(t.Context(), o, agent.Config{CommonName: o.commonName, BootstrapToken: token, KeyPath: o.keyPath, CertPath: o.certPath, ServerCAPEM: e.ca.BundlePEM()}, e)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	leave := func(token string) {
		t.Helper()
		if err := os.WriteFile(o.tokenFile, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	valid := enrolled(time.Hour)
	leave("too-early")
	e := &tokenEnroller{ca: ca}
	if a := start(e); a.CertificateSerial() != valid.Serial() || len(e.tokens) != 0 {
		t.Fatalf("an agent with a valid certificate spent the token %q", e.tokens)
	}

	ended := enrolled(time.Second)
	time.Sleep(time.Until(ended.NotAfter()) + 10*time.Millisecond)
	if err := os.Remove(o.tokenFile); err != nil {
		t.Fatal(err)
	}
	if a := start(e); a.CertificateSerial() != ended.Serial() || len(e.tokens) != 0 {
		t.Fatalf("without a token: serial %s after tokens %q, want the saved identity", a.CertificateSerial(), e.tokens)
	}

	leave("refused")
	refusing := &tokenEnroller{ca: ca, refusal: errors.New("409: this agent still has a valid certificate")}
	if a := start(refusing); a.CertificateSerial() != ended.Serial() || len(refusing.tokens) != 1 {
		t.Fatalf("with a refused token: serial %s after tokens %q, want the saved identity", a.CertificateSerial(), refusing.tokens)
	}

	leave("new")
	back := start(e)
	if back.CertificateSerial() == ended.Serial() || !time.Now().Before(back.CertificateNotAfter()) || len(e.tokens) != 1 || e.tokens[0] != "new" {
		t.Fatalf("with a new token: serial %s, ends %s, tokens %q; want a new certificate", back.CertificateSerial(), back.CertificateNotAfter(), e.tokens)
	}
	saved, err := mtls.LoadAgentIdentity(o.commonName, o.keyPath, o.certPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved.CertificatePEM(), back.CertificatePEM()) {
		t.Fatal("the new identity was not saved")
	}
	if a := start(e); a.CertificateSerial() != back.CertificateSerial() || len(e.tokens) != 1 {
		t.Fatal("the next start did not keep the new identity")
	}

	// The control plane was installed anew, and the host still has what the old one gave it.
	// A valid certificate of another CA is worth nothing here, so the token is spent.
	other, err := mtls.NewCA("another-installation-ca")
	if err != nil {
		t.Fatal(err)
	}
	anew := &tokenEnroller{ca: other}
	leave("for-the-new-installation")
	joined := start(anew)
	if joined.CertificateSerial() == back.CertificateSerial() || len(anew.tokens) != 1 {
		t.Fatalf("with a token of another installation: serial %s, tokens %q; want a new certificate", joined.CertificateSerial(), anew.tokens)
	}
	if a := start(anew); a.CertificateSerial() != joined.CertificateSerial() || len(anew.tokens) != 1 {
		t.Fatal("the next start did not keep the identity of the new installation")
	}
}
