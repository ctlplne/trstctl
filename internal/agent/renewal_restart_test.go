// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/mtls"
)

// oneSuccessor is the control plane's rule for a renewal: one certificate gets one
// successor, and only the request it was signed for reads it again.
type oneSuccessor struct {
	ca       *mtls.CA
	requests [][]byte
	chain    []byte
	lose     bool // the answer to the next request does not arrive
}

func (c *oneSuccessor) EnrollBootstrap(_ context.Context, _, csrDER []byte) ([]byte, error) {
	return c.ca.SignClientCSR(csrDER, time.Hour)
}

func (c *oneSuccessor) EnrollRenewal(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("this test renews over the channel")
}

func (c *oneSuccessor) Heartbeat(context.Context, *HeartbeatRequest) (*HeartbeatResponse, error) {
	return nil, errors.New("no heartbeat in this test")
}

func (c *oneSuccessor) ReportInventory(context.Context, *InventoryRequest) (*InventoryResponse, error) {
	return nil, errors.New("no inventory in this test")
}

func (c *oneSuccessor) Renew(_ context.Context, req *RenewRequest) (*RenewResponse, error) {
	c.requests = append(c.requests, bytes.Clone(req.CSRDER))
	if c.chain == nil {
		chain, err := c.ca.SignClientCSR(req.CSRDER, time.Hour)
		if err != nil {
			return nil, err
		}
		c.chain = chain
	} else if !bytes.Equal(req.CSRDER, c.requests[0]) {
		return nil, errors.New("renewal slot was already used with a different CSR")
	}
	if c.lose {
		c.lose = false
		return nil, errors.New("connection reset")
	}
	return &RenewResponse{CertChainPEM: c.chain}, nil
}

func newOneSuccessor(t *testing.T) (*oneSuccessor, Config) {
	t.Helper()
	ca, err := mtls.NewCA("renewal-restart-ca")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return &oneSuccessor{ca: ca}, Config{CommonName: "edge-1", KeyPath: filepath.Join(dir, "agent.key"), CertPath: filepath.Join(dir, "agent.crt")}
}

func started(t *testing.T, cfg Config, cp *oneSuccessor, token string) *Agent {
	t.Helper()
	cfg.BootstrapToken = []byte(token)
	a := New(cfg, cp)
	if err := a.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	return a
}

func filesIn(t *testing.T, cfg Config) (names []string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(cfg.KeyPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// The control plane signs one request for each certificate it renews. An agent that lost
// the answer and then restarted used to ask with a new key, was refused until its
// certificate ended, and was then locked out.
func TestARenewalSurvivesARestartWithoutItsAnswer(t *testing.T) {
	cp, cfg := newOneSuccessor(t)
	first := started(t, cfg, cp, "token")
	if names := filesIn(t, cfg); len(names) != 2 {
		t.Fatalf("after the enrollment the directory holds %q, want the key and the certificate", names)
	}
	cp.lose = true
	if err := first.RenewOverChannel(t.Context(), cp); err == nil {
		t.Fatal("the lost answer was reported as a renewal")
	}

	restarted := started(t, cfg, cp, "")
	if restarted.CertificateSerial() != first.CertificateSerial() {
		t.Fatal("the restarted agent does not have the certificate it had")
	}
	if err := restarted.RenewOverChannel(t.Context(), cp); err != nil {
		t.Fatalf("renewal after the restart: %v", err)
	}
	if restarted.CertificateSerial() == first.CertificateSerial() {
		t.Fatal("the certificate was not renewed")
	}
	if names := filesIn(t, cfg); len(names) != 2 {
		t.Errorf("after the renewal the directory holds %q, want the key and the certificate", names)
	}
	if again := started(t, cfg, cp, ""); again.CertificateSerial() != restarted.CertificateSerial() {
		t.Error("the renewed certificate was not saved")
	}
}

// The key and the certificate are two files. An agent that stopped between them had a key
// that did not match its certificate and did not start any more.
func TestAnAgentThatStoppedWhileItSavedStillStarts(t *testing.T) {
	cp, cfg := newOneSuccessor(t)
	a := started(t, cfg, cp, "token")
	oldKey, err := os.ReadFile(cfg.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	cp.lose = true
	if err := a.RenewOverChannel(t.Context(), cp); err == nil {
		t.Fatal("the lost answer was reported as a renewal")
	}
	next, err := os.ReadFile(cfg.KeyPath + ".next")
	if err != nil {
		t.Fatal(err)
	}
	// The files as they are between the two steps of a save.
	if err := os.WriteFile(cfg.CertPath, cp.chain, 0o600); err != nil {
		t.Fatal(err)
	}
	back := started(t, cfg, cp, "")
	if saved, err := os.ReadFile(cfg.KeyPath); err != nil || bytes.Equal(saved, oldKey) || !bytes.HasPrefix(next, saved) {
		t.Errorf("the new certificate's key is not in place (%v)", err)
	}
	if names := filesIn(t, cfg); len(names) != 2 || back.CertificateSerial() == a.CertificateSerial() {
		t.Errorf("the save was not finished: serial %s, files %q", back.CertificateSerial(), names)
	}
}

// A disk that takes no more files stops a renewal before the control plane has signed
// anything, and the identity the agent has stays whole.
func TestARenewalThatCannotBeSavedIsNotRequested(t *testing.T) {
	cp, cfg := newOneSuccessor(t)
	a := started(t, cfg, cp, "token")
	if err := os.Mkdir(cfg.KeyPath+".next", 0o700); err != nil { // no file can take this name
		t.Fatal(err)
	}
	if err := a.RenewOverChannel(t.Context(), cp); err == nil || len(cp.requests) != 0 {
		t.Fatalf("a renewal that cannot be saved: %v after %d requests, want an error and no request", err, len(cp.requests))
	}
	if err := os.Remove(cfg.KeyPath + ".next"); err != nil {
		t.Fatal(err)
	}
	if err := a.RenewOverChannel(t.Context(), cp); err != nil {
		t.Fatalf("renewal once the file can be saved: %v", err)
	}
	if again := started(t, cfg, cp, ""); again.CertificateSerial() != a.CertificateSerial() {
		t.Error("the renewed certificate was not saved")
	}
}
