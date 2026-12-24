// SPDX-License-Identifier: BUSL-1.1

//go:build linux || darwin

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/workloadapi"
	"trstctl.com/trstctl/internal/crypto"
)

// jwtBundleUpstream is a control plane whose JWT signing keys a test replaces.
type jwtBundleUpstream struct {
	jwks atomic.Pointer[[]byte]
}

func (*jwtBundleUpstream) FetchWorkloadSVID(context.Context, []byte, []string, []string) (*workloadapi.SVIDSet, error) {
	return nil, nil
}

func (u *jwtBundleUpstream) FetchJWTBundle(context.Context) (string, []byte, error) {
	return "served.test", *u.jwks.Load(), nil
}

func (u *jwtBundleUpstream) rotateTo(t *testing.T, kid string) {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	jwk, err := crypto.PublicJWK(key.Public(), kid)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(crypto.JWKS{Keys: []crypto.JWK{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	u.jwks.Store(&raw)
}

// A JWT source of the stock go-spiffe client, which is what spiffe-helper and every service that
// validates JWT-SVIDs open, works against the socket of a host agent, and a key that the control
// plane rotates in appears in its stream.
func TestAStockGoSpiffeJWTSourceFollowsRotationOnTheHostSocket(t *testing.T) {
	up := &jwtBundleUpstream{}
	up.rotateTo(t, "key-one")

	socketDir, err := os.MkdirTemp("", "trstctl-jwtb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "w.sock")
	srv := workloadapi.New(up, nil).WithJWTBundleRefresh(100 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, socket) }()
	t.Cleanup(func() { cancel(); <-done })
	waitForSocket(t, socket, 5*time.Second)

	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not on PATH; cannot build the stock go-spiffe client")
	}
	runCtx, stop := context.WithTimeout(context.Background(), 90*time.Second)
	defer stop()
	cmd := exec.CommandContext(runCtx, goBin, "run", ".", "unix://"+socket, "jwt-source") // #nosec G204 -- test executes a fixed local fixture (CWE-78)
	cmd.Dir = filepath.Join("testdata", "gospiffe-client")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	lines := bufio.NewScanner(stdout)
	next := func() []string {
		t.Helper()
		if !lines.Scan() {
			t.Fatalf("the stock JWT source ended before it saw the key set: %v", lines.Err())
		}
		var got struct {
			KeyIDs []string `json:"key_ids"`
		}
		if err := json.Unmarshal(lines.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got.KeyIDs
	}
	if first := next(); !slices.Equal(first, []string{"key-one"}) {
		t.Fatalf("the JWT source saw keys %v, want key-one", first)
	}
	up.rotateTo(t, "key-two")
	if second := next(); !slices.Equal(second, []string{"key-two"}) {
		t.Fatalf("after the rotation the JWT source saw keys %v, want key-two", second)
	}
}
