// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestOnlyAnOffboardedAnswerStopsTheAgent(t *testing.T) {
	offboarded := status.Error(codes.PermissionDenied, "agent has been offboarded")
	if !offboardedAnswer(fmt.Errorf("heartbeat: %w", offboarded)) {
		t.Fatal("an offboarded answer is not recognized")
	}
	for _, other := range []error{nil, errors.New("offboarded"), status.Error(codes.Unavailable, "offboarded"),
		status.Error(codes.PermissionDenied, "agent certificate has been revoked")} {
		if offboardedAnswer(other) {
			t.Fatalf("%v must not stop the agent", other)
		}
	}
}

// An offboarded agent asks nothing after a restart, says once what to do, and
// registers again when a new token is saved, without a reinstallation.
func TestAnOffboardedAgentWaitsUntilItGetsANewToken(t *testing.T) {
	dir := t.TempDir()
	o := agentOptions{keyPath: filepath.Join(dir, "agent.key"), certPath: filepath.Join(dir, "agent.crt"),
		tokenFile: filepath.Join(dir, "token"), commonName: "db1"}
	old := time.Now().Add(-time.Hour)
	for _, path := range []string{o.keyPath, o.certPath, o.tokenFile} {
		if err := os.WriteFile(path, []byte("first registration"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if waitsAsOffboarded(o) {
		t.Fatal("an enrolled agent waits")
	}
	if err := setAsideOffboarded(o); err != nil {
		t.Fatal(err)
	}
	if agentIdentityFilesExist(o) || !waitsAsOffboarded(o) {
		t.Fatal("after offboarding, with the used token, the agent must wait")
	}

	var said bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitOffboarded(ctx, &said, o); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"was offboarded", "new name", o.tokenFile, "restart"} {
		if !strings.Contains(said.String(), want) {
			t.Fatalf("the message lacks %q: %s", want, said.String())
		}
	}

	if err := os.WriteFile(o.tokenFile, []byte("new token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if waitsAsOffboarded(o) {
		t.Fatal("a new token must let the agent register again")
	}
}
