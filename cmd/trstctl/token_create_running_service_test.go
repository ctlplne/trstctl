// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"net"
	"os"
	"strings"
	"testing"
)

// Roadmap (19): beside a running embedded service whose host socket this
// configuration cannot see (another working directory or configuration),
// token create used to open the bundled datastore directly, starting a new,
// separate installation whose token the running service never accepts. It now
// refuses and says how to reach the running installation, creating nothing.
func TestTokenCreateRefusesBesideARunningServiceItCannotReach(t *testing.T) {
	t.Chdir(t.TempDir())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	env := func(name string) string {
		if name == "TRSTCTL_SERVER_ADDR" {
			return listener.Addr().String()
		}
		return ""
	}
	var out, notes bytes.Buffer
	err = runToken(t.Context(), []string{"create", "--tenant", "11111111-1111-4111-8111-111111111111"}, env, &out, &notes)
	if err == nil || !strings.Contains(err.Error(), "is answering on "+listener.Addr().String()) ||
		!strings.Contains(err.Error(), "working directory, configuration and operating-system account") {
		t.Fatalf("token create beside a running service = %v", err)
	}
	if out.Len() != 0 {
		t.Fatal("a refused token create printed a token")
	}
	if _, err := os.Stat("data/postgres"); !os.IsNotExist(err) {
		t.Fatal("the refusal started a new local installation")
	}
}

// A token for an explicit organization says, on standard error only, that its
// people sign in through an identity provider and where that is explained.
func TestTokenCreatePointsOtherOrganizationsToAnIdentityProvider(t *testing.T) {
	var out, notes bytes.Buffer
	if err := printCreatedToken(&out, &notes, "22222222-2222-4222-8222-222222222222", "payments", false, []byte("trst_x")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(notes.String(), "identity provider") || !strings.Contains(notes.String(), "docs/journeys/onboard-a-team.md") {
		t.Fatalf("notes = %q; want the identity provider and the page", notes.String())
	}
	if out.String() != "trst_x\n" {
		t.Fatalf("stdout = %q; want the bare token", out.String())
	}
	out.Reset()
	notes.Reset()
	if err := printCreatedToken(&out, &notes, "11111111-1111-4111-8111-111111111111", "admin", true, []byte("trst_y")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(notes.String(), "identity provider") {
		t.Fatalf("the claimed organization's token mentioned an identity provider: %q", notes.String())
	}
}
