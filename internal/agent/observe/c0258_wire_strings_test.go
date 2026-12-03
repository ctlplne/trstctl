// SPDX-License-Identifier: BUSL-1.1

package observe

import (
	"strings"
	"testing"
	"time"
)

// C0258: strings read off the wire are the network party's. A NUL or an
// oversize host name, a control byte in a banner and an unprintable or long
// algorithm name are not kept, so one handshake cannot make the control plane
// refuse the whole report.
func TestC0258WireStringsAreValidatedBeforeTheyAreKept(t *testing.T) {
	for _, sni := range []string{"bad\x00name.example.test", strings.Repeat("a", 254), "sp ace.example.test", "a..b", "caf\xc3\xa9.example.test"} {
		obs, _, ok := ParseSession(clientHello(sni, 0x0017), serverHello13(0x1301, 0x0017, nil))
		if !ok || obs.ServerName != "" {
			t.Fatalf("host name %q was kept as %q (ok=%v)", sni, obs.ServerName, ok)
		}
	}
	if obs, _, _ := ParseSession(clientHello("ok-host_1.example.test", 0x0017), serverHello13(0x1301, 0x0017, nil)); obs.ServerName != "ok-host_1.example.test" {
		t.Fatalf("a valid host name was dropped: %q", obs.ServerName)
	}
	long := strings.Repeat("k", 65)
	client := append([]byte("SSH-2.0-Evil\x00\x01\x1b[2J\r\n"), sshKexInitPacket(long+",curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com")...)
	server := append([]byte("SSH-2.0-Srv\x00\x07\r\n"), sshKexInitPacket(long+",curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com")...)
	obs, ok, _ := Parse(client, server)
	if !ok || obs.KexAlgorithm != "curve25519-sha256" || strings.ContainsAny(obs.SSHServer, "\x00\x07") {
		t.Fatalf("SSH observation = %+v ok=%v", obs, ok)
	}
}

// C0258: a report that failed marks its items changed again.
func TestC0258RequeueSendsFailedItemsWithTheNextReport(t *testing.T) {
	g := NewAggregate(8)
	g.Add(plaintextEvent(1, time.Unix(1_900_000_000, 0)))
	items, _ := g.Changed()
	if again, _ := g.Changed(); len(items) != 1 || len(again) != 0 {
		t.Fatalf("items %d then %d", len(items), len(again))
	}
	g.Requeue(items)
	if again, _ := g.Changed(); len(again) != 1 {
		t.Fatalf("a requeued item came back %d times, want 1", len(again))
	}
}
