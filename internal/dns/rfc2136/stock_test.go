// SPDX-License-Identifier: BUSL-1.1

package rfc2136

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/netsec"
)

// The stock BIND 9.18 server as Ubuntu packages it.
const stockBINDImage = "ubuntu/bind9@sha256:61b68ccc970526a82e827718c6961832c585ab5f00b56eea05a4829a5b238bf0"

func docker(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// Keep image pull diagnostics out of IDs and key data. Never log stdout
	// or stderr on error because a failed command can emit part of the key.
	return exec.CommandContext(ctx, "docker", args...).Output() // #nosec G204 -- fixed Docker test-harness operations bounded by a context deadline (CWE-78)
}

// Generate the ephemeral key only inside this container's private tmpfs.
// Only public configuration is passed to the shell. Neither the host file
// system nor the Docker image layer receives a key file.
const stockBINDSetup = `
umask 077
tsig-keygen -a hmac-sha256 update-key > /lab/update.key
cat > /lab/named.conf <<'CONFIG'
include "/lab/update.key";
options { directory "/lab"; listen-on { any; }; recursion no; dnssec-validation no; };
zone "stock.test" { type primary; file "/lab/stock.test.db"; allow-update { key "update-key"; }; };
CONFIG
cat > /lab/stock.test.db <<'ZONE'
$TTL 60
@ IN SOA ns.stock.test. root.stock.test. 1 60 60 600 60
@ IN NS ns.stock.test.
ns IN A 127.0.0.1
ZONE
chown -R bind /lab
exec named -g -u bind -c /lab/named.conf
`

func createStockBIND(run func(...string) ([]byte, error)) (string, func() error, error) {
	out, err := run("create", "--publish", "127.0.0.1::53/udp", "--tmpfs", "/lab:rw,noexec,nosuid,nodev,mode=0700,size=4m",
		"--entrypoint", "/bin/sh", stockBINDImage, "-eu", "-c", stockBINDSetup)
	if err != nil {
		return "", nil, fmt.Errorf("create BIND: %w", err)
	}
	id := string(bytes.TrimSpace(out))
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(id) {
		return "", nil, errors.New("BIND creation did not return a single full container ID")
	}
	remove := func() error {
		if _, err := run("rm", "--force", "--volumes", id); err != nil {
			return fmt.Errorf("remove BIND %s: %w", id, err)
		}
		left, err := run("ps", "--all", "--quiet", "--no-trunc", "--filter", "id="+id)
		if err != nil {
			return fmt.Errorf("verify removal of BIND %s: %w", id, err)
		}
		if len(bytes.TrimSpace(left)) != 0 {
			return fmt.Errorf("BIND %s remains after removal", id)
		}
		return nil
	}
	return id, remove, nil
}

// The secret exactly as tsig-keygen prints it updates a stock BIND.
func TestStockBINDAcceptsTheKeyThatTSIGKeygenPrints(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the stock BIND container")
	}
	if _, err := docker(t, "version", "--format", "{{.Server.Version}}"); err != nil {
		t.Skipf("docker is required to run the stock BIND: %v", err)
	}
	id, remove, err := createStockBIND(func(args ...string) ([]byte, error) { return docker(t, args...) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remove(); err != nil {
			t.Error(err)
			return
		}
		t.Logf("BIND container %s absent from the full container list after cleanup", id)
	})
	if _, err := docker(t, "start", id); err != nil {
		t.Fatalf("start BIND %s: %v", id, err)
	}
	port, err := docker(t, "port", id, "53/udp")
	if err != nil {
		t.Fatalf("BIND port: %v", err)
	}
	endpoint, err := netip.ParseAddrPort(string(bytes.TrimSpace(port)))
	if err != nil || endpoint.Addr() != netip.MustParseAddr("127.0.0.1") || endpoint.Port() == 0 {
		t.Fatal("BIND must have exactly one published IPv4 loopback endpoint")
	}
	server := endpoint.String()
	loopback := WithEgressPolicy(netsec.SafeClientOptions{AllowPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "udp", server)
	}}
	const name = "_acme-challenge.stock.test"
	check := func(want ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		values, err := resolver.LookupTXT(ctx, name+".")
		var missing *net.DNSError
		if err != nil && (!errors.As(err, &missing) || !missing.IsNotFound) {
			t.Fatalf("query: %v", err)
		}
		slices.Sort(values)
		if !slices.Equal(values, want) {
			t.Fatalf("BIND returned TXT %q, want %q", values, want)
		}
		t.Logf("authoritative readback of %s TXT = %q", name, values)
	}
	// A published UDP port alone does not mean the zone is loaded.
	deadline := time.Now().Add(time.Minute)
	for {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		ips, err := resolver.LookupNetIP(ctx, "ip4", "ns.stock.test.")
		cancel()
		if err == nil && len(ips) == 1 && ips[0].Unmap() == endpoint.Addr() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("BIND did not load stock.test: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	version, err := docker(t, "exec", id, "named", "-v")
	if err != nil {
		t.Fatalf("BIND version: %v", err)
	}
	t.Logf("%s in %s", bytes.TrimSpace(version), stockBINDImage)
	check()
	provider := func() *Provider {
		// Verify the modes before reading the generated key. Keep it in
		// bytes and erase both the receipt and the provider's decoded copy.
		raw, err := docker(t, "exec", id, "/bin/sh", "-ec", `test "$(stat -c %a /lab)" = 700 && test "$(stat -c %a /lab/update.key)" = 600 && cat /lab/update.key`)
		defer secret.Wipe(raw)
		if err != nil {
			t.Fatalf("read private BIND key: %v", err)
		}
		match := regexp.MustCompile(`secret\s+"([^"]+)";`).FindSubmatch(raw)
		if match == nil {
			t.Fatal("tsig-keygen did not produce a secret")
		}
		t.Log("verified private BIND directory mode 0700 and TSIG file mode 0600")
		return New(server, "stock.test", Credentials{KeyName: "update-key", Secret: match[1]}, loopback)
	}()
	defer secret.Wipe(provider.creds.Secret)
	if err := provider.PresentTXT(t.Context(), name, "stock-value"); err != nil {
		t.Fatalf("BIND refused the update: %v", err)
	}
	check("stock-value")
	// A repeated add must not create a duplicate. A repeated deletion
	// must preserve the second proof at the same owner name.
	for _, value := range []string{"second-value", "stock-value"} {
		if err := provider.PresentTXT(t.Context(), name, value); err != nil {
			t.Fatalf("present %s: %v", value, err)
		}
		check("second-value", "stock-value")
	}
	for range 2 {
		if err := provider.CleanupTXT(t.Context(), name, "stock-value"); err != nil {
			t.Fatalf("cleanup: %v", err)
		}
		check("second-value")
	}
	if err := provider.CleanupTXT(t.Context(), name, "second-value"); err != nil {
		t.Fatalf("second cleanup: %v", err)
	}
	check()
	wrong := New(server, "stock.test", Credentials{KeyName: "update-key", Secret: []byte("d3JvbmcgLSBub3QgdGhlIGtleQ==")}, loopback)
	defer secret.Wipe(wrong.creds.Secret)
	err = wrong.PresentTXT(t.Context(), name, "x")
	var refusal *RcodeError
	if !errors.As(err, &refusal) || refusal.Code != 9 || !strings.Contains(err.Error(), "read as base64") {
		t.Fatalf("expected NOTAUTH and the key format for the wrong secret: %v", err)
	}
	t.Log("BIND refused the wrong key with NOTAUTH")
	check()
}

// Only a successful create with a single full ID grants this test ownership.
// A failed removal or an unavailable inventory must also fail the trial.
func TestStockBINDResourceOwnership(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	failed := errors.New("Docker error")
	for _, tc := range []struct {
		output string
		err    error
	}{
		{id, failed}, {"", nil}, {"lab-name", nil}, {id[:12], nil},
		{strings.Repeat("z", 64), nil}, {id + "\n" + id, nil}, {"warning " + id, nil},
	} {
		calls := 0
		got, remove, err := createStockBIND(func(...string) ([]byte, error) {
			calls++
			return []byte(tc.output), tc.err
		})
		if err == nil || got != "" || remove != nil || calls != 1 {
			t.Errorf("accepted ambiguous receipt %q", tc.output)
		}
	}
	for _, tc := range []struct {
		name               string
		removeErr, listErr error
		remaining          string
		ok                 bool
	}{
		{"verified absent", nil, nil, "", true},
		{"remove refused", failed, nil, "", false},
		{"lookup failed", nil, failed, "", false},
		{"still present", nil, nil, id, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			got, remove, err := createStockBIND(func(args ...string) ([]byte, error) {
				calls = append(calls, args[0])
				switch args[0] {
				case "create":
					return []byte(id + "\n"), nil
				case "rm":
					if !slices.Equal(args, []string{"rm", "--force", "--volumes", id}) {
						t.Fatalf("remove %q", args)
					}
					return []byte(id), tc.removeErr
				case "ps":
					if !slices.Equal(args, []string{"ps", "--all", "--quiet", "--no-trunc", "--filter", "id=" + id}) {
						t.Fatalf("inventory %q", args)
					}
					return []byte(tc.remaining), tc.listErr
				default:
					t.Fatalf("unexpected command %q", args[0])
					return nil, failed
				}
			})
			if err != nil || got != id || remove == nil {
				t.Fatalf("create %q: %v", got, err)
			}
			if err := remove(); (err == nil) != tc.ok {
				t.Errorf("cleanup: %v, want success = %v", err, tc.ok)
			}
			want := []string{"create", "rm", "ps"}
			if tc.removeErr != nil {
				want = want[:2]
			}
			if !slices.Equal(calls, want) {
				t.Errorf("commands = %q, want %q", calls, want)
			}
		})
	}
}
