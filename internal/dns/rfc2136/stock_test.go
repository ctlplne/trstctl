// SPDX-License-Identifier: BUSL-1.1

package rfc2136_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/dns/rfc2136"
	"trstctl.com/trstctl/internal/netsec"
)

// The stock BIND 9.18 server as Ubuntu packages it.
const stockBINDImage = "ubuntu/bind9@sha256:61b68ccc970526a82e827718c6961832c585ab5f00b56eea05a4829a5b238bf0"

func docker(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return exec.CommandContext(ctx, "docker", args...).CombinedOutput() // #nosec G204 -- fixed Docker test-harness operations bounded by a context deadline (CWE-78)
}

// The secret exactly as tsig-keygen prints it updates a stock BIND.
func TestStockBINDAcceptsTheKeyThatTSIGKeygenPrints(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the stock BIND container")
	}
	if _, err := docker(t, "version", "--format", "{{.Server.Version}}"); err != nil {
		t.Skipf("docker is required to run the stock BIND: %v", err)
	}
	said, err := docker(t, "run", "--rm", "--entrypoint", "tsig-keygen", stockBINDImage, "-a", "hmac-sha256", "update-key")
	if err != nil {
		t.Fatalf("tsig-keygen: %v %s", err, said)
	}
	// Where the image is new, Docker says first that it fetches it.
	key := regexp.MustCompile(`(?s)key "update-key" \{.*\};`).Find(said)
	match := regexp.MustCompile(`secret "([^"]+)"`).FindSubmatch(key)
	if match == nil {
		t.Fatalf("tsig-keygen printed no key: %s", said)
	}
	dir := t.TempDir()
	files := map[string]string{
		"named.conf": string(key) + `
options { directory "/var/cache/bind"; listen-on { any; }; recursion no; dnssec-validation no; };
zone "stock.test" { type primary; file "/var/cache/bind/stock.test.db"; allow-update { key "update-key"; }; };
`,
		"stock.test.db": "$TTL 60\n@ IN SOA ns.stock.test. root.stock.test. 1 60 60 600 60\n@ IN NS ns.stock.test.\nns IN A 127.0.0.1\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil { // #nosec G306 -- a throwaway lab zone the container's own user reads
			t.Fatal(err)
		}
	}
	// The copied folder keeps the rights of the test's own, which the account of BIND cannot enter.
	out, err := docker(t, "create", "--publish", "127.0.0.1::53/udp", "--entrypoint", "/bin/sh", stockBINDImage, "-c",
		"cp /lab/* /var/cache/bind/ && chown -R bind /var/cache/bind && exec named -g -u bind -c /var/cache/bind/named.conf")
	if err != nil {
		t.Fatalf("create BIND: %v %s", err, out)
	}
	lines := strings.Fields(string(out))
	id := lines[len(lines)-1]
	t.Cleanup(func() { _, _ = docker(t, "rm", "--force", id) })
	if out, err := docker(t, "cp", dir+"/.", id+":/lab"); err != nil {
		t.Fatalf("copy BIND files: %v %s", err, out)
	}
	if out, err := docker(t, "start", id); err != nil {
		t.Fatalf("start BIND: %v %s", err, out)
	}
	port, err := docker(t, "port", id, "53/udp")
	if err != nil {
		logs, _ := docker(t, "logs", id)
		t.Fatalf("BIND port: %v %s\n%s", err, port, logs)
	}
	server := strings.TrimSpace(strings.SplitN(string(port), "\n", 2)[0])
	loopback := rfc2136.WithEgressPolicy(netsec.SafeClientOptions{AllowPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	provider := rfc2136.New(server, "stock.test", rfc2136.Credentials{KeyName: "update-key", Secret: match[1]}, loopback)
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "udp", server)
	}}
	query := func() string {
		values, err := resolver.LookupTXT(context.Background(), "_acme-challenge.stock.test.")
		var missing *net.DNSError
		if err != nil && (!errors.As(err, &missing) || !missing.IsNotFound) {
			t.Fatalf("query: %v", err)
		}
		return strings.Join(values, ",")
	}
	deadline := time.Now().Add(time.Minute)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = provider.PresentTXT(ctx, "_acme-challenge.stock.test", "stock-value")
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			logs, _ := docker(t, "logs", id)
			t.Fatalf("BIND refused the update: %v\n%s", err, logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if got := query(); got != "stock-value" {
		t.Fatalf("TXT after present = %q", got)
	}
	if err := provider.CleanupTXT(context.Background(), "_acme-challenge.stock.test", "stock-value"); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if got := query(); got != "" {
		t.Fatalf("TXT after cleanup = %q", got)
	}
	wrong := rfc2136.New(server, "stock.test", rfc2136.Credentials{KeyName: "update-key", Secret: []byte("d3JvbmcgLSBub3QgdGhlIGtleQ==")}, loopback)
	err = wrong.PresentTXT(context.Background(), "_acme-challenge.stock.test", "x")
	if err == nil || !strings.Contains(err.Error(), "read as base64") {
		t.Fatalf("a refused signature does not say how the secret was read: %v", err)
	}
}
