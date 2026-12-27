// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/mtls"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/store"
)

// A primary and a secondary name server whose copy lags, a caching resolver, a
// DNS server with an internal view of the same zone, and Pebble, which looks at
// the secondary as a public CA looks at whatever server it reaches.
type propagationLab struct {
	primary, secondary, cache, internal string // host addresses
	directory, rootCA                   string
	ports                               map[netip.Addr]string
	pebble                              string       // the container
	lag                                 atomic.Int64 // corp.test and val.test
	slowLag                             atomic.Int64 // slow.test
}

const (
	labPrimaryIP, labSecondaryIP = "10.231.53.11", "10.231.53.12"
	labCacheIP, labInternalIP    = "10.231.53.13", "10.231.53.14"
)

func (l *propagationLab) address(ip netip.Addr) string { return l.ports[ip] }

func startPropagationLab(t *testing.T) *propagationLab {
	t.Helper()
	if testing.Short() {
		t.Skip("starts the stock BIND and Pebble containers")
	}
	if _, err := stockDocker(t, "version", "--format", "{{.Server.Version}}"); err != nil {
		t.Skipf("docker is required to run BIND and Pebble: %v", err)
	}
	prefix := fmt.Sprintf("dnsw-%d-", os.Getpid())
	network := prefix + "net"
	mustStockDocker(t, "network", "create", "--subnet", "10.231.53.0/24", network)
	var containers []string
	t.Cleanup(func() {
		for _, name := range containers {
			_, _ = stockDocker(t, "rm", "--force", "--volumes", name)
		}
		_, _ = stockDocker(t, "network", "rm", network)
	})
	zone := func(name string, servers []string, extra string) string {
		records := fmt.Sprintf("$TTL 1\n@ IN SOA ns1.%[1]s. root.%[1]s. 1 3600 600 86400 900\n", name)
		for i, ip := range servers {
			records += fmt.Sprintf("@ IN NS ns%[1]d.%[3]s.\nns%[1]d IN A %[2]s\n", i+1, ip, name)
		}
		return records + extra
	}
	public := []string{labPrimaryIP, labSecondaryIP}
	const delegated = "_acme-challenge.del IN CNAME del.val.test.\n"
	options := `key "update-key" { algorithm hmac-sha256; secret "` + stockTSIGSecret + `"; };
options { directory "/var/cache/bind"; listen-on { any; }; recursion yes; allow-recursion { any; }; allow-query-cache { any; }; dnssec-validation no; };
`
	primaryZone := func(name string) string {
		return `zone "` + name + `" { type primary; file "/var/cache/bind/` + name + `.db"; allow-update { key "update-key"; }; allow-transfer { any; }; notify no; };
`
	}
	secondaryZone := func(name string) string {
		return `zone "` + name + `" { type secondary; primaries { ` + labPrimaryIP + `; }; file "/var/cache/bind/` + name + `.db"; allow-notify { any; }; };
`
	}
	staticZone := func(name string) string {
		return `zone "` + name + `" { type primary; file "/var/cache/bind/` + name + `.db"; };
`
	}
	start := func(name, ip string, files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		for file, body := range files {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o644); err != nil { // #nosec G306 -- a throwaway lab zone the container's own user reads
				t.Fatal(err)
			}
		}
		port := fmt.Sprintf("127.0.0.1:%d", freeLabPort(t, 61200))
		container := prefix + name
		containers = append(containers, container)
		mustStockDocker(t, "create", "--name", container, "--network", network, "--ip", ip,
			"--publish", port+":53/udp", "--publish", port+":53/tcp", "--entrypoint", "/bin/sh", stockValidationBIND, "-c",
			"cp /lab/*.db /var/cache/bind/ 2>/dev/null; chown -R bind /var/cache/bind && exec named -g -u bind -c /lab/named.conf")
		mustStockDocker(t, "cp", dir+"/.", container+":/lab")
		mustStockDocker(t, "start", container)
		return port
	}
	lab := &propagationLab{}
	lab.primary = start("primary", labPrimaryIP, map[string]string{
		"named.conf":   options + primaryZone("corp.test") + primaryZone("val.test") + primaryZone("slow.test") + staticZone("test"),
		"slow.test.db": zone("slow.test", public, ""),
		"corp.test.db": zone("corp.test", public, delegated),
		"val.test.db":  zone("val.test", public, ""),
		"test.db":      zone("test", public, ""),
	})
	lab.secondary = start("secondary", labSecondaryIP, map[string]string{
		"named.conf": options + secondaryZone("corp.test") + secondaryZone("val.test") + secondaryZone("slow.test") + staticZone("test"),
		"test.db":    zone("test", public, ""),
	})
	lab.cache = start("cache", labCacheIP, map[string]string{
		"named.conf": `options { directory "/var/cache/bind"; listen-on { any; }; recursion yes; allow-recursion { any; }; allow-query-cache { any; };
  dnssec-validation no; forward only; forwarders { ` + labPrimaryIP + `; }; };
`,
	})
	lab.internal = start("internal", labInternalIP, map[string]string{
		"named.conf":   options + staticZone("corp.test") + staticZone("test"),
		"corp.test.db": zone("corp.test", []string{labInternalIP}, ""),
		"test.db":      zone("test", []string{labInternalIP}, ""),
	})
	lab.ports = map[netip.Addr]string{
		netip.MustParseAddr(labPrimaryIP): lab.primary, netip.MustParseAddr(labSecondaryIP): lab.secondary,
		netip.MustParseAddr(labInternalIP): lab.internal,
	}
	caPort := freeLabPort(t, 61300)
	pebble := prefix + "pebble"
	lab.pebble = pebble
	containers = append(containers, pebble)
	mustStockDocker(t, "run", "--detach", "--name", pebble, "--network", network, "--publish", fmt.Sprintf("127.0.0.1:%d:14000", caPort),
		"--env", "PEBBLE_VA_NOSLEEP=1", "--env", "PEBBLE_WFE_NONCEREJECT=0", "--env", "PEBBLE_AUTHZREUSE=0", stockValidationPebble,
		"-config", "test/config/pebble-config.json", "-dnsserver", labSecondaryIP+":53")
	lab.directory = fmt.Sprintf("https://127.0.0.1:%d/dir", caPort)
	lab.rootCA = filepath.Join(t.TempDir(), "pebble.minica.pem")
	mustStockDocker(t, "cp", pebble+":/test/certs/pebble.minica.pem", lab.rootCA)
	lab.waitUntilReady(t)
	lab.copyWithLag(t)
	return lab
}

func labSerial(server, zone string) (uint32, bool) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(zone), dns.TypeSOA)
	resp, _, err := (&dns.Client{Timeout: time.Second}).Exchange(msg, server)
	if err != nil || len(resp.Answer) == 0 {
		return 0, false
	}
	soa, ok := resp.Answer[0].(*dns.SOA)
	if !ok {
		return 0, false
	}
	return soa.Serial, true
}

func (l *propagationLab) waitUntilReady(t *testing.T) {
	t.Helper()
	caPEM, err := os.ReadFile(l.rootCA) // #nosec G304 -- Pebble's own test root, copied from its image (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := mtls.HTTPTransport(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		_, primary := labSerial(l.primary, "corp.test")
		_, secondary := labSerial(l.secondary, "val.test")
		_, cache := labSerial(l.cache, "corp.test")
		_, internal := labSerial(l.internal, "corp.test")
		resp, caErr := client.Get(l.directory)
		if caErr == nil {
			_ = resp.Body.Close()
		}
		if primary && secondary && cache && internal && caErr == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the lab did not start: primary %v, secondary %v, cache %v, internal %v, Pebble %v", primary, secondary, cache, internal, caErr)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// copyWithLag tells the secondary of a change only after the lag has passed.
func (l *propagationLab) copyWithLag(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(func() { cancel(); wg.Wait() })
	go func() {
		defer wg.Done()
		last := map[string]uint32{}
		due := map[string][]time.Time{}
		for ctx.Err() == nil {
			for _, zone := range []string{"corp.test", "val.test", "slow.test"} {
				if serial, ok := labSerial(l.primary, zone); ok && serial != last[zone] {
					last[zone] = serial
					lag := &l.lag
					if zone == "slow.test" {
						lag = &l.slowLag
					}
					due[zone] = append(due[zone], time.Now().Add(time.Duration(lag.Load())))
				}
				if len(due[zone]) > 0 && !time.Now().Before(due[zone][0]) {
					due[zone] = due[zone][1:]
					notify := new(dns.Msg)
					notify.SetNotify(dns.Fqdn(zone))
					if conn, err := net.Dial("udp", l.secondary); err == nil {
						_ = (&dns.Conn{Conn: conn}).WriteMsg(notify)
						_ = conn.Close()
					}
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
}

// An order at a stock ACME CA that looks at a lagging secondary: with the
// name servers asked directly, with those questions blocked, with a delegated
// name, and from inside a network whose DNS never shows the record.
func TestServedOrdersWaitUntilTheCACanSeeTheRecordWithStockBINDAndPebble(t *testing.T) {
	lab := startPropagationLab(t)
	custodyDir := t.TempDir()
	accountKEK, err := kek.LoadOrCreate(filepath.Join(custodyDir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(accountKEK.Destroy)
	accountSigner, _ := startServedHarnessSigner(t, custodyDir, accountKEK)
	upstreamDV := &upstreamDVHolder{}
	authority := func(id, tenantID string) config.ExternalCAConfig {
		return config.ExternalCAConfig{ID: id, Type: "letsencrypt", Name: "Pebble " + id, TenantID: tenantID, DirectoryURL: lab.directory,
			UpstreamDNS01: true, CAAIssuerDomain: "pebble.letsencrypt.org",
			Network: config.ExternalCANetworkConfig{AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}, RootCAFile: lab.rootCA}}
	}
	const otherTenant = "22222222-2222-2222-2222-222222222222"
	upstreams, err := externalCAsFromConfig(context.Background(), []config.ExternalCAConfig{
		authority("pebble", servedTestTenant), authority("pebble-b", otherTenant)}, accountSigner, nil, nil, upstreamDV)
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t,
		config.Protocols{ACMEValidation: config.ACMEValidation{Resolver: lab.primary}},
		withSecretsEnabled(t, nil), func(d *Deps) {
			d.ExternalCAs, d.UpstreamDV = upstreams, upstreamDV
			d.ACMEDNS01PrivateEgressCIDRs = []string{"127.0.0.1/32"}
			d.Bulkhead = bulkhead.NewSet(config.Default().Bulkheads.Configs()...) // the binary's pools
		})
	registerServedTenantID(t, h, otherTenant, "Another organization")
	startServedExternalCADispatcher(t, h)
	scopes := []string{"issuers:read", "issuers:write", "secrets:read", "secrets:write", "certs:issue", "certs:read", "egress:private"}
	token := seedScopedToken(t, h.store, h.tenant, scopes...)
	otherToken := seedScopedToken(t, h.store, otherTenant, scopes...)
	for _, bearer := range []string{token, otherToken} {
		if code, out := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", bearer, "tsig", map[string]any{"name": "tsig", "value": stockTSIGSecret}); code != http.StatusCreated {
			t.Fatalf("store the TSIG key: %d %s", code, out)
		}
	}
	providerFor := func(bearer, name, zone, updateZone, delegation string, budget int) string {
		t.Helper()
		settings := map[string]any{"server": lab.primary, "zone": updateZone, "tsig_key_name": "update-key"}
		if budget > 0 {
			settings["propagation_timeout_seconds"] = budget
		}
		body := map[string]any{"name": name, "provider": "rfc2136", "zone": zone, "allowed_methods": []string{"dns-01"},
			"config": settings, "credential_refs": map[string]any{"tsig_secret_ref": "secret://tsig"}, // #nosec G101 -- secret reference, no credential value (CWE-798)
			"allow_upstream_dv": true, "allow_private_endpoint": true, "private_egress_cidrs": []string{"127.0.0.1/32"}}
		if delegation != "" {
			body["delegation_target"] = delegation
		}
		if code, out := secretsReqKey(t, h, http.MethodPost, "/api/v1/acme/dns-01/provider-configs", bearer, "provider-"+name, body); code != http.StatusCreated {
			t.Fatalf("provider %s: %d %s", name, code, out)
		} else {
			var created struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(out, &created); err != nil {
				t.Fatal(err)
			}
			return created.ID
		}
		return ""
	}
	provider := func(name, zone, updateZone, delegation string, budget int) string {
		return providerFor(token, name, zone, updateZone, delegation, budget)
	}
	corp := provider("corp", "corp.test", "corp.test", "", 0)
	provider("slow", "slow.test", "slow.test", "", 0)
	providerFor(otherToken, "corp", "corp.test", "corp.test", "", 0)
	provider("del", "del.corp.test", "val.test", "del.val.test", 0)
	provider("inside", "in.corp.test", "corp.test", "", 30)

	// The same request is repeated until the certificate is there, as a person
	// or a renewal does.
	order := func(t *testing.T, name string, within time.Duration) time.Duration {
		t.Helper()
		csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: externalCACSR(t, name)})
		started := time.Now()
		var last []byte
		for time.Since(started) < within {
			code, out := secretsReqKey(t, h, http.MethodPost, "/api/v1/external-cas/pebble/issue", token, "order-"+name,
				map[string]any{"csr_pem": string(csr), "dns_names": []string{name}})
			var issued externalCAIssueResponse
			if code == http.StatusCreated && json.Unmarshal(out, &issued) == nil && strings.Contains(issued.CertificatePEM, "BEGIN CERTIFICATE") {
				took := time.Since(started)
				t.Logf("%s: issued after %s", name, took.Round(time.Second))
				return took
			}
			last = out
			time.Sleep(time.Second)
		}
		t.Fatalf("%s: no certificate within %s: %s", name, within, last)
		return 0
	}

	// Orders as renewals make them: queued, and followed by nobody's request.
	queue := func(t *testing.T, tenantID, authorityID string, names ...string) {
		t.Helper()
		var wg sync.WaitGroup
		for _, name := range names {
			csr := externalCACSR(t, name)
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_, _ = h.srv.externalCAs.IssueExternalCA(ctx, tenantID, authorityID, "queued-"+name, "queued-"+name,
					api.ExternalCAIssueRequest{CSRDER: csr, DNSNames: []string{name}, KeyOrigin: "requester"})
			}()
		}
		wg.Wait()
	}
	issued := func(t *testing.T, like string) int {
		t.Helper()
		var n int
		if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE destination = 'external-ca.issue'
			AND status = 'delivered' AND convert_from(payload, 'UTF8') LIKE $1`, like).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	awaitIssued := func(t *testing.T, like string, want int, within time.Duration) time.Duration {
		t.Helper()
		started := time.Now()
		for issued(t, like) < want {
			if time.Since(started) > within {
				t.Fatalf("%d of %d orders %s after %s", issued(t, like), want, like, within)
			}
			time.Sleep(time.Second)
		}
		return time.Since(started)
	}

	lagging := func(d time.Duration) {
		lab.lag.Store(int64(d))
	}
	t.Run("a lagging secondary", func(t *testing.T) {
		lagging(20 * time.Second)
		lookThrough(t, h, lab.primary, true, lab.address)
		if took := order(t, "www.corp.test", 90*time.Second); took < 15*time.Second {
			t.Fatalf("issued after %s, before the secondary could have the record", took)
		}
		// "Test provider" looks the same way and says where.
		code, out := secretsReqKey(t, h, http.MethodPost, "/api/v1/acme/dns-01/provider-configs/"+corp+"/qualification-runs", token,
			"qualify", map[string]any{"domain": "probe.corp.test"})
		if code != http.StatusCreated || !strings.Contains(string(out), `"propagation_status":"passed"`) ||
			!strings.Contains(string(out), "the name servers ns1.corp.test, ns2.corp.test of the zone corp.test") {
			t.Fatalf("test provider: %d %s", code, out)
		}
	})
	t.Run("twenty orders at one CA", func(t *testing.T) {
		lagging(20 * time.Second)
		lookThrough(t, h, lab.primary, true, lab.address)
		names := make([]string, 20)
		for i := range names {
			names[i] = fmt.Sprintf("n%02d.many.corp.test", i)
		}
		started := time.Now()
		queue(t, h.tenant, "pebble", names...)
		awaitIssued(t, "%.many.corp.test%", len(names), 110*time.Second)
		t.Logf("20 orders: all issued %s after the first was queued", time.Since(started).Round(time.Second))
	})
	t.Run("a zone that never shows holds up nobody else", func(t *testing.T) {
		lagging(2 * time.Second)
		lab.slowLag.Store(int64(time.Hour))
		lookThrough(t, h, lab.primary, true, lab.address)
		queue(t, h.tenant, "pebble", "a.slow.test", "b.slow.test", "c.slow.test", "d.slow.test", "e.slow.test", "f.slow.test")
		queue(t, h.tenant, "pebble", "own-1.apart.corp.test", "own-2.apart.corp.test")
		queue(t, otherTenant, "pebble-b", "other-1.apart.corp.test", "other-2.apart.corp.test")
		took := awaitIssued(t, "%.apart.corp.test%", 4, 45*time.Second)
		t.Logf("orders beside six that wait: issued after %s", took.Round(time.Second))
		if n := issued(t, "%.slow.test%"); n != 0 {
			t.Fatalf("%d orders of the zone that never shows were issued", n)
		}
		// The six wait without a database session, and the tenant still counts
		// them as work in progress rather than as unknown outcomes.
		deadline := time.Now().Add(20 * time.Second)
		for h.store.PoolStats()["lock"].Acquired != 0 {
			if time.Now().After(deadline) {
				t.Fatalf("%d fence sessions are held while orders only wait", h.store.PoolStats()["lock"].Acquired)
			}
			time.Sleep(200 * time.Millisecond)
		}
		err := h.store.RequireTenantAgentWorkQuiescent(t.Context(), h.tenant)
		if !errors.Is(err, store.ErrTenantServiceBusy) || errors.Is(err, store.ErrTenantOutcomeUncertain) {
			t.Fatalf("waiting orders read as %v, want work in progress", err)
		}
	})
	t.Run("a delegated name", func(t *testing.T) {
		lagging(20 * time.Second)
		lookThrough(t, h, lab.primary, true, lab.address)
		order(t, "del.corp.test", 90*time.Second)
	})
	t.Run("name servers that cannot be asked directly", func(t *testing.T) {
		lagging(20 * time.Second)
		lookThrough(t, h, lab.cache, false, func(netip.Addr) string { return "127.0.0.1:9" })
		if took := order(t, "blocked.corp.test", 150*time.Second); took < time.Minute {
			t.Fatalf("issued after %s; a caching resolver is asked only after a minute", took)
		}
	})
	t.Run("an internal view that never shows the record", func(t *testing.T) {
		lagging(0)
		lookThrough(t, h, lab.internal, false, lab.address)
		if took := order(t, "one.in.corp.test", 90*time.Second); took < 30*time.Second {
			t.Fatalf("issued after %s, before the provider's budget of 30 seconds", took)
		}
		if took := order(t, "two.in.corp.test", 60*time.Second); took < 14*time.Second || took > 27*time.Second {
			t.Fatalf("the second order took %s, want about 15 seconds", took)
		}
		var sentence string
		if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT detail FROM external_ca_order_notes
			WHERE tenant_id = $1 AND detail LIKE '%_acme-challenge.one.in.corp.test%'`, h.tenant).Scan(&sentence); err != nil ||
			!strings.Contains(sentence, "protocols.acme_validation.resolver") || !strings.Contains(sentence, "ns1.corp.test") {
			t.Fatalf("the order keeps %q (%v)", sentence, err)
		}
	})
	t.Run("a CA that looks and finds nothing", func(t *testing.T) {
		lagging(time.Hour) // the CA's server never gets the record
		lookThrough(t, h, lab.internal, false, lab.address)
		csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: externalCACSR(t, "four.in.corp.test")})
		deadline := time.Now().Add(90 * time.Second)
		for {
			_, out := secretsReqKey(t, h, http.MethodPost, "/api/v1/external-cas/pebble/issue", token, "order-four",
				map[string]any{"csr_pem": string(csr), "dns_names": []string{"four.in.corp.test"}})
			// The CA's own words, and what trstctl did not see.
			if strings.Contains(string(out), "The CA looked for the proof and did not accept it") && strings.Contains(string(out), "did not see it at") {
				break
			}
			if time.Now().After(deadline) || strings.Contains(string(out), "BEGIN CERTIFICATE") {
				t.Fatalf("the CA's refusal did not reach the person: %s", out)
			}
			time.Sleep(time.Second)
		}
		var wait float64
		if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT extract(epoch FROM next_attempt_at - now()) FROM outbox
			WHERE tenant_id = $1 AND destination = 'external-ca.issue' AND status = 'pending' AND last_error IS NOT NULL`,
			h.tenant).Scan(&wait); err != nil || wait < 8*60 {
			t.Fatalf("the next attempt waits %.0f seconds (%v), want about 10 minutes", wait, err)
		}
	})
	t.Run("an internal view with the operator's own resolver", func(t *testing.T) {
		lookThrough(t, h, lab.internal, true, lab.address)
		csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: externalCACSR(t, "three.in.corp.test")})
		deadline := time.Now().Add(90 * time.Second)
		for {
			_, out := secretsReqKey(t, h, http.MethodPost, "/api/v1/external-cas/pebble/issue", token, "order-three",
				map[string]any{"csr_pem": string(csr), "dns_names": []string{"three.in.corp.test"}})
			if strings.Contains(string(out), "The CA was not asked") {
				return
			}
			if time.Now().After(deadline) || strings.Contains(string(out), "BEGIN CERTIFICATE") {
				t.Fatalf("the reason did not reach the person: %s", out)
			}
			time.Sleep(time.Second)
		}
	})
}

// A worker that dies while an order waits for a lagging secondary: the next one
// completes it, and Pebble signs exactly one certificate.
func TestServedOrderSurvivesItsWorkerWithStockBINDAndPebble(t *testing.T) {
	lab := startPropagationLab(t)
	lab.lag.Store(int64(30 * time.Second))
	custodyDir := t.TempDir()
	accountKEK, err := kek.LoadOrCreate(filepath.Join(custodyDir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(accountKEK.Destroy)
	accountSigner, _ := startServedHarnessSigner(t, custodyDir, accountKEK)
	secrets := withSecretsEnabled(t, nil)
	authorities := func(d *Deps) {
		upstreamDV := &upstreamDVHolder{}
		upstreams, err := externalCAsFromConfig(context.Background(), []config.ExternalCAConfig{{
			ID: "pebble", Type: "letsencrypt", Name: "Pebble", TenantID: servedTestTenant, DirectoryURL: lab.directory,
			UpstreamDNS01: true, CAAIssuerDomain: "pebble.letsencrypt.org",
			Network: config.ExternalCANetworkConfig{AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}, RootCAFile: lab.rootCA},
		}}, accountSigner, nil, nil, upstreamDV)
		if err != nil {
			t.Fatal(err)
		}
		d.ExternalCAs, d.UpstreamDV = upstreams, upstreamDV
		d.ACMEDNS01PrivateEgressCIDRs = []string{"127.0.0.1/32"}
		d.Protocols = config.Protocols{ACMEValidation: config.ACMEValidation{Resolver: lab.primary}}
		secrets(d)
	}
	h := newOperatingServedHarness(t, config.Protocols{ACMEValidation: config.ACMEValidation{Resolver: lab.primary}},
		authorities, func(d *Deps) { d.Bulkhead = bulkhead.NewSet(config.Default().Bulkheads.Configs()...) })
	token := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read", "secrets:write", "egress:private")
	if code, out := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", token, "tsig", map[string]any{"name": "tsig", "value": stockTSIGSecret}); code != http.StatusCreated {
		t.Fatalf("store the TSIG key: %d %s", code, out)
	}
	if code, out := secretsReqKey(t, h, http.MethodPost, "/api/v1/acme/dns-01/provider-configs", token, "provider", map[string]any{
		"name": "corp", "provider": "rfc2136", "zone": "corp.test", "allowed_methods": []string{"dns-01"},
		"config":            map[string]any{"server": lab.primary, "zone": "corp.test", "tsig_key_name": "update-key"},
		"credential_refs":   map[string]any{"tsig_secret_ref": "secret://tsig"}, // #nosec G101 -- secret reference, no credential value (CWE-798)
		"allow_upstream_dv": true, "allow_private_endpoint": true, "private_egress_cidrs": []string{"127.0.0.1/32"},
	}); code != http.StatusCreated {
		t.Fatalf("provider: %d %s", code, out)
	}
	first := startDyingWorker(t, h, authorities)
	lookThrough(t, &servedHarness{srv: first.srv}, lab.primary, true, lab.address)
	lookThrough(t, h, lab.primary, true, lab.address)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = first.srv.externalCAs.IssueExternalCA(ctx, h.tenant, "pebble", "death-order", "death-order", externalOrderRequest(t, "dies.corp.test"))
	waitFor(t, "the published record", 40*time.Second, func() bool {
		values, err := acmesrv.NewValidationResolver(lab.primary).LookupTXT(t.Context(), "_acme-challenge.dies.corp.test")
		return err == nil && len(values) == 1
	})
	time.Sleep(3 * time.Second) // the order now waits for the secondary
	signed := func() int {
		logs, err := stockDocker(t, "logs", lab.pebble)
		if err != nil {
			t.Fatalf("read Pebble's log: %v", err)
		}
		return strings.Count(logs, "Issued certificate serial")
	}
	if n := signed(); n != 0 {
		t.Fatalf("Pebble had already signed %d certificates", n)
	}
	first.kill()
	died := time.Now()
	startServedExternalCADispatcher(t, h)
	waitFor(t, "the certificate from the next worker", 3*time.Minute, func() bool {
		status, _, _ := externalOrderRow(t, h)
		return status == "delivered"
	})
	t.Logf("delivered %s after the worker died", time.Since(died).Round(time.Second))
	if n := signed(); n != 1 {
		t.Fatalf("Pebble signed %d certificates, want 1", n)
	}
	if err := h.store.RequireTenantAgentWorkQuiescent(t.Context(), h.tenant); err != nil {
		t.Fatalf("something still waits for a person: %v", err)
	}
}
