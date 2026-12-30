// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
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
	network := mustCreateStock(t, "network", "--subnet", "10.231.53.0/24", prefix+"net")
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
		container := mustCreateStock(t, "container", "--name", prefix+name, "--network", network, "--ip", ip,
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
	lab.pebble = mustCreateStock(t, "container", "--name", prefix+"pebble", "--network", network, "--publish", fmt.Sprintf("127.0.0.1:%d:14000", caPort),
		"--env", "PEBBLE_VA_NOSLEEP=1", "--env", "PEBBLE_WFE_NONCEREJECT=0", "--env", "PEBBLE_AUTHZREUSE=0", stockValidationPebble,
		"-config", "test/config/pebble-config.json", "-dnsserver", labSecondaryIP+":53")
	mustStockDocker(t, "start", lab.pebble)
	lab.directory = fmt.Sprintf("https://127.0.0.1:%d/dir", caPort)
	lab.rootCA = filepath.Join(t.TempDir(), "pebble.minica.pem")
	mustStockDocker(t, "cp", lab.pebble+":/test/certs/pebble.minica.pem", lab.rootCA)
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

var propagationZones = [...]string{"corp.test", "val.test", "slow.test"}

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
		primary, secondary := true, true
		for _, zone := range propagationZones {
			src, ok := labSerial(l.primary, zone)
			replica, ready := labSerial(l.secondary, zone)
			primary = primary && ok
			secondary = secondary && ready && src == replica
		}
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
	// The initial transfer has already completed. Never schedule a
	// notification for it. A later UPDATE could ride that older timer.
	last := make(map[string]uint32)
	for _, zone := range propagationZones {
		serial, ok := labSerial(l.primary, zone)
		if !ok {
			t.Fatalf("no starting serial for %s", zone)
		}
		last[zone] = serial
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	t.Cleanup(func() { cancel(); wg.Wait() })
	go func() {
		defer wg.Done()
		due := map[string]time.Time{}
		for ctx.Err() == nil {
			for _, zone := range propagationZones {
				serial, ok := labSerial(l.primary, zone)
				if !ok {
					continue
				}
				if serial != last[zone] {
					last[zone] = serial
					lag := &l.lag
					if zone == "slow.test" {
						lag = &l.slowLag
					}
					// BIND transfers the latest serial on notification. A change
					// during the wait must get its own full propagation delay.
					due[zone] = time.Now().Add(time.Duration(lag.Load()))
				}
				if at, pending := due[zone]; pending && !time.Now().Before(at) {
					delete(due, zone)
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

const stockOtherTenant = "22222222-2222-2222-2222-222222222222"

// Each scenario gets a separate dispatcher and fixed resolver configuration.
// A slow order must never start using a later scenario's validation view.
func (lab *propagationLab) site(t *testing.T, resolver string, named bool, address func(netip.Addr) string) (*servedHarness, string, string) {
	t.Helper()
	return lab.profileSite(t, resolver, named, address, "")
}

func (lab *propagationLab) profileSite(t *testing.T, resolver string, named bool, address func(netip.Addr) string, profile string) (*servedHarness, string, string) {
	t.Helper()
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
			UpstreamDNS01: true, CAAIssuerDomain: "pebble.letsencrypt.org", ACMEProfile: profile,
			Network: config.ExternalCANetworkConfig{AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}, RootCAFile: lab.rootCA}}
	}

	upstreams, err := externalCAsFromConfig(context.Background(), []config.ExternalCAConfig{
		authority("pebble", servedTestTenant), authority("pebble-b", stockOtherTenant)}, accountSigner, nil, nil, upstreamDV)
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
	registerServedTenantID(t, h, stockOtherTenant, "Another organization")
	lookThrough(t, h, resolver, named, address)
	startServedExternalCADispatcher(t, h)
	scopes := []string{"issuers:read", "issuers:write", "secrets:read", "secrets:write", "certs:issue", "certs:read", "egress:private"}
	token := seedScopedToken(t, h.store, h.tenant, scopes...)
	otherToken := seedScopedToken(t, h.store, stockOtherTenant, scopes...)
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

	return h, token, corp
}

// Queued renewals outlive the original HTTP wait. Keep each request so
// another tenant's order or a reused DNS name cannot supply this proof.
type stockOrder struct {
	tenant, authority, name string
	csr                     []byte
}

func (o stockOrder) key() string { return ca.ExternalIssueKey("queued-"+o.name, o.authority) }

func (o stockOrder) matches(p ca.ExternalIssuePayload) bool {
	return p.TenantID == o.tenant && p.AuthorityID == o.authority && p.RequestBinding == "queued-"+o.name &&
		slices.Equal(p.DNSNames, []string{o.name}) && bytes.Equal(p.CSR, o.csr)
}

func (o stockOrder) status(t *testing.T, h *servedHarness) string {
	t.Helper()
	var status string
	var raw []byte
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT status, payload FROM outbox
		WHERE tenant_id = $1 AND destination = 'external-ca.issue' AND idempotency_key = $2`, o.tenant, o.key()).Scan(&status, &raw); err != nil {
		t.Fatalf("%s was not queued: %v", o.name, err)
	}
	var p ca.ExternalIssuePayload
	if err := json.Unmarshal(raw, &p); err != nil || !o.matches(p) {
		t.Fatalf("wrong request for %s: %v", o.name, err)
	}
	return status
}

func queueStockOrders(t *testing.T, h *servedHarness, tenant, authority string, names ...string) []stockOrder {
	t.Helper()
	var orders []stockOrder
	var wg sync.WaitGroup
	for _, name := range names {
		o := stockOrder{tenant, authority, name, externalCACSR(t, name)}
		orders = append(orders, o)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			result, err := h.srv.externalCAs.IssueExternalCA(ctx, tenant, authority, "queued-"+name, "queued-"+name, api.ExternalCAIssueRequest{CSRDER: o.csr, DNSNames: []string{name}, KeyOrigin: "requester"})
			// The worker may be waiting after the caller's own deadline.
			timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded) &&
				(errors.Is(err, api.ErrExternalCAUpstream) || errors.Is(err, context.DeadlineExceeded))
			if err != nil && !errors.Is(err, ca.ErrExternalIssuePending) && !timedOut {
				t.Errorf("%s: enqueue: %v", name, err)
			} else if err == nil && result.CertificatePEM == "" {
				t.Errorf("%s returned success without a certificate", name)
			}
		}()
	}
	wg.Wait()
	for _, o := range orders {
		o.status(t, h)
	}
	return orders
}

func awaitStockLeaves(t *testing.T, h *servedHarness, orders []stockOrder, within time.Duration) time.Duration {
	t.Helper()
	started := time.Now()
	for _, o := range orders {
		for {
			status := o.status(t, h)
			if status == "delivered" {
				break
			}
			if time.Since(started) > within || (status != "pending" && status != "processing") {
				t.Fatalf("%s at %s: %s after %s", o.name, o.authority, status, time.Since(started))
			}
			time.Sleep(time.Second)
		}
		got, err := h.store.GetIssuedCertificateRecovery(t.Context(), o.tenant, o.key())
		if err != nil || got.RequestBinding != "queued-"+o.name || got.Serial == "" {
			t.Fatalf("%s: missing durable leaf for this order: %v", o.name, err)
		}
		if ok, err := certinfo.LeafMatchesCSR(o.csr, got.CertificatePEM); err != nil || !ok {
			t.Fatalf("%s: certificate public key mismatch: %v", o.name, err)
		}
		if info, err := certinfo.Inspect(got.CertificatePEM); err != nil || !slices.Equal(info.DNSNames, []string{o.name}) {
			t.Fatalf("%s: wrong certificate names %v: %v", o.name, info.DNSNames, err)
		}
	}
	return time.Since(started)
}

// Require all six orders to be in flight with their proof visible only at
// the primary. Counting zero delivered orders also counts dropped requests.
func (l *propagationLab) checkWaiting(t *testing.T, h *servedHarness, orders []stockOrder, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	primary, secondary := stockValidationLab{bind: l.primary}, stockValidationLab{bind: l.secondary}
	for _, o := range orders {
		record := acmesrv.DNS01RecordName(o.name)
		for {
			status := o.status(t, h)
			if status == "processing" && len(primary.txt(t, record)) == 1 {
				break
			}
			if time.Now().After(deadline) || status == "delivered" {
				t.Fatalf("%s: expected a pending validation at the primary, status %s", o.name, status)
			}
			time.Sleep(200 * time.Millisecond)
		}
		if len(secondary.txt(t, record)) != 0 {
			t.Fatalf("%s reached the secondary", record)
		}
	}
}

// An order at a stock ACME CA that looks at a lagging secondary: with the
// name servers asked directly, with those questions blocked, with a delegated
// name, and from inside a network whose DNS never shows the record.
func TestServedOrdersWaitUntilTheCACanSeeTheRecordWithStockBINDAndPebble(t *testing.T) {
	lab := startPropagationLab(t)
	// The same request is repeated until the certificate is there, as a person
	// or a renewal does.
	order := func(t *testing.T, h *servedHarness, token, name string, within time.Duration) time.Duration {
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

	lagging := func(d time.Duration) {
		lab.lag.Store(int64(d))
	}
	t.Run("selected certificate profile", func(t *testing.T) {
		lagging(2 * time.Second)
		h, _, _ := lab.profileSite(t, lab.primary, true, lab.address, "shortlived")
		orders := queueStockOrders(t, h, h.tenant, "pebble", "profile.corp.test")
		awaitStockLeaves(t, h, orders, 90*time.Second)
		leaf, err := h.store.GetIssuedCertificateRecovery(t.Context(), h.tenant, orders[0].key())
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(leaf.CertificatePEM)
		if err != nil {
			t.Fatal(err)
		}
		// Pebble 2.10.1 configures six days for shortlived and ninety for default.
		// Allow for inclusive expiry and the CA clock's precision.
		lifetime := info.NotAfter.Sub(info.NotBefore)
		const want = 6 * 24 * time.Hour
		if lifetime < want-time.Second || lifetime > want+time.Second {
			t.Fatalf("shortlived order yielded a leaf valid for %s, want six days", lifetime)
		}
		t.Logf("shortlived profile, checked leaf validity %s, DNS name and request key", lifetime)
	})
	t.Run("a lagging secondary", func(t *testing.T) {
		lagging(20 * time.Second)
		h, token, corp := lab.site(t, lab.primary, true, lab.address)
		if took := order(t, h, token, "www.corp.test", 90*time.Second); took < 15*time.Second {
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
		h, _, _ := lab.site(t, lab.primary, true, lab.address)
		names := make([]string, 20)
		for i := range names {
			names[i] = fmt.Sprintf("n%02d.many.corp.test", i)
		}
		started := time.Now()
		orders := queueStockOrders(t, h, h.tenant, "pebble", names...)
		awaitStockLeaves(t, h, orders, 110*time.Second)
		t.Logf("20 orders: all issued %s after the first was queued", time.Since(started).Round(time.Second))
	})
	t.Run("a zone that never shows holds up nobody else", func(t *testing.T) {
		lagging(2 * time.Second)
		lab.slowLag.Store(int64(time.Hour))
		h, _, _ := lab.site(t, lab.primary, true, lab.address)
		slow := queueStockOrders(t, h, h.tenant, "pebble", "a.slow.test", "b.slow.test", "c.slow.test", "d.slow.test", "e.slow.test", "f.slow.test")
		lab.checkWaiting(t, h, slow, 30*time.Second)
		fast := queueStockOrders(t, h, h.tenant, "pebble", "own-1.apart.corp.test", "own-2.apart.corp.test")
		fast = append(fast, queueStockOrders(t, h, stockOtherTenant, "pebble-b", "other-1.apart.corp.test", "other-2.apart.corp.test")...)
		took := awaitStockLeaves(t, h, fast, 45*time.Second)
		lab.checkWaiting(t, h, slow, 0)
		t.Logf("four leaves verified across both tenants while six proofs waited: %s", took.Round(time.Second))
		// The six wait without a database session. Their CA has been asked for nothing
		// yet, so they hold up neither the suspension nor the erasure of the tenant.
		deadline := time.Now().Add(20 * time.Second)
		for h.store.PoolStats()["lock"].Acquired != 0 {
			if time.Now().After(deadline) {
				t.Fatalf("%d fence sessions are held while orders only wait", h.store.PoolStats()["lock"].Acquired)
			}
			time.Sleep(200 * time.Millisecond)
		}
		if err := h.store.RequireTenantAgentWorkQuiescent(t.Context(), h.tenant); err != nil {
			t.Fatalf("orders that only wait hold up the tenant: %v", err)
		}
	})
	t.Run("a delegated name", func(t *testing.T) {
		lagging(20 * time.Second)
		h, token, _ := lab.site(t, lab.primary, true, lab.address)
		order(t, h, token, "del.corp.test", 90*time.Second)
	})
	t.Run("name servers that cannot be asked directly", func(t *testing.T) {
		lagging(20 * time.Second)
		h, token, _ := lab.site(t, lab.cache, false, func(netip.Addr) string { return "127.0.0.1:9" })
		if took := order(t, h, token, "blocked.corp.test", 150*time.Second); took < time.Minute {
			t.Fatalf("issued after %s; a caching resolver is asked only after a minute", took)
		}
	})
	t.Run("an internal view that never shows the record", func(t *testing.T) {
		lagging(0)
		h, token, _ := lab.site(t, lab.internal, false, lab.address)
		if took := order(t, h, token, "one.in.corp.test", 90*time.Second); took < 30*time.Second {
			t.Fatalf("issued after %s, before the provider's budget of 30 seconds", took)
		}
		if took := order(t, h, token, "two.in.corp.test", 60*time.Second); took < 14*time.Second || took > 27*time.Second {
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
		h, token, _ := lab.site(t, lab.internal, false, lab.address)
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
			WHERE tenant_id = $1 AND destination = 'external-ca.issue' AND status = 'pending' AND last_error IS NOT NULL
			AND convert_from(payload,'UTF8')::jsonb->>'authority_id'='pebble'
			AND convert_from(payload,'UTF8')::jsonb->'dns_names'='["four.in.corp.test"]'::jsonb`,
			h.tenant).Scan(&wait); err != nil || wait < 8*60 {
			t.Fatalf("the next attempt waits %.0f seconds (%v), want about 10 minutes", wait, err)
		}
	})
	t.Run("an internal view with the operator's own resolver", func(t *testing.T) {
		h, token, _ := lab.site(t, lab.internal, true, lab.address)
		csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: externalCACSR(t, "three.in.corp.test")})
		deadline := time.Now().Add(90 * time.Second)
		for {
			_, out := secretsReqKey(t, h, http.MethodPost, "/api/v1/external-cas/pebble/issue", token, "order-three",
				map[string]any{"csr_pem": string(csr), "dns_names": []string{"three.in.corp.test"}})
			if strings.Contains(string(out), "The CA was not asked") {
				if !strings.Contains(string(out), "TXT removal was queued") || strings.Contains(string(out), "was removed") {
					t.Fatalf("unconfirmed cleanup reported as complete: %s", out)
				}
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
	request := externalOrderRequest(t, "dies.corp.test")
	_, issueErr := first.srv.externalCAs.IssueExternalCA(ctx, h.tenant, "pebble", "death-order", "death-order", request)
	callerTimedOut := errors.Is(ctx.Err(), context.DeadlineExceeded) &&
		(errors.Is(issueErr, api.ErrExternalCAUpstream) || errors.Is(issueErr, context.DeadlineExceeded))
	if !errors.Is(issueErr, ca.ErrExternalIssuePending) && !callerTimedOut {
		t.Fatalf("expected a queued order waiting for DNS: %v", issueErr)
	}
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
	recovered, err := h.store.GetIssuedCertificateRecovery(t.Context(), h.tenant, ca.ExternalIssueKey("death-order", "pebble"))
	if err != nil || recovered.RequestBinding != "death-order" {
		t.Fatalf("recover interrupted order: %v", err)
	}
	if ok, err := certinfo.LeafMatchesCSR(request.CSRDER, recovered.CertificatePEM); err != nil || !ok {
		t.Fatalf("recovered a different key: %v", err)
	}
	if err := certinfo.VerifyHostname(recovered.CertificatePEM, "dies.corp.test"); err != nil {
		t.Fatal(err)
	}
	t.Logf("delivered %s after the worker died", time.Since(died).Round(time.Second))
	if n := signed(); n != 1 {
		t.Fatalf("Pebble signed %d certificates, want 1", n)
	}
	if err := h.store.RequireTenantAgentWorkQuiescent(t.Context(), h.tenant); err != nil {
		t.Fatalf("something still waits for a person: %v", err)
	}
}

// awaitRecord reports a propagation timeout before the cleanup worker can
// confirm anything. A standing proof never has a removal queued.
func TestAwaitRecordDoesNotClaimRemoval(t *testing.T) {
	view := &recordView{}
	view.hidden.Store(true)
	a := &servedACMEDNS01Automation{txtResolvers: []acmesrv.Resolver{view}, resolverNamed: true, propagationInterval: 10 * time.Millisecond}
	p := publication{tenantID: "t", identifier: "app.example.test", recordName: "_acme-challenge.app.example.test", value: "proof",
		cfg: store.ACMEDNS01ProviderConfig{Config: json.RawMessage(`{"propagation_timeout_seconds":1}`)}}
	for _, standing := range []bool{false, true} {
		p.standing = standing
		text := ca.AnswerText(a.awaitRecord(t.Context(), p, nil))
		if !strings.Contains(text, "The CA was not asked") || strings.Contains(text, "was removed") ||
			!strings.Contains(text, "protocols.acme_validation.resolver") ||
			strings.Contains(text, "TXT removal was queued") == standing {
			t.Errorf("standing=%v, premature or incorrect cleanup report: %q", standing, text)
		}
	}
}
