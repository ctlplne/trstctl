// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/dns/rfc2136"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

// The stock BIND 9.18 server and the reference test ACME CA.
const (
	stockValidationBIND   = "ubuntu/bind9@sha256:61b68ccc970526a82e827718c6961832c585ab5f00b56eea05a4829a5b238bf0"
	stockValidationPebble = "ghcr.io/letsencrypt/pebble@sha256:ddf230642b1a584f519f32e347de1b05a6e4c1f6c35c1863b33effeab5f78199"
)

// stockTSIGSecret is the key of this throwaway lab server.
var stockTSIGSecret = base64.StdEncoding.EncodeToString([]byte("the lab server's own 32 byte key"))

func stockDocker(t *testing.T, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...) // #nosec G204 -- fixed Docker test-harness operations bounded by a context deadline (CWE-78)
	// Image pull progress and warnings go to stderr. Neither may become
	// part of an ID or the response to a resource lookup.
	var diagnostic strings.Builder
	cmd.Stderr = &diagnostic
	out, err := cmd.Output()
	if err != nil || (len(args) > 0 && args[0] == "logs") {
		return strings.TrimSpace(string(out) + "\n" + diagnostic.String()), err
	}
	return strings.TrimSpace(string(out)), nil
}

func mustStockDocker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := stockDocker(t, args...)
	if err != nil {
		t.Fatalf("docker %s: %v %s", strings.Join(args, " "), err, out)
	}
	return out
}

var stockDockerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Resource management is a separate interface from starting, inspecting
// or copying files to the lab machines. The operation and kind are fixed
// here. An ID or other argument can never select a Docker subcommand.
type stockResourceCommand struct {
	kind, action string
	args         []string
}

func (cmd stockResourceCommand) argv() []string {
	return append([]string{cmd.kind, cmd.action}, cmd.args...)
}

// Only the full ID from a successful create belongs to this run. A name
// can collide with another run or be reused before this test exits.
func createStockResource(run func(stockResourceCommand) (string, error), kind string, args ...string) (string, func() error, error) {
	if kind != "container" && kind != "network" {
		return "", nil, errors.New("unsupported lab resource")
	}
	receipt, err := run(stockResourceCommand{kind, "create", args})
	if err != nil {
		return "", nil, fmt.Errorf("create %s: %w: %s", kind, err, receipt)
	}
	id := stockDockerID.FindString(receipt)
	if id == "" {
		return "", nil, fmt.Errorf("create %s returned no unique full ID: %q", kind, receipt)
	}
	remove := func() error {
		var rm []string
		ls := []string{"--quiet", "--no-trunc", "--filter", "id=" + id}
		if kind == "container" {
			rm = append(rm, "--force", "--volumes")
			ls = append(ls, "--all")
		}
		out, err := run(stockResourceCommand{kind, "rm", append(rm, id)})
		if err != nil {
			return fmt.Errorf("remove %s %s: %w: %s", kind, id, err, out)
		}
		left, err := run(stockResourceCommand{kind, "ls", ls})
		if err != nil {
			return fmt.Errorf("check removal of %s %s: %w: %s", kind, id, err, left)
		}
		if left != "" {
			return fmt.Errorf("lab %s %s still exists after removal", kind, id)
		}
		return nil
	}
	return id, remove, nil
}

// Register each cleanup before start or copy can fail. Go invokes cleanups
// in reverse order so the network outlives all of its containers.
func mustCreateStock(t *testing.T, kind string, args ...string) string {
	t.Helper()
	id, remove, err := createStockResource(func(cmd stockResourceCommand) (string, error) { return stockDocker(t, cmd.argv()...) }, kind, args...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := remove(); err != nil {
			t.Error(err)
		}
	})
	return id
}

// freeLabPort is a port of the range that nothing listens on, TCP or UDP.
func freeLabPort(t *testing.T, from int) int {
	t.Helper()
	for port := from; port < 62500; port++ {
		address := fmt.Sprintf("127.0.0.1:%d", port)
		tcp, err := net.Listen("tcp", address)
		if err != nil {
			continue
		}
		udp, err := net.ListenPacket("udp", address)
		_ = tcp.Close()
		if err != nil {
			continue
		}
		_ = udp.Close()
		return port
	}
	t.Fatal("no free lab port")
	return 0
}

type stockValidationLab struct {
	bind, directory, rootCA string
}

// startStockValidationLab runs BIND, which takes TSIG updates, and Pebble, which
// validates through that BIND.
func startStockValidationLab(t *testing.T) stockValidationLab {
	t.Helper()
	if testing.Short() {
		t.Skip("starts the stock BIND and Pebble containers")
	}
	if _, err := stockDocker(t, "version", "--format", "{{.Server.Version}}"); err != nil {
		t.Skipf("docker is required to run BIND and Pebble: %v", err)
	}
	suffix := fmt.Sprintf("%d", os.Getpid())
	network := mustCreateStock(t, "network", "cay-net-"+suffix)
	zone := func(name, extra string) string {
		return fmt.Sprintf("$TTL 1\n@ IN SOA ns.%[1]s. root.%[1]s. 1 60 60 600 1\n@ IN NS ns.%[1]s.\nns IN A 127.0.0.1\n%[2]s", name, extra)
	}
	dir := t.TempDir()
	files := map[string]string{
		"named.conf": `key "update-key" { algorithm hmac-sha256; secret "` + stockTSIGSecret + `"; };
// recursion over its own zones follows a delegation's CNAME
options { directory "/var/cache/bind"; listen-on { any; }; recursion yes; allow-recursion { any; }; allow-query-cache { any; }; dnssec-validation no; };
zone "test" { type primary; file "/var/cache/bind/test.db"; };
zone "corp.test" { type primary; file "/var/cache/bind/corp.db"; allow-update { key "update-key"; }; };
zone "val.test" { type primary; file "/var/cache/bind/val.db"; allow-update { key "update-key"; }; };
`,
		"corp.db": zone("corp.test", "_acme-challenge.deleg IN CNAME deleg.val.test.\n"+
			"refused IN CAA 0 issue \"other-ca.example\"\n_acme-challenge IN TXT \"somebody-elses-record\"\n"),
		"val.db": zone("val.test", ""),
		// CAA is read up to the top-level domain, so the lab answers for it.
		"test.db": zone("test", ""),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil { // #nosec G306 -- a throwaway lab zone the container's own user reads
			t.Fatal(err)
		}
	}
	dnsPort := freeLabPort(t, 62453)
	dnsAddress := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	bind := mustCreateStock(t, "container", "--name", "cay-bind-"+suffix, "--network", network, "--publish", dnsAddress+":53/udp", "--publish", dnsAddress+":53/tcp",
		"--entrypoint", "/bin/sh", stockValidationBIND, "-c",
		"cp /lab/*.db /var/cache/bind/ && chown -R bind /var/cache/bind && exec named -g -u bind -c /lab/named.conf")
	mustStockDocker(t, "cp", dir+"/.", bind+":/lab")
	mustStockDocker(t, "start", bind)
	bindIP, err := netip.ParseAddr(mustStockDocker(t, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", bind))
	if err != nil || !bindIP.Is4() || !bindIP.IsPrivate() {
		t.Fatalf("expected a private IPv4 address on the isolated BIND network, got %v (%v)", bindIP, err)
	}
	caPort := freeLabPort(t, 62450)
	if caPort == dnsPort {
		caPort = freeLabPort(t, dnsPort+1)
	}
	pebble := mustCreateStock(t, "container", "--name", "cay-pebble-"+suffix, "--network", network, "--publish", fmt.Sprintf("127.0.0.1:%d:14000", caPort),
		"--env", "PEBBLE_VA_NOSLEEP=1", "--env", "PEBBLE_WFE_NONCEREJECT=0", stockValidationPebble,
		"-config", "test/config/pebble-config.json", "-dnsserver", netip.AddrPortFrom(bindIP, 53).String())
	mustStockDocker(t, "start", pebble)
	rootCA := filepath.Join(dir, "pebble.minica.pem")
	mustStockDocker(t, "cp", pebble+":/test/certs/pebble.minica.pem", rootCA)
	lab := stockValidationLab{bind: dnsAddress, directory: fmt.Sprintf("https://127.0.0.1:%d/dir", caPort), rootCA: rootCA}
	// Docker accepts on a published port before the program listens, so each
	// is asked for a real answer.
	caPEM, err := os.ReadFile(rootCA) // #nosec G304 -- Pebble's own test root, copied from its image (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := mtls.HTTPTransport(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resolver := acmesrv.NewValidationResolver(dnsAddress)
	deadline := time.Now().Add(2 * time.Minute)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, dnsErr := resolver.LookupHost(ctx, "ns.corp.test")
		cancel()
		resp, caErr := client.Get(lab.directory)
		if caErr == nil {
			_ = resp.Body.Close()
		}
		if dnsErr == nil && caErr == nil {
			return lab
		}
		if time.Now().After(deadline) {
			logs, _ := stockDocker(t, "logs", bind)
			t.Fatalf("the lab did not start: BIND %v, Pebble %v\n%s", dnsErr, caErr, logs)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// txt is what the lab's BIND answers for a name.
func (l stockValidationLab) txt(t *testing.T, name string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	values, err := netsec.ExactResolver{Resolver: acmesrv.NewValidationResolver(l.bind)}.LookupTXT(ctx, name)
	var lookup *net.DNSError
	if err != nil && (!errors.As(err, &lookup) || !lookup.IsNotFound) {
		t.Fatalf("read %s: %v", name, err)
	}
	slices.Sort(values)
	return values
}

// Orders at a stock ACME CA and at trstctl's own ACME server, with a stock DNS
// server as the validation resolver: a plain name, a wildcard, a delegated
// name, a name that CAA refuses, and an order that waits for a repaired
// credential. Every record that trstctl made is gone again, somebody else's
// stays, and a record left by a cut-off order is removed later.
func TestServedOrdersAndTheirDNSRecordsWithStockBINDAndPebble(t *testing.T) {
	lab := startStockValidationLab(t)
	custodyDir := t.TempDir()
	accountKEK, err := kek.LoadOrCreate(filepath.Join(custodyDir, "kek.bin"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(accountKEK.Destroy)
	accountSigner, _ := startServedHarnessSigner(t, custodyDir, accountKEK)
	upstreamDV := &upstreamDVHolder{}
	upstreams, err := externalCAsFromConfig(context.Background(), []config.ExternalCAConfig{{
		ID: "pebble", Type: "letsencrypt", Name: "Pebble", TenantID: servedTestTenant, DirectoryURL: lab.directory,
		UpstreamDNS01: true, CAAIssuerDomain: "pebble.letsencrypt.org",
		Network: config.ExternalCANetworkConfig{AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"}, RootCAFile: lab.rootCA},
	}}, accountSigner, nil, nil, upstreamDV)
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t,
		config.Protocols{ACME: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
			ACMEValidation: config.ACMEValidation{Resolver: lab.bind}},
		withSecretsEnabled(t, nil), func(d *Deps) {
			d.ExternalCAs, d.UpstreamDV = upstreams, upstreamDV
			d.ACMEDNS01PrivateEgressCIDRs = []string{"127.0.0.1/32"}
		})
	startServedExternalCADispatcher(t, h)
	token := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read", "secrets:write", "certs:issue", "certs:read", "egress:private")
	call := func(method, path, key string, body any, want ...int) []byte {
		t.Helper()
		code, out := secretsReqKey(t, h, method, path, token, key, body)
		if !slices.Contains(want, code) {
			t.Fatalf("%s %s: %d %s, want %v", method, path, code, out, want)
		}
		return out
	}
	call(http.MethodPost, "/api/v1/secrets/store", "tsig", map[string]any{"name": "tsig", "value": stockTSIGSecret}, http.StatusCreated)
	call(http.MethodPost, "/api/v1/secrets/store", "tsig-old", map[string]any{"name": "tsig-old", "value": "bm90LXRoZS1rZXktb2YtdGhlLXNlcnZlci1hdC1hbGw="}, http.StatusCreated)
	providerBody := func(name, zone, updateZone, secretName, delegation string) map[string]any {
		body := map[string]any{"name": name, "provider": "rfc2136", "zone": zone, "allowed_methods": []string{"dns-01"},
			"config":          map[string]any{"server": lab.bind, "zone": updateZone, "tsig_key_name": "update-key"},
			"credential_refs": map[string]any{"tsig_secret_ref": "secret://" + secretName},
			"allow_wildcards": true, "allow_upstream_dv": true,
			"allow_private_endpoint": true, "private_egress_cidrs": []string{"127.0.0.1/32"}}
		if delegation != "" {
			body["delegation_target"] = delegation
		}
		return body
	}
	provider := func(body map[string]any) string {
		t.Helper()
		var created struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(call(http.MethodPost, "/api/v1/acme/dns-01/provider-configs", "provider-"+body["name"].(string), body, http.StatusCreated), &created); err != nil {
			t.Fatal(err)
		}
		return created.ID
	}
	corp := provider(providerBody("corp", "corp.test", "corp.test", "tsig", ""))
	provider(providerBody("delegated", "deleg.corp.test", "val.test", "tsig", "deleg.val.test"))
	waiting := provider(providerBody("waiting", "wait.corp.test", "corp.test", "tsig-old", ""))

	// The qualification preview recognizes the configured zone.
	review := call(http.MethodPost, "/api/v1/acme/dns-01/provider-configs/"+corp+"/qualification/preview", "", map[string]any{"domain": "probe.corp.test"}, http.StatusOK)
	if !strings.Contains(string(review), `"ready":true`) {
		t.Fatalf("provider review: %s", review)
	}

	// A repeated request is the same request: its CSR too.
	csrs := map[string][]byte{}
	order := func(key, name string, want ...int) []byte {
		t.Helper()
		if csrs[name] == nil {
			csrs[name] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: externalCACSR(t, name)})
		}
		csr := csrs[name]
		return call(http.MethodPost, "/api/v1/external-cas/pebble/issue", key,
			map[string]any{"csr_pem": string(csr), "dns_names": []string{name}}, want...)
	}
	for _, name := range []string{"www.corp.test", "*.corp.test", "deleg.corp.test"} {
		if out := order("order-"+name, name, http.StatusCreated); !strings.Contains(string(out), "BEGIN CERTIFICATE") {
			t.Fatalf("%s: %s", name, out)
		}
	}
	if out := order("order-refused", "refused.corp.test", http.StatusUnprocessableEntity); !strings.Contains(string(out), "CAA") {
		t.Fatalf("CAA refusal: %s", out)
	}
	if got := lab.txt(t, "_acme-challenge.corp.test"); !slices.Equal(got, []string{"somebody-elses-record"}) {
		t.Fatalf("records beside ours: %q", got)
	}
	for _, name := range []string{"_acme-challenge.www.corp.test", "deleg.val.test", "_acme-challenge.refused.corp.test"} {
		if got := lab.txt(t, name); len(got) != 0 {
			t.Fatalf("%s still holds %q", name, got)
		}
	}

	// A second order in this zone still needs its TXT record. Repair of
	// the failing order must not force this one's crash cleanup to run.
	cfg, err := h.store.GetACMEDNS01ProviderConfig(t.Context(), h.tenant, corp)
	if err != nil {
		t.Fatal(err)
	}
	const outstanding = "_acme-challenge.active.corp.test"
	remove, err := h.srv.acmeDNS01.presentRecord(t.Context(), h.tenant, cfg, "active.corp.test", outstanding, "still-active")
	if err != nil {
		t.Fatal(err)
	}
	checkOutstanding := func() {
		t.Helper()
		if got := lab.txt(t, outstanding); !slices.Equal(got, []string{"still-active"}) {
			t.Fatalf("another order lost its active TXT record: %q", got)
		}
	}
	checkOutstanding()

	// The TSIG key is wrong: the order waits and says why. The key is repaired
	// and the same request gets the certificate.
	pending := order("order-waiting", "wait.corp.test", http.StatusBadGateway)
	if !strings.Contains(string(pending), "NOTAUTH") {
		t.Fatalf("the waiting order does not say what the DNS server answered: %s", pending)
	}
	// Observe this one durable request. The CAA refusal above can still
	// be pending, and another order still needs its TXT record. Forcing
	// all pending work due would retract that record prematurely.
	waitingOrder := func() (int64, string) {
		t.Helper()
		var id int64
		var status string
		var count int
		if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT id, status, count(*) OVER ()
			FROM outbox WHERE tenant_id=$1 AND destination='external-ca.issue'
			AND convert_from(payload,'UTF8')::jsonb->'dns_names'='["wait.corp.test"]'::jsonb`,
			h.tenant).Scan(&id, &status, &count); err != nil || count != 1 {
			t.Fatalf("want exactly one waiting order, got %d: %v", count, err)
		}
		return id, status
	}
	orderID, _ := waitingOrder()
	// The parent must not spend a second attempt or open another
	// authorization while the DNS worker cannot update this zone.
	var openUntil time.Time
	for _, c := range h.srv.acmeDNS01.outbox.CircuitStates() {
		if c.TenantID == h.tenant && c.Destination == "acme.dns01:zone:wait.corp.test" && c.State == orchestrator.CircuitOpen {
			openUntil = c.OpenUntil
		}
	}
	var due time.Time
	var attempts int
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT next_attempt_at, attempts
		FROM outbox WHERE tenant_id=$1 AND id=$2 AND status='pending'`, h.tenant, orderID).Scan(&due, &attempts); err != nil ||
		openUntil.IsZero() || due.Before(openUntil.Truncate(time.Microsecond)) || attempts != 1 {
		t.Fatalf("order %d after DNS refusal: retry %s, zone opens for a probe at %s, attempts %d: %v", orderID, due, openUntil, attempts, err)
	}
	call(http.MethodPut, "/api/v1/acme/dns-01/provider-configs/"+waiting, "repair", providerBody("waiting", "wait.corp.test", "corp.test", "tsig", ""), http.StatusOK)
	checkOutstanding()
	// Three failed updates can open the zone circuit for one full
	// request wait. Allow time for the probe and for issuance, without
	// forcing a retry or resubmitting the order.
	waitFor(t, "unattended completion of the repaired order", time.Minute, func() bool {
		id, status := waitingOrder()
		if id != orderID || status == "failed" || status == "cancelled" {
			t.Fatalf("order %d became %d (%s)", orderID, id, status)
		}
		return status == "delivered"
	})
	var issued api.ExternalCAIssuedCertificate
	out := order("order-waiting", "wait.corp.test", http.StatusCreated)
	if err := json.Unmarshal(out, &issued); err != nil || !strings.Contains(issued.CertificatePEM, "BEGIN CERTIFICATE") || issued.Serial == "" {
		t.Fatalf("joined order did not return its certificate and serial: %v", err)
	}
	info, err := certinfo.Inspect([]byte(issued.CertificatePEM))
	if err != nil || !slices.Equal(info.DNSNames, []string{"wait.corp.test"}) {
		t.Fatalf("wrong certificate after DNS repair: %v, %v", info.DNSNames, err)
	}
	if id, status := waitingOrder(); id != orderID || status != "delivered" {
		t.Fatalf("rejoining order %d returned %d (%s)", orderID, id, status)
	}
	checkOutstanding()
	if err := remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := lab.txt(t, outstanding); len(got) != 0 {
		t.Fatalf("finished order left its record: %q", got)
	}
	// Observe cleanup independently. A missing or late removal is a
	// failure, even if the corresponding order received its certificate.
	waitFor(t, "all due DNS removals", acmeDNS01OutboxWait, func() bool {
		var owed int
		if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox
			WHERE tenant_id=$1 AND destination='acme.dns01.cleanup' AND status <> 'delivered'`, h.tenant).Scan(&owed); err != nil {
			t.Fatal(err)
		}
		return owed == 0
	})
	if got := lab.txt(t, "_acme-challenge.wait.corp.test"); len(got) != 0 {
		t.Fatalf("the repaired order left a TXT record: %q", got)
	}

	// An abandoned order never asks for removal. Check the deferred
	// cleanup and expedite only that publication without waiting 15 minutes.
	if _, err := h.srv.acmeDNS01.presentRecord(t.Context(), h.tenant, cfg, "cut.corp.test", "_acme-challenge.cut.corp.test", "cut-off-value"); err != nil {
		t.Fatal(err)
	}
	if got := lab.txt(t, "_acme-challenge.cut.corp.test"); !slices.Equal(got, []string{"cut-off-value"}) {
		t.Fatalf("published record: %q", got)
	}
	// Only this abandoned order's cleanup should become due. A second
	// outstanding removal or a missing deadline fails the check.
	var cleanupKey string
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT idempotency_key FROM outbox
		WHERE tenant_id=$1 AND destination='acme.dns01.cleanup' AND status='pending'
		  AND convert_from(payload,'UTF8')::jsonb->>'config_id'=$2
		  AND convert_from(payload,'UTF8')::jsonb->>'record_name'='_acme-challenge.cut.corp.test'
		  AND convert_from(payload,'UTF8')::jsonb->>'value'='cut-off-value'
		  AND next_attempt_at>now() AND (SELECT count(*) FROM outbox WHERE tenant_id=$1
		    AND destination='acme.dns01.cleanup' AND status <> 'delivered')=1`, h.tenant, cfg.ID).Scan(&cleanupKey); err != nil {
		t.Fatalf("missing unique deferred removal: %v", err)
	}
	if err := h.srv.acmeDNS01.outbox.Expedite(t.Context(), h.tenant, cleanupKey); err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.acmeDNS01.waitOutboxDeliveredRecord(t.Context(), h.tenant, destinationACMEDNS01Cleanup, cleanupKey); err != nil {
		t.Fatal(err)
	}
	if got := lab.txt(t, "_acme-challenge.cut.corp.test"); len(got) != 0 {
		t.Fatalf("the cut-off order's record stays: %q", got)
	}

	// Give just the notice checker a later time. Do not change any
	// pending removal's timestamps. Check the named notice and then
	// retract the exact proof through its original cleanup function.
	const stuck = "_acme-challenge.stuck.corp.test"
	removeStuck, err := h.srv.acmeDNS01.presentRecord(t.Context(), h.tenant, cfg, "stuck.corp.test", stuck, "stuck-value")
	if err != nil {
		t.Fatal(err)
	}
	if got := lab.txt(t, stuck); !slices.Equal(got, []string{"stuck-value"}) {
		t.Fatalf("record awaiting notice: %q", got)
	}
	later := time.Now().Add(25 * time.Hour)
	for i, want := range []int{1, 0} {
		if got, err := h.srv.runLeftValidationRecordNoticesAt(t.Context(), later); err != nil || got != want {
			t.Fatalf("pass %d warned %d times, want %d: %v", i+1, got, want, err)
		}
	}
	noticeKey := validationRecordNoticeKey(acmeDNS01OutboxPayload{ConfigID: cfg.ID, RecordName: stuck, Value: "stuck-value"})
	var subject string
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT convert_from(payload,'UTF8')::jsonb->>'subject'
		FROM outbox WHERE tenant_id=$1 AND idempotency_key=$2`, h.tenant, noticeKey).Scan(&subject); err != nil || subject != stuck {
		t.Fatalf("overdue record notice for %q: %v", subject, err)
	}
	if err := removeStuck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := lab.txt(t, stuck); len(got) != 0 {
		t.Fatalf("notice test left a TXT record: %q", got)
	}

	orderAtOwnServer(t, h.ts.URL+"/directory", lab, "own.corp.test")
}

// orderAtOwnServer orders a certificate at trstctl's ACME server as a client
// that publishes its own proof into the lab's BIND.
func orderAtOwnServer(t *testing.T, directory string, lab stockValidationLab, domain string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	client, err := acmekey.NewClient(directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(domain))
	if err != nil {
		t.Fatal(err)
	}
	authz, err := client.GetAuthorization(ctx, order.AuthzURLs[0])
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(authz.Challenges, func(c *xacme.Challenge) bool { return c.Type == acmesrv.ChallengeDNS01 })
	if at < 0 {
		t.Fatal("the server did not offer DNS-01")
	}
	value, err := client.DNS01ChallengeRecord(authz.Challenges[at].Token)
	if err != nil {
		t.Fatal(err)
	}
	publisher := rfc2136.New(lab.bind, "corp.test", rfc2136.Credentials{KeyName: "update-key", Secret: []byte(stockTSIGSecret)},
		rfc2136.WithEgressPolicy(netsec.SafeClientOptions{AllowPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}))
	// This client supplies its own DNS proof. The server has no
	// corresponding cleanup job. Remove only this value on every exit.
	name := acmesrv.DNS01RecordName(domain)
	before := lab.txt(t, name)
	if slices.Contains(before, value) {
		t.Fatal("client proof was already present")
	}
	defer func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if err := publisher.CleanupTXT(cleanupCtx, name, value); err != nil {
			t.Errorf("remove client proof for %s: %v", name, err)
		}
		if got := lab.txt(t, name); !slices.Equal(got, before) {
			t.Errorf("client cleanup did not restore %s", name)
		}
	}()
	if err := publisher.PresentTXT(ctx, name, value); err != nil {
		t.Fatal(err)
	}
	if got := lab.txt(t, name); !slices.Contains(got, value) {
		t.Fatalf("client proof missing at %s", name)
	}
	if _, err := client.Accept(ctx, authz.Challenges[at]); err != nil {
		t.Fatalf("the server did not read the proof from the validation resolver: %v", err)
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		t.Fatal(err)
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, buildServedCSR(t, domain), true)
	if err != nil || len(chain) == 0 {
		t.Fatalf("finalize: %d %v", len(chain), err)
	}
}

// A name collision must never authorize removal. The only accepted receipt
// is the full ID from a successful create, even after a later start fails.
func TestStockDNSResourceOwnership(t *testing.T) {
	id := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		output string
		err    error
	}{
		{id, errors.New("name is already in use")},
		{"", nil}, {"lab-by-name", nil}, {id[:12], nil}, {"--force", nil}, {id + " --force", nil}, {strings.Repeat("z", 64), nil}, {id + "\n" + id, nil},
	} {
		calls := 0
		run := func(stockResourceCommand) (string, error) { calls++; return tc.output, tc.err }
		if got, remove, err := createStockResource(run, "container", "--name", "lab-by-name"); err == nil || got != "" || remove != nil || calls != 1 {
			t.Errorf("invalid creation receipt authorized cleanup: %q, calls %d", tc.output, calls)
		}
	}
	for _, kind := range []string{"container", "network"} {
		t.Run(kind, func(t *testing.T) {
			var calls []string
			var left string
			var checkErr error
			run := func(cmd stockResourceCommand) (string, error) {
				calls = append(calls, strings.Join(cmd.argv(), " "))
				switch cmd.action {
				case "create":
					return id, nil
				case "rm":
					return id, nil
				case "ls":
					return left, checkErr
				default:
					t.Fatalf("unexpected docker action %q", cmd.argv())
					return "", nil
				}
			}
			got, remove, err := createStockResource(run, kind, "lab-by-name")
			if err != nil || got != id || remove == nil {
				t.Fatalf("create = %q, %v", got, err)
			}
			if err := remove(); err != nil {
				t.Fatal(err)
			}
			want := []string{kind + " create lab-by-name", "network rm " + id, "network ls --quiet --no-trunc --filter id=" + id}
			if kind == "container" {
				want[1] = "container rm --force --volumes " + id
				want[2] = "container ls --quiet --no-trunc --filter id=" + id + " --all"
			}
			if !slices.Equal(calls, want) {
				t.Fatalf("commands %q, want %q", calls, want)
			}
			left = id
			if remove() == nil {
				t.Error("a resource that still exists passed cleanup")
			}
			left, checkErr = "", errors.New("could not list resources")
			if remove() == nil {
				t.Error("a failed inventory was counted as absence")
			}
		})
	}
}
