// SPDX-License-Identifier: BUSL-1.1

package smallstep_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/smallstep"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// The stock step-ca, set up by its own `step ca init` (version 0.30.2).
const (
	stockImage    = "smallstep/step-ca@sha256:a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270"
	stockPassword = "trstctl-stock-lab-password" // #nosec G101 -- the password of a throwaway CA in a test container (CWE-798)
)

type stockStepCA struct {
	url      string
	rootPEM  []byte
	client   *http.Client
	key      []byte // the provisioner's encrypted key, as step-ca publishes it
	password []byte
}

func docker(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return exec.CommandContext(ctx, "docker", args...).Output() // #nosec G204 -- fixed Docker test-harness operations bounded by a context deadline (CWE-78)
}

func startStockStepCA(t *testing.T) stockStepCA {
	t.Helper()
	if testing.Short() {
		t.Skip("starts the stock step-ca container")
	}
	if _, err := docker(t, "version", "--format", "{{.Server.Version}}"); err != nil {
		t.Skipf("docker is required to run the stock step-ca: %v", err)
	}
	out, err := docker(t, "run", "--detach", "--rm", "--publish", "127.0.0.1::9000",
		"--env", "DOCKER_STEPCA_INIT_NAME=Stock", "--env", "DOCKER_STEPCA_INIT_DNS_NAMES=localhost",
		"--env", "DOCKER_STEPCA_INIT_PASSWORD="+stockPassword, stockImage)
	if err != nil {
		t.Fatalf("start step-ca: %v", err)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _, _ = docker(t, "rm", "--force", id) })
	port, err := docker(t, "port", id, "9000/tcp")
	if err != nil {
		t.Fatalf("step-ca port: %v", err)
	}
	address := strings.TrimSpace(strings.SplitN(string(port), "\n", 2)[0])
	step := stockStepCA{url: "https://localhost:" + address[strings.LastIndex(address, ":")+1:], password: []byte(stockPassword)}
	deadline := time.Now().Add(time.Minute)
	for {
		if step.rootPEM, err = docker(t, "exec", id, "cat", "certs/root_ca.crt"); err == nil {
			transport, err := mtls.HTTPTransportForServerName(step.rootPEM, "localhost")
			if err != nil {
				t.Fatal(err)
			}
			step.client = &http.Client{Transport: transport, Timeout: 20 * time.Second}
			var provisioners struct {
				Provisioners []struct {
					EncryptedKey string `json:"encryptedKey"`
				} `json:"provisioners"`
			}
			if json.Unmarshal(step.get(t, "/provisioners"), &provisioners) == nil && len(provisioners.Provisioners) == 1 {
				step.key = []byte(provisioners.Provisioners[0].EncryptedKey)
				return step
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("step-ca did not become ready: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (s stockStepCA) get(t *testing.T, path string) []byte {
	t.Helper()
	resp, err := s.client.Get(s.url + path)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func (s stockStepCA) config() smallstep.Config {
	return smallstep.Config{Name: "smallstep", BaseURL: s.url, ProvisionerName: "admin",
		ProvisionerKey: s.key, ProvisionerPassword: s.password}
}

// Issue, renew, revoke and the root fetch against step-ca exactly as it is
// installed: its EC P-256 JWK provisioner and its default claims.
func TestStockStepCA(t *testing.T) {
	step := startStockStepCA(t)
	plugin := smallstep.New(step.config(), smallstep.WithHTTPClient(step.client))
	ctx := context.Background()
	request := ca.IssueRequest{TenantID: "t1", CSR: smallstepCSR(t, "svc.stock.test"), DNSNames: []string{"svc.stock.test"}, TTL: 15 * time.Minute}

	var serials []string
	for _, operation := range []string{"issue", "renew"} {
		cert, err := plugin.Issue(ctx, request)
		if err != nil {
			t.Fatalf("%s: %v", operation, err)
		}
		info, err := certinfo.Inspect(cert.CertificatePEM)
		if err != nil {
			t.Fatal(err)
		}
		if lifetime := info.NotAfter.Sub(info.NotBefore); lifetime != 15*time.Minute {
			t.Fatalf("%s: lifetime %s, want the 15m that was asked for", operation, lifetime)
		}
		leaf, err := certinfo.LeafDER(cert.CertificatePEM)
		if err != nil {
			t.Fatal(err)
		}
		if err := crypto.VerifyCertificateChainLinks(append([][]byte{leaf}, stockChain(t, cert.CertificatePEM, step.get(t, "/roots.pem"))...), time.Now()); err != nil {
			t.Fatalf("%s: the chain does not end at step-ca's published root: %v", operation, err)
		}
		serials = append(serials, cert.Serial)
	}
	if serials[0] == serials[1] {
		t.Fatal("the renewal is the same certificate")
	}
	for range 2 {
		if err := ca.RevokeThrough(ctx, plugin, ca.RevokeRequest{TenantID: "t1", Serial: serials[0], ReasonCode: 1}); err != nil {
			t.Fatalf("revoke: %v", err)
		}
	}

	long := request
	long.TTL = 48 * time.Hour
	_, err := plugin.Issue(ctx, long)
	if text := ca.AnswerText(err); !strings.Contains(text, "maximum certificate duration") {
		t.Fatalf("step-ca's own refusal did not reach the caller: %q (%v)", text, err)
	}
	unknown := step.config()
	unknown.ProvisionerName = "nobody"
	_, err = smallstep.New(unknown, smallstep.WithHTTPClient(step.client)).Issue(ctx, request)
	var answered *ca.AnsweredError
	if !errors.As(err, &answered) || !strings.Contains(answered.Text, "Check provisioner_name") {
		t.Fatalf("a refused token was not explained: %v", err)
	}
}

// stockChain is the DER of the intermediate that came with the leaf and of the
// published root.
func stockChain(t *testing.T, chainPEM, rootsPEM []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for i, der := range pemBlocks(append(append([]byte(nil), chainPEM...), rootsPEM...)) {
		if i > 0 {
			out = append(out, der)
		}
	}
	return out
}

func pemBlocks(data []byte) [][]byte {
	var out [][]byte
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return out
		}
		out, data = append(out, block.Bytes), rest
	}
}

// The connection check against the stock program: every step passes with the
// provisioner as installed, and a wrong name or password says so.
func TestStockStepCACheck(t *testing.T) {
	step := startStockStepCA(t)
	check := func(cfg smallstep.Config) []ca.CheckStep {
		return smallstep.New(cfg, smallstep.WithHTTPClient(step.client)).Check(context.Background())
	}
	for _, found := range check(step.config()) {
		if !found.OK {
			t.Fatalf("check of an installed step-ca failed at %s: %s", found.Name, found.Detail)
		}
	}
	for name, change := range map[string]func(*smallstep.Config){
		"wrong name":     func(c *smallstep.Config) { c.ProvisionerName = "nobody" },
		"wrong password": func(c *smallstep.Config) { c.ProvisionerPassword = []byte("not it") },
	} {
		cfg := step.config()
		change(&cfg)
		steps := check(cfg)
		if len(steps) == 0 || steps[len(steps)-1].OK {
			t.Fatalf("%s: the check passed: %+v", name, steps)
		}
	}
}
