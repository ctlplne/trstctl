// SPDX-License-Identifier: BUSL-1.1

package vaultpki_test

import (
	"context"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca/vaultpki"
)

// The stock OpenBao server in its development mode.
const stockBaoImage = "openbao/openbao@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908"

// The connection check against the stock program names the role and the
// permission that a token is missing.
func TestStockOpenBaoCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the stock OpenBao container")
	}
	docker := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		out, err := exec.CommandContext(ctx, "docker", args...).Output() // #nosec G204 -- fixed Docker test-harness operations bounded by a context deadline (CWE-78)
		return strings.TrimSpace(string(out)), err
	}
	if _, err := docker("version", "--format", "{{.Server.Version}}"); err != nil {
		t.Skipf("docker is required to run the stock OpenBao: %v", err)
	}
	const root = "stock-root-token"
	id, err := docker("run", "--detach", "--rm", "--publish", "127.0.0.1::8200", stockBaoImage,
		"server", "-dev", "-dev-root-token-id="+root, "-dev-listen-address=0.0.0.0:8200")
	if err != nil {
		t.Fatalf("start OpenBao: %v", err)
	}
	t.Cleanup(func() { _, _ = docker("rm", "--force", id) })
	address, err := docker("port", id, "8200/tcp")
	if err != nil {
		t.Fatalf("OpenBao port: %v", err)
	}
	address = "http://" + strings.SplitN(address, "\n", 2)[0]
	bao := func(script string) (string, error) {
		return docker("exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", "-e", "BAO_TOKEN="+root, id, "sh", "-c", script)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		if _, err := bao("bao secrets enable pki"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("OpenBao did not become ready")
		}
		time.Sleep(500 * time.Millisecond)
	}
	token, err := bao(`bao write pki/root/generate/internal common_name=Stock ttl=48h >/dev/null &&
bao write pki/roles/web allowed_domains=stock.test allow_subdomains=true max_ttl=1h >/dev/null &&
echo 'path "pki/sign/web" { capabilities = ["update"] }' | bao policy write signer - >/dev/null &&
bao token create -policy=signer -field=token`)
	if err != nil || token == "" {
		t.Fatalf("configure OpenBao: %v", err)
	}
	check := func(role string, credential []byte) map[string]bool {
		plugin := vaultpki.New(vaultpki.Config{Name: "bao", BaseURL: address, Token: credential, Mount: "pki", Role: role},
			vaultpki.WithHTTPClient(&http.Client{Timeout: 10 * time.Second}))
		out := map[string]bool{}
		for _, step := range plugin.Check(context.Background()) {
			out[step.Name] = step.OK
		}
		return out
	}
	steps := check("web", []byte(token))
	if !steps["token"] || !steps["sign permission"] || steps["revoke permission"] {
		t.Fatalf("check with a token that may sign but not revoke: %v", steps)
	}
	if steps := check("nobody", []byte(root)); !steps["token"] || steps["role"] {
		t.Fatalf("check of a missing role: %v", steps)
	}
	if steps := check("web", []byte("not-a-token")); steps["token"] {
		t.Fatalf("a wrong token passed: %v", steps)
	}
}
