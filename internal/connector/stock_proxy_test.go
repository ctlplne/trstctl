// SPDX-License-Identifier: BUSL-1.1

package connector_test

import (
	"context"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/caddy"
	"trstctl.com/trstctl/internal/connector/haproxy"
	"trstctl.com/trstctl/internal/connector/traefik"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// The file connectors of three proxies against the proxies themselves, each in
// its official image. It needs Docker and the images; without them it skips.

const (
	stockCaddy   = "caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
	stockHAProxy = "haproxy@sha256:eafff59d618230cbbfac285637a1d4e8320b44f36d5fafde41926e86b2bb126e"
	stockTraefik = "traefik@sha256:6b9cbca6fac42ab0075f5437d8dc1685cfd188626d8d515839ea94f8b6271c42"
)

// containerOps writes into the directory the container sees at /lab and runs
// the connector's commands in the container.
type containerOps struct {
	dir, name string
	command   func(name string, args []string) []string
}

func (o containerOps) host(path string) string {
	return filepath.Join(o.dir, strings.TrimPrefix(path, "/lab/"))
}
func (containerOps) Send(string, []byte) error { return errors.New("no network target") }
func (o containerOps) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(o.host(path)) // #nosec G304 -- the test's own directory (CWE-22)
}
func (o containerOps) WriteFile(path string, data []byte) error {
	return os.WriteFile(o.host(path), data, 0o644) // #nosec G306 -- the server's own user reads it (CWE-276)
}
func (o containerOps) Exec(name string, args []string) error {
	argv := append([]string{"exec", "-w", "/lab", o.name}, o.command(name, args)...)
	out, err := exec.Command("docker", argv...).CombinedOutput() // #nosec G204 -- fixed test operations (CWE-78)
	if err != nil {
		return errors.New(string(out))
	}
	return nil
}

func dockerRun(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() // #nosec G204 -- fixed test operations (CWE-78)
	if err != nil {
		t.Fatalf("docker %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func waitForChain(t *testing.T, addr string, want []byte) {
	t.Helper()
	leaf := connector.CertificateFingerprint(want)
	var last string
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		res, err := tlsprobe.Probe(t.Context(), addr, tlsprobe.WithTimeout(2*time.Second))
		if err != nil {
			last = err.Error()
			continue
		}
		last = "another certificate, or no issuer"
		if len(res.PeerCertificates) == 2 && connector.CertificateFingerprint(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: res.PeerCertificates[0]})) == leaf {
			return
		}
	}
	t.Fatalf("the server at %s does not serve the delivered chain: %s", addr, last)
}

func TestFileConnectorsAgainstStockProxies(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("docker is required: %v", err)
	}
	issuer, err := certtest.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	pair := func() ([]byte, []byte) {
		chain, key, err := issuer.Server("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		return chain, key
	}
	for _, tc := range []struct {
		name, image string
		files       map[string]string
		run         []string
		first       []string // the files the server starts with
		build       func() connector.Connector
		command     func(name string, args []string) []string
	}{
		{
			name: "caddy", image: stockCaddy,
			files: map[string]string{"Caddyfile": "{\n\tauto_https off\n\tdefault_sni 127.0.0.1\n\tfallback_sni 127.0.0.1\n}\nhttps://127.0.0.1:8443 {\n\tbind 0.0.0.0\n\ttls /lab/site.crt /lab/site.key\n\trespond ok\n}\n"},
			run:   []string{"caddy", "run", "--config", "/lab/Caddyfile", "--adapter", "caddyfile"},
			first: []string{"site.crt", "site.key"},
			build: func() connector.Connector { return caddy.New("/lab/site.crt", "/lab/site.key") },
			command: func(name string, args []string) []string {
				return append([]string{name}, args...)
			},
		},
		{
			name: "haproxy", image: stockHAProxy,
			files: map[string]string{"haproxy.cfg": "global\n\tmaster-worker\ndefaults\n\tmode http\n\ttimeout client 5s\n\ttimeout connect 5s\n\ttimeout server 5s\n" +
				"frontend tls\n\tbind :8443 ssl crt /lab/site.pem\n\thttp-request return status 200\n"},
			run:   []string{"haproxy", "-W", "-f", "/lab/haproxy.cfg"},
			first: []string{"site.pem"},
			build: func() connector.Connector {
				return haproxy.New("/lab/site.pem", "/lab/haproxy.cfg", haproxy.WithReloadCommand("kill", "-USR2", "1"))
			},
			command: func(name string, args []string) []string { return append([]string{name}, args...) },
		},
		{
			name: "traefik", image: stockTraefik,
			files: map[string]string{"dynamic.yml": "tls:\n  stores:\n    default:\n      defaultCertificate:\n        certFile: /lab/site.crt\n        keyFile: /lab/site.key\n" +
				"http:\n  routers:\n    lab:\n      rule: PathPrefix(`/`)\n      entryPoints: [tls]\n      service: noop@internal\n      tls: {}\n"},
			run:   []string{"traefik", "--entrypoints.tls.address=:8443", "--providers.file.filename=/lab/dynamic.yml"},
			first: []string{"site.crt", "site.key"},
			build: func() connector.Connector {
				return traefik.New("/lab/site.crt", "/lab/site.key", traefik.WithDynamicConfigPath("/lab/dynamic.yml"))
			},
			command: func(name string, args []string) []string { return append([]string{name}, args...) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if out, err := exec.Command("docker", "image", "inspect", tc.image).CombinedOutput(); err != nil { // #nosec G204 -- fixed test image (CWE-78)
				t.Skipf("the image %s is not here: %s", tc.image, out)
			}
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- the server's own user reads the files (CWE-276)
				t.Fatal(err)
			}
			chain, key := pair()
			initial := map[string][]byte{"site.crt": chain, "site.key": key, "site.pem": slices.Concat(chain, key)}
			for name, content := range tc.files {
				initial[name] = []byte(content)
			}
			for name, content := range initial {
				if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil { // #nosec G306 -- a throwaway key the server's user reads (CWE-276)
					t.Fatal(err)
				}
			}
			name := "appb-" + tc.name + "-" + filepath.Base(filepath.Dir(dir))
			args := append([]string{"run", "-d", "--name", name, "-p", "127.0.0.1::8443", "-v", dir + ":/lab", tc.image}, tc.run...)
			dockerRun(t, args...)
			t.Cleanup(func() {
				_ = exec.Command("docker", "rm", "-f", name).Run() // #nosec G204 -- the container this test made (CWE-78)
			})
			addr := strings.Split(dockerRun(t, "port", name, "8443/tcp"), "\n")[0]
			waitForChain(t, addr, chain)

			next, nextKey := pair()
			ops := containerOps{dir: dir, name: name, command: tc.command}
			if _, err := connector.Run(t.Context(), tc.build(), ops, connector.NewDeployment(tc.name, next, nextKey)); err != nil {
				t.Fatalf("deploy: %v\n%s", err, dockerRun(t, "logs", "--tail", "30", name))
			}
			waitForChain(t, addr, next)
		})
	}
}
