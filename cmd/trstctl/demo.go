// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/server"
)

// Single-box demo mode: the control plane starts a colocated host agent (A5).
//
// Evaluating this product needs two installs — a control plane and an agent —
// and until you have both, nothing the product is FOR can be demonstrated. No
// deploy executes, no endpoint verifies, no renewal lands on a host. The whole
// wedge is the agent doing work in the estate, so a single-box evaluation that
// omits the agent evaluates the part that does not matter.
//
// This is also the cheapest defense against the defect this program keeps
// finding. Six times now a capability has been complete, tested and unreachable
// from the running binary, and every one of them would have been obvious the
// first time somebody drove it end to end on one machine. `--demo` makes that
// one command.
//
// The agent is EXEC'd, never linked. cmd/trstctl-agent must not link the
// control plane — docs/agent_binary_import_boundary_test.go pins it — and
// importing the agent here to save a process would put the two on the same
// side of a boundary the product's whole architecture rests on. Two binaries
// talking over the real channel is also what a real deployment does, so the
// demo exercises the actual path rather than a convenient shortcut.

// demoAgentBinary is the sibling executable name looked up next to this one.
const demoAgentBinary = "trstctl-agent"

// demoAgentName is the colocated agent's identity. Its key and certificate persist across restarts.
const demoAgentName = "demo-host-agent"

// ApplyDemoDefaults turns on what a single-box demo needs, and reports what it
// changed so the operator is never guessing which settings are theirs.
//
// The agent channel is OFF by default and the claimable-job allowlist is EMPTY
// by default — both correct, both fail-closed, and both fatal to a demo: with
// the channel off the agent has nothing to dial, and with no claimable kinds the
// job ledger is served but hands nothing out, so the agent enrolls successfully
// and then sits there doing nothing. That is the most misleading possible demo,
// because it looks like it is working.
//
// These are forced ONLY under --demo, and every change is logged. A flag that
// silently rewrites an operator's configuration would be worse than one that
// refuses.
func ApplyDemoDefaults(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	var changed []string
	if !cfg.AgentChannel.Enabled {
		cfg.AgentChannel.Enabled = true
		changed = append(changed, "agent_channel.enabled=true (the colocated agent has nothing to dial otherwise)")
	}
	if len(cfg.AgentChannel.ClaimableJobKinds) == 0 {
		// A conservative set: the read-only and host-local kinds a one-box demo
		// can actually complete. Deliberately NOT connector.deploy — a demo
		// should not mutate an appliance nobody meant to point it at.
		cfg.AgentChannel.ClaimableJobKinds = []string{"discovery.run", "endpoint.verify", "connector.test"}
		changed = append(changed, "agent_channel.claimable_job_kinds=[discovery.run endpoint.verify connector.test] "+
			"(an empty allowlist serves the ledger and hands out nothing, so the agent would enroll and idle)")
	}
	return changed
}

// demoDialAddr turns a listen address into one the colocated agent can dial.
func demoDialAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = ":9443" // the shipped default the fleet manifests point agents at
	}
	host, port, err := net.SplitHostPort(addr)
	if err == nil && (host == "" || net.ParseIP(host).IsUnspecified()) {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return addr
}

// runDemoAgent supervises a colocated agent for the lifetime of ctx.
//
// It waits for the control plane to answer, mints a host-role bootstrap token
// through the SERVED API rather than reaching into the store, writes it to a
// 0600 file, and execs the sibling agent binary.
//
// Every failure here is fatal to the process, and that is deliberate. `--demo`
// is an explicit request for a colocated agent; a run that serves the control
// plane and silently omits the agent looks like it worked, and "looks like it
// worked" is the exact failure mode this flag exists to prevent. Refusing
// loudly, naming what was missing, is the honest outcome.
func runDemoAgent(ctx context.Context, cfg *config.Config, bound string, issue func(context.Context) ([]byte, error), getenv func(string) string, stderr io.Writer) error {
	binary, err := demoAgentPath()
	if err != nil {
		return err
	}
	local := *cfg
	local.Server.Addr, err = netsec.CanonicalLocalTCPAddress(demoDialAddr(bound))
	if err != nil {
		return fmt.Errorf("demo requires a loopback or wildcard server listener: %w", err)
	}
	base, err := demoBaseURL(&local)
	if err != nil {
		return err
	}
	dir := filepath.Join(filepath.Dir(cfg.Setup.LinkFile), "demo-agent")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		return err
	}
	key, cert := filepath.Join(dir, "agent.key"), filepath.Join(dir, "agent.crt")
	have, err := demoHasIdentity(key, cert)
	if err != nil {
		return err
	}
	name := cfg.AgentChannel.ServerName
	if name == "" {
		name = "localhost"
	}
	args := []string{"--enroll-url", base, "--server", demoDialAddr(cfg.AgentChannel.Addr),
		"--server-name", name, "--name", demoAgentName, "--key", key, "--cert", cert,
		"--ca-bundle", server.AgentCACertFile(cfg), "--relay-claim"}
	trust := cfg.Server.TLS.CertFile
	if cfg.Server.TLS.Mode == config.TLSInternal {
		trust = cfg.Server.TLS.InternalTrustFile
	}
	if cfg.Server.TLS.Mode == config.TLSDisabled {
		args = append(args, "--allow-insecure-loopback-enrollment")
	} else {
		args = append(args, "--enroll-ca-bundle", trust)
	}
	client, err := demoReadyClient(ctx, base, trust, cfg.Server.TLS.Mode)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	if !have {
		tokenDir, err := os.MkdirTemp(dir, "bootstrap-")
		if err != nil {
			return err
		}
		tokenPath := filepath.Join(tokenDir, "bootstrap.token")
		defer func() { _ = os.Remove(tokenPath); _ = os.Remove(tokenDir) }()
		apiToken := []byte(strings.TrimSpace(getenv("TRSTCTL_DEMO_API_TOKEN")))
		if len(apiToken) == 0 {
			apiToken, err = issue(ctx)
			if err != nil {
				return fmt.Errorf("get local enrollment permission: %w", err)
			}
		}
		token, err := mintDemoEnrollmentToken(ctx, client, base, apiToken)
		secret.Wipe(apiToken)
		if err != nil {
			return fmt.Errorf("mint agent enrollment token: %w", err)
		}
		// secretfile.Create applies 0o600 or the platform's owner-only ACL.
		err = secretfile.Create(tokenPath, token)
		secret.Wipe(token)
		if err != nil {
			return fmt.Errorf("write bootstrap token: %w", err)
		}
		args = append(args, "--bootstrap-token-file", tokenPath)
	}
	cmd := exec.CommandContext(ctx, binary, args...) // #nosec G204 -- sibling or locally installed agent, with fixed options (CWE-78)
	// The host agent does not need the server's database or signer credentials.
	cmd.Env = []string{}
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "TMP", "TEMP", "SystemRoot", "LOCALAPPDATA", "USERPROFILE"} {
		if value := os.Getenv(key); value != "" {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Stdout, cmd.Stderr = stderr, stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start agent: %w", err)
	}
	_, _ = fmt.Fprintf(stderr, "demo: colocated host agent started (pid %d)\n", cmd.Process.Pid)
	return cmd.Wait()
}

// A partial identity must never authorize a replacement enrollment.
func demoHasIdentity(key, cert string) (bool, error) {
	var count int
	for _, path := range []string{key, cert} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("invalid demo identity file %s", path)
		}
		count++
	}
	if count == 1 {
		return false, errors.New("incomplete demo identity: restore the matching agent key and certificate")
	}
	return count == 2, nil
}

// demoAgentPath resolves the sibling agent binary.
func demoAgentPath() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("demo: locate this executable: %w", err)
	}
	exeName := demoAgentBinary
	if runtime.GOOS == "windows" {
		exeName += ".exe"
	}
	candidate := filepath.Join(filepath.Dir(self), exeName)
	if _, err := os.Stat(candidate); err == nil {
		return candidate, nil
	}
	// Fall back to PATH before giving up, so `go run` and a dev shell both work.
	if found, err := exec.LookPath(demoAgentBinary); err == nil {
		return found, nil
	}
	return "", fmt.Errorf(
		"demo: no %s binary beside %s or on PATH. --demo starts a colocated host agent and "+
			"cannot without one; build it with `make build` (which writes both binaries to ./bin) "+
			"and run the server from there", demoAgentBinary, filepath.Dir(self))
}

// demoBaseURL is the local address the agent dials.
func demoBaseURL(cfg *config.Config) (string, error) {
	if cfg == nil || strings.TrimSpace(cfg.Server.Addr) == "" {
		return "", errors.New("demo: no server address is configured for the agent to dial")
	}
	addr := cfg.Server.Addr
	// A bare ":8080" is a listen address, not a dial address.
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	scheme := "https"
	if cfg.Server.TLS.Mode == config.TLSDisabled || cfg.Server.TLS.Mode == "off" || cfg.Server.TLS.Mode == "" {
		scheme = "http"
	}
	return scheme + "://" + addr, nil
}

// Wait for the real listener to publish its trust file and answer before
// sending a credential. Startup can still fail while the listener is bound.
func demoReadyClient(ctx context.Context, base, trust, mode string) (*http.Client, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	var client *http.Client
	for {
		if client == nil {
			if mode == config.TLSDisabled {
				client = netsec.InsecureLoopbackEnrollmentClient()
			} else {
				pem, err := os.ReadFile(trust) // #nosec G304 -- this listener's configured public certificate (CWE-22)
				if err == nil {
					client, err = mtls.LoopbackProbeClient(10*time.Second, pem)
				}
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					return nil, err
				}
			}
			if client != nil {
				client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			}
		}
		if client != nil {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/healthz", nil)
			if err != nil {
				return nil, err
			}
			resp, err := client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return client, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			if client != nil {
				client.CloseIdleConnections()
			}
			return nil, fmt.Errorf("wait for verified control plane at %s: %w", base, ctx.Err())
		case <-ticker.C:
		}
	}
}

// mintDemoEnrollmentToken asks the SERVED API for a host-role bootstrap token.
//
// Through the API on purpose. Reaching into the store would let the demo work
// while the served enrollment path was broken, which is precisely the class of
// bug a single-box demo exists to surface.
func mintDemoEnrollmentToken(ctx context.Context, client *http.Client, base string, apiToken []byte) ([]byte, error) {
	body, err := json.Marshal(map[string]any{"roles": []string{"host"}, "allowed_identity": demoAgentName, "require_unused_identity": true})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/agents/enrollment-tokens",
		bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(apiToken))
	req.Header.Set("Idempotency-Key", uuid.NewString())
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	defer secret.Wipe(payload)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("enrollment-token request returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Token secret.JSONBytes `json:"token"`
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		secret.Wipe(out.Token)
		return nil, fmt.Errorf("decode enrollment token: %w", err)
	}
	if len(bytes.TrimSpace(out.Token)) == 0 {
		secret.Wipe(out.Token)
		return nil, errors.New("enrollment-token response carried no token")
	}
	return out.Token, nil
}
