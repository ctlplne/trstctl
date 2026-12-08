// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

// First-boot signer trust, single-binary (child) mode.
//
// The control plane holds a sealed AGID reachability-verdict key and the isolated
// signer must pin its public half before the signer will accept anything signed
// with it. In child mode both processes already run under one OS account over one
// key store, so the control plane does what the operator would do by hand: it
// writes the public key into a binding file and runs the SIGNER'S OWN one-shot
// command (trstctl-signer --agid-provision-trust). The signer binary validates the
// binding and writes the trust itself. There is no signer RPC that writes trust
// (AN-4) and the control plane never writes the signer's trust files.
//
// It happens only for first provisioning. If the signer already holds trust for
// the key and it differs, the signer answers "already bound to another authority"
// and startup stops, exactly as without this feature.

const (
	// autoTrustOneShotTimeout bounds the signer one-shot; it reads and writes two
	// tiny files, so this is generous.
	autoTrustOneShotTimeout = 30 * time.Second
	// autoTrustReceiptFile is the control plane's own record that it provisioned
	// trust, kept beside its sealed verdict key. It carries the key's fingerprint
	// and the tenants whose history already holds the audit event.
	autoTrustReceiptFile = "agid-control-plane/reachability-trust-auto-provisioned.json"
	// autoTrustStderrBytes caps the signer stderr surfaced in an error.
	autoTrustStderrBytes = 2048
)

var autoTrustEventNamespace = uuid.MustParse("5b0c7f0e-6d2e-5c1a-9f7e-3a1c2b4d6e80")

// signerTrustOneShot runs the sibling signer binary's one-shot trust command.
type signerTrustOneShot struct {
	signerBin     string
	keyStoreDir   string
	allowInsecure bool
	timeout       time.Duration
}

// newChildSignerTrustOneShot returns the first-boot trust step for a child-mode
// deployment, or nil when it is not wanted: external mode, or signer.auto_trust
// set to "off".
func newChildSignerTrustOneShot(cfg *config.Config) (*signerTrustOneShot, error) {
	if cfg.Signer.Mode == config.SignerExternal || cfg.Signer.AutoTrust == config.SignerAutoTrustOff {
		return nil, nil
	}
	bin, err := siblingBinary("trstctl-signer")
	if err != nil {
		return nil, err
	}
	return &signerTrustOneShot{
		signerBin: bin, keyStoreDir: cfg.Signer.KeyStoreDir,
		allowInsecure: cfg.Signer.AllowInsecureDevNonLinux, timeout: autoTrustOneShotTimeout,
	}, nil
}

// Provision builds the public binding for the control plane's verdict key and
// has the signer binary install it. Only public material is written.
func (o *signerTrustOneShot) Provision(ctx context.Context, keyID string, publicDER []byte) error {
	dir, err := os.MkdirTemp("", "trstctl-agid-trust-")
	if err != nil {
		return fmt.Errorf("stage AGID trust binding: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	binding, err := json.Marshal(map[string]string{
		"kind": "reachability_key", "key_id": keyID,
		"public_key_pem": string(crypto.MarshalPublicKeyPEM(publicDER)),
	})
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "binding.json")
	if err := os.WriteFile(path, append(binding, '\n'), 0o600); err != nil {
		return fmt.Errorf("stage AGID trust binding: %w", err)
	}
	return runSignerTrustOneShot(ctx, o.signerBin, o.keyStoreDir, path, o.allowInsecure, o.timeout)
}

// runSignerTrustOneShot starts the signer binary once with its documented
// --agid-provision-trust flag. No secret is on the command line: the binding is
// a public key and the signer takes its key store by path.
func runSignerTrustOneShot(ctx context.Context, signerBin, keyStoreDir, bindingPath string, allowInsecure bool, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{"--keystore", keyStoreDir, "--agid-provision-trust=" + bindingPath}
	if allowInsecure {
		args = append(args, "--allow-insecure-dev-nonlinux")
	}
	cmd := exec.CommandContext(ctx, signerBin, args...) // #nosec G204 -- the sibling trstctl-signer binary with fixed flags and a control-plane-built public binding; no shell (CWE-78)
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buffer: &stderr, remaining: autoTrustStderrBytes}
	err := cmd.Run()
	if ctx.Err() != nil {
		return fmt.Errorf("signer trust one-shot timed out after %s: %w", timeout, ctx.Err())
	}
	if err != nil {
		if reason := string(bytes.TrimSpace(stderr.Bytes())); reason != "" {
			return fmt.Errorf("signer trust one-shot failed: %w: %s", err, reason)
		}
		return fmt.Errorf("signer trust one-shot failed: %w", err)
	}
	return nil
}

// autoTrustReachabilityKeys wraps the signer client the AGID outbox uses. It
// changes nothing except for one signer answer: "no trust has ever been
// provisioned for this key". Then it runs the one-shot, records a receipt and
// retries once. Every other answer, including a key that conflicts with trust the
// signer already holds, passes through untouched and stops startup.
type autoTrustReachabilityKeys struct {
	editionseam.AgentReachabilityKeyProvisioner
	oneShot  *signerTrustOneShot
	floorDir string
	logger   *slog.Logger
	// run is the one-shot; tests replace it.
	run func(context.Context, string, []byte) error
}

func newAutoTrustReachabilityKeys(inner editionseam.AgentReachabilityKeyProvisioner, oneShot *signerTrustOneShot, floorDir string, logger *slog.Logger) editionseam.AgentReachabilityKeyProvisioner {
	if inner == nil || oneShot == nil || floorDir == "" {
		return inner
	}
	return &autoTrustReachabilityKeys{AgentReachabilityKeyProvisioner: inner, oneShot: oneShot, floorDir: floorDir, logger: logger, run: oneShot.Provision}
}

func (a *autoTrustReachabilityKeys) ProvisionAgentReachabilityKey(ctx context.Context, keyID string, publicDER []byte) error {
	err := a.AgentReachabilityKeyProvisioner.ProvisionAgentReachabilityKey(ctx, keyID, publicDER)
	if err == nil || !signing.IsAgentTrustUnprovisioned(err) {
		return err
	}
	if runErr := a.run(ctx, keyID, publicDER); runErr != nil {
		return fmt.Errorf("%w (automatic first-boot signer trust failed: %v; fix that, or set signer.auto_trust=off and run the manual signer-operator step)", err, runErr)
	}
	receipt := autoTrustReceipt{KeyID: keyID, Fingerprint: crypto.SHA256Hex(publicDER), ProvisionedAt: time.Now().UTC()}
	if prior, found, readErr := readAutoTrustReceipt(a.floorDir); readErr == nil && found && prior.Fingerprint == receipt.Fingerprint {
		// The same key's trust file was removed and is being restored: keep the
		// original record so tenants that hold the event are not recorded twice.
		receipt = prior
	}
	if err := writeAutoTrustReceipt(a.floorDir, receipt); err != nil {
		return fmt.Errorf("record automatic signer trust: %w", err)
	}
	if a.logger != nil {
		a.logger.Info("signer trust provisioned automatically for the AGID verdict key (single binary)",
			slog.String("key_id", keyID), slog.String("fingerprint", crypto.SHA256Hex(publicDER)))
	}
	// The signer reads trust from disk on every call, so the running child
	// sees it without a restart; confirm by asking again.
	return a.AgentReachabilityKeyProvisioner.ProvisionAgentReachabilityKey(ctx, keyID, publicDER)
}

// autoTrustReceipt is public bookkeeping: the key, its fingerprint, when the
// trust was installed and which tenants' histories hold the audit event.
type autoTrustReceipt struct {
	KeyID         string    `json:"key_id"`
	Fingerprint   string    `json:"fingerprint"`
	ProvisionedAt time.Time `json:"provisioned_at"`
	Recorded      []string  `json:"recorded_tenants,omitempty"`
}

func readAutoTrustReceipt(floorDir string) (autoTrustReceipt, bool, error) {
	var r autoTrustReceipt
	root, err := os.OpenRoot(floorDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return r, false, nil
		}
		return r, false, err
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(autoTrustReceiptFile)
	if errors.Is(err, os.ErrNotExist) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if err := json.Unmarshal(raw, &r); err != nil || r.KeyID == "" || r.Fingerprint == "" || r.ProvisionedAt.IsZero() {
		return autoTrustReceipt{}, false, errors.New("signer trust receipt is unreadable")
	}
	return r, true, nil
}

func writeAutoTrustReceipt(floorDir string, r autoTrustReceipt) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	path := filepath.Join(floorDir, autoTrustReceiptFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".trust-receipt-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// recordAutoProvisionedTrust writes the signer.trust.auto_provisioned audit event
// into the history of every tenant that does not hold it yet.
//
// Every event has a tenant (AN-1), so there is no tenant-less record. A fresh
// install has no tenant at the moment its trust is provisioned; the receipt keeps
// the fact until a tenant exists, and the next start records it. The event ID is
// derived from the tenant and the key fingerprint, and the receipt remembers who
// has it, so a later start writes nothing.
func recordAutoProvisionedTrust(ctx context.Context, st *store.Store, log *events.Log, floorDir string) error {
	if floorDir == "" {
		return nil
	}
	receipt, found, err := readAutoTrustReceipt(floorDir)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	tenants, err := st.ListTenants(ctx)
	if err != nil {
		return fmt.Errorf("list tenants for the signer trust event: %w", err)
	}
	payload, err := json.Marshal(projections.SignerTrustAutoProvisioned{
		KeyID: receipt.KeyID, Fingerprint: receipt.Fingerprint, Mode: config.SignerChild,
	})
	if err != nil {
		return err
	}
	proj := projections.New(st, projections.WithCanonicalEventSource(log))
	changed := false
	for _, tenant := range tenants {
		if slices.Contains(receipt.Recorded, tenant.TenantID) {
			continue
		}
		stored, err := log.Append(ctx, events.Event{
			ID:       uuid.NewSHA1(autoTrustEventNamespace, []byte(tenant.TenantID+"\x1f"+receipt.Fingerprint)).String(),
			Type:     projections.EventSignerTrustAutoProvisioned,
			TenantID: tenant.TenantID, Time: receipt.ProvisionedAt.UTC(), SchemaVersion: 1, Data: payload,
		})
		if err != nil {
			return fmt.Errorf("record signer trust event for tenant %s: %w", tenant.TenantID, err)
		}
		if err := proj.Apply(ctx, stored); err != nil {
			return fmt.Errorf("project signer trust event for tenant %s: %w", tenant.TenantID, err)
		}
		receipt.Recorded = append(receipt.Recorded, tenant.TenantID)
		changed = true
	}
	if !changed {
		return nil
	}
	return writeAutoTrustReceipt(floorDir, receipt)
}
