// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/crypto"
)

// agentTrustBinding is public, operator-reviewed material. The signer process
// never accepts a new binding over its RPC transport; this one-shot command
// must run with access to the signer's local trust floor.
type agentTrustBinding struct {
	Kind         string `json:"kind"`
	TenantID     string `json:"tenant_id,omitempty"`
	KeyID        string `json:"key_id"`
	PublicKeyPEM string `json:"public_key_pem"`
	AuthRef      string `json:"auth_ref,omitempty"`
	Method       string `json:"method,omitempty"`
}

func runAgentTrustProvision(path, floorDir string) error {
	if path == "" || floorDir == "" {
		return errors.New("AGID trust provisioning requires an input JSON and signer --keystore")
	}
	f, err := os.Open(path) // #nosec G304 -- explicit operator-selected public input
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return errors.New("AGID trust binding must be a regular JSON file at most 1 MiB")
	}
	dec := json.NewDecoder(io.LimitReader(f, 1<<20))
	dec.DisallowUnknownFields()
	var binding agentTrustBinding
	if err := dec.Decode(&binding); err != nil {
		return fmt.Errorf("decode AGID trust binding: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("AGID trust binding has trailing data or exceeds 1 MiB")
	}
	return applyAgentTrustBinding(binding, floorDir)
}

// applyAgentTrustBinding validates a decoded binding's key and writes the trust
// into the signer-local floor. Both one-shot entry points end here, so a binding
// built from a PEM file is held to exactly the checks a JSON binding is.
func applyAgentTrustBinding(binding agentTrustBinding, floorDir string) error {
	for _, value := range []string{binding.KeyID, binding.TenantID, binding.AuthRef, binding.Method} {
		if value != strings.TrimSpace(value) {
			return errors.New("AGID trust binding contains a non-canonical identifier")
		}
	}
	if binding.KeyID == "" {
		return errors.New("AGID trust binding requires key_id")
	}
	public, err := crypto.ParsePublicKeyPEM([]byte(binding.PublicKeyPEM))
	if err != nil {
		return fmt.Errorf("AGID trust binding public key: %w", err)
	}
	ctx := context.Background()
	switch binding.Kind {
	case "root_anchor":
		if binding.TenantID == "" || binding.AuthRef == "" || binding.Method != "" {
			return errors.New("root anchor needs tenant_id and auth_ref, and no method")
		}
		store := delegation.NewDurableAnchorStore(floorDir)
		if err := store.ProvisionAgentRootAnchor(ctx, binding.TenantID, binding.KeyID, public.DER, binding.AuthRef); err != nil {
			return err
		}
		readDER, readAuthRef, err := store.ReadAgentRootAnchor(ctx, binding.TenantID, binding.KeyID)
		if err != nil || !bytes.Equal(readDER, public.DER) || readAuthRef != binding.AuthRef {
			return errors.New("AGID root-anchor local readback differs")
		}
	case "attestor":
		if binding.TenantID == "" || binding.Method == "" || binding.AuthRef != "" {
			return errors.New("attestor needs tenant_id and method, and no auth_ref")
		}
		store := delegation.NewDurableAttestationTrustStore(floorDir)
		if err := store.ProvisionAgentAttestor(ctx, binding.TenantID, binding.KeyID, public.DER, binding.Method); err != nil {
			return err
		}
		readDER, readMethod, err := store.ReadAgentAttestor(ctx, binding.TenantID, binding.KeyID)
		if err != nil || !bytes.Equal(readDER, public.DER) || readMethod != binding.Method {
			return errors.New("AGID attestor local readback differs")
		}
	case "reachability_key":
		if binding.TenantID != "" || binding.AuthRef != "" || binding.Method != "" {
			return errors.New("reachability key needs only key_id and public_key_pem")
		}
		store := delegation.NewDurableReachabilityTrustStore(floorDir)
		if err := store.PutVerdictSigner(ctx, binding.KeyID, public.DER); err != nil {
			return err
		}
		readDER, err := store.ReadVerdictSigner(ctx, binding.KeyID)
		if err != nil || !bytes.Equal(readDER, public.DER) {
			return errors.New("AGID reachability-key local readback differs")
		}
	default:
		return errors.New("AGID trust binding kind must be root_anchor, attestor, or reachability_key")
	}
	return nil
}

// verdictPEMPollInterval is how often --agid-provision-wait looks for the file.
const verdictPEMPollInterval = 500 * time.Millisecond

// maxVerdictPEMBytes bounds the exported public key file: one SubjectPublicKeyInfo PEM.
const maxVerdictPEMBytes = 64 << 10

// runVerdictPEMProvision installs the control plane's exported public verdict
// key as the signer's reachability trust. It is the same one-shot as
// --agid-provision-trust for a reachability_key binding; the signer builds the
// binding itself from the PEM, so a deployment whose signer image has no shell
// or scripting runtime (the Compose signer-init service) needs nothing else. It
// reads a file and writes the signer's own trust floor; no RPC is involved.
func runVerdictPEMProvision(pemPath, keyID, floorDir string, wait time.Duration) error {
	if pemPath == "" || keyID == "" || floorDir == "" {
		return errors.New("AGID verdict provisioning requires --agid-provision-verdict-pem, --agid-verdict-key-id and --keystore")
	}
	if wait < 0 || wait > 10*time.Minute {
		return errors.New("--agid-provision-wait must be between 0 and 10m")
	}
	deadline := time.Now().Add(wait)
	for {
		raw, err := readVerdictPEM(pemPath)
		if err == nil {
			return explainVerdictConflict(applyAgentTrustBinding(agentTrustBinding{Kind: "reachability_key", KeyID: keyID, PublicKeyPEM: string(raw)}, floorDir), pemPath)
		}
		if !errors.Is(err, os.ErrNotExist) || !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(verdictPEMPollInterval)
	}
}

// explainVerdictConflict says what a refusal to replace the signer's trusted
// verdict key means and what to do. After a restore the signer's key store and
// the control plane's own verdict key must come from the same backup; the signer
// never takes another key on its own, so a running installation stays protected.
func explainVerdictConflict(err error, pemPath string) error {
	if !errors.Is(err, delegation.ErrReachabilityTrustConflict) {
		return err
	}
	return fmt.Errorf("%w. The signer already trusts another verdict key than the one in %s. "+
		"After a restore, the control plane's verdict key comes with the backup (the control-plane-keys part); restore from a backup that holds it. "+
		"Only if that backup is gone, stop the signer, delete agid-reach-verdict-keys/agentid-reach-verdict.der in its key store, and run this command again", err, pemPath)
}

// readVerdictPEM reads the exported public key from a regular file, or from
// standard input when path is "-" (a signer container with no shell and a
// read-only root takes the reviewed PEM through `kubectl exec -i`).
func readVerdictPEM(path string) ([]byte, error) {
	if path == "-" {
		return readBoundedVerdictPEM(os.Stdin)
	}
	f, err := os.Open(path) // #nosec G304 -- explicit operator-selected public input
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxVerdictPEMBytes {
		return nil, errors.New("AGID verdict public key must be a non-empty regular PEM file of at most 64 KiB")
	}
	return readBoundedVerdictPEM(f)
}

func readBoundedVerdictPEM(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxVerdictPEMBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > maxVerdictPEMBytes {
		return nil, errors.New("AGID verdict public key must be a non-empty PEM of at most 64 KiB")
	}
	return raw, nil
}
