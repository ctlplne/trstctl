// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// Tenant sign approver (zero-trust operator mode).
//
// A tenant whose control plane is run by someone else runs this on its own
// side. It holds the approver private key and a policy file. For each
// signature the tenant's CA is asked to make, the control plane sends the
// content to be signed; this reads it, holds it to the policy, and answers
// with an approval only the tenant's key can make. The signer pins the
// matching public key and signs nothing for the tenant without one.

// signApproverPolicyFile is the policy as the tenant writes it.
type signApproverPolicyFile struct {
	TenantID            string   `json:"tenant_id"`
	KeyHandles          []string `json:"key_handles,omitempty"`
	AllowedDNSNames     []string `json:"allowed_dns_names,omitempty"`
	AllowedIPRanges     []string `json:"allowed_ip_ranges,omitempty"`
	AllowedURIPrefixes  []string `json:"allowed_uri_prefixes,omitempty"`
	MaxValidity         string   `json:"max_validity"`
	AllowCACertificates bool     `json:"allow_ca_certificates,omitempty"`
	AllowOCSPResponders bool     `json:"allow_ocsp_responders,omitempty"`
	AllowCRLs           bool     `json:"allow_crls,omitempty"`
	// ApprovalLifetime is how long one approval stays usable; default 1m.
	ApprovalLifetime string `json:"approval_lifetime,omitempty"`
}

func loadSignApproverPolicy(path string) (crypto.TenantSignPolicy, time.Duration, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-named policy file (CWE-22)
	if err != nil {
		return crypto.TenantSignPolicy{}, 0, fmt.Errorf("read approver policy: %w", err)
	}
	var file signApproverPolicyFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return crypto.TenantSignPolicy{}, 0, fmt.Errorf("approver policy %s: %w", path, err)
	}
	maxValidity, err := time.ParseDuration(file.MaxValidity)
	if err != nil {
		return crypto.TenantSignPolicy{}, 0, fmt.Errorf("approver policy %s: max_validity: %w", path, err)
	}
	lifetime := time.Minute
	if file.ApprovalLifetime != "" {
		if lifetime, err = time.ParseDuration(file.ApprovalLifetime); err != nil || lifetime <= 0 || lifetime > crypto.TenantSignApprovalMaxLifetime {
			return crypto.TenantSignPolicy{}, 0, fmt.Errorf("approver policy %s: approval_lifetime must be between 1s and %s", path, crypto.TenantSignApprovalMaxLifetime)
		}
	}
	policy := crypto.TenantSignPolicy{
		TenantID: file.TenantID, KeyHandles: file.KeyHandles,
		AllowedDNSNames: file.AllowedDNSNames, AllowedIPRanges: file.AllowedIPRanges, AllowedURIPrefixes: file.AllowedURIPrefixes,
		MaxValidity: maxValidity, AllowCACertificates: file.AllowCACertificates,
		AllowOCSPResponders: file.AllowOCSPResponders, AllowCRLs: file.AllowCRLs,
	}
	if err := policy.Validate(); err != nil {
		return crypto.TenantSignPolicy{}, 0, fmt.Errorf("approver policy %s: %w", path, err)
	}
	return policy, lifetime, nil
}

// loadSignApproverKey reads the approver private key. The file must be the
// owner's alone: anyone who can read it can approve in the tenant's name.
func loadSignApproverKey(path string) (*crypto.LockedSigner, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("approver key: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("approver key %s is readable by group or others (mode %04o); it must be 0600", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-named key file (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("approver key: %w", err)
	}
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	key, err := crypto.LockedKeyFromPKCS8PEM(raw)
	if err != nil {
		return nil, fmt.Errorf("approver key %s: %w", path, err)
	}
	return key, nil
}

// signApproverDecision is one line of the tenant-side record of what its
// approver was asked and what it answered.
type signApproverDecision struct {
	Time        string `json:"time"`
	Approved    bool   `json:"approved"`
	Reason      string `json:"reason,omitempty"`
	KeyHandle   string `json:"key_handle,omitempty"`
	DigestB64   string `json:"digest_b64,omitempty"`
	Principal   string `json:"principal,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
}

func appendSignApproverDecision(path string, decision signApproverDecision) error {
	if path == "" {
		return nil
	}
	line, err := json.Marshal(decision)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- operator-named log file (CWE-22)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// runSignApprover answers one request: request JSON on stdin, the approval
// as base64 on stdout. A refusal writes the reason to stderr and returns an
// error. The decision is recorded before the answer leaves, so an approval
// the tenant has no record of cannot exist.
func runSignApprover(policyPath, keyPath, logPath string, stdin io.Reader, stdout io.Writer, now time.Time) error {
	policy, lifetime, err := loadSignApproverPolicy(policyPath)
	if err != nil {
		return err
	}
	key, err := loadSignApproverKey(keyPath)
	if err != nil {
		return err
	}
	defer key.Destroy()
	request, err := io.ReadAll(io.LimitReader(stdin, 2*crypto.TenantSignRequestMessageLimit+1))
	if err != nil {
		return fmt.Errorf("read approval request: %w", err)
	}
	approval, intent, err := crypto.ApproveTenantSignRequest(request, policy, key, lifetime, now)
	decision := signApproverDecision{
		Time: now.UTC().Format(time.RFC3339), Approved: err == nil, KeyHandle: intent.KeyHandle,
		DigestB64: base64.StdEncoding.EncodeToString(intent.Digest),
		Principal: intent.Approval.Principal, OperationID: intent.Approval.OperationID,
	}
	if err != nil {
		decision.Reason = err.Error()
	}
	if logErr := appendSignApproverDecision(logPath, decision); logErr != nil {
		return fmt.Errorf("record the decision: %w", logErr)
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(approval))
	return err
}

// runSignApproverKeygen creates the approver key pair. The private key goes
// to keyPath, owner-only, and is never overwritten. The public key is
// printed: the tenant gives it to whoever runs the signer, to be pinned as
// "<tenant-id>.pem".
func runSignApproverKeygen(keyPath string, stdout io.Writer) error {
	if keyPath == "" {
		return errors.New("--sign-approver-key names where the new private key is written")
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		return err
	}
	defer key.Destroy()
	privatePEM, err := key.PrivateKeyPEM()
	if err != nil {
		return err
	}
	defer func() {
		for i := range privatePEM {
			privatePEM[i] = 0
		}
	}()
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- operator-named key file (CWE-22)
	if err != nil {
		return fmt.Errorf("write approver key: %w", err)
	}
	if _, err := f.Write(privatePEM); err != nil {
		_ = f.Close()
		return fmt.Errorf("write approver key: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write approver key: %w", err)
	}
	_, err = stdout.Write(crypto.MarshalPublicKeyPEM(key.Public().DER))
	return err
}
