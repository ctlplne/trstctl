// SPDX-License-Identifier: BUSL-1.1

package pluginhost

import (
	"context"
	"encoding/hex"
	"fmt"

	"trstctl.com/trstctl/internal/crypto"
)

// TrustPolicy is the operator-configured provenance policy a WASM module must
// satisfy before the host will instantiate it (SUPPLY-004). The host's stated
// purpose is loading code the core team did not write, so admitting an
// unverified `.wasm` is a supply-chain vector even with the sandbox; this gate
// closes it.
//
// A module is admitted only if BOTH hold:
//
//   - its detached signature verifies under one of TrustedKeys (an Ed25519
//     signature over the module statement of statement.go: a context string,
//     the module's kind, name and version and its SHA-256, checked through
//     internal/crypto so no crypto/* import lands here — AN-3); and
//   - when PinnedDigests is non-empty, the module's SHA-256 is one of the pinned
//     digests (content pinning, so an operator can additionally require an exact
//     known-good artifact).
//
// The zero value is FAIL-CLOSED: with no trusted keys, Verify rejects every
// module. The sandbox remains defense-in-depth — provenance does not relax it.
type TrustPolicy struct {
	// trustedKeys are the PKIX/DER Ed25519 public keys whose signature over a
	// module admits it. At least one is required (an empty set rejects all).
	trustedKeys [][]byte
	// pinnedDigests, when non-empty, additionally restricts admitted modules to
	// those whose lowercase-hex SHA-256 is listed (content pinning). Empty means
	// "any module a trusted key signed".
	pinnedDigests map[string]bool
}

// Provenance is the verified, metadata-only identity of one admitted module.
// It contains fingerprints only, never module, signature, or publisher-key bytes.
type Provenance struct {
	Digest    string
	Publisher string
}

// NewTrustPolicy builds a TrustPolicy from PEM-encoded Ed25519 public keys and
// an optional set of pinned content digests (lowercase hex SHA-256 of the
// `.wasm`). It returns an error if no usable trusted key is supplied or a key /
// digest is malformed — an operator that asks for a verified plugin surface but
// configures no key gets a startup error, not a silently-open host.
func NewTrustPolicy(trustedKeyPEMs [][]byte, pinnedDigestsHex []string) (*TrustPolicy, error) {
	tp := &TrustPolicy{pinnedDigests: map[string]bool{}}
	for i, pemBytes := range trustedKeyPEMs {
		der, err := crypto.ParseEd25519PublicKeyPEM(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("pluginhost: trusted key %d: %w", i, err)
		}
		tp.trustedKeys = append(tp.trustedKeys, der)
	}
	if len(tp.trustedKeys) == 0 {
		return nil, fmt.Errorf("pluginhost: trust policy requires at least one trusted Ed25519 public key (fail closed)")
	}
	for _, d := range pinnedDigestsHex {
		raw, err := hex.DecodeString(d)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("pluginhost: pinned digest %q is not a 32-byte hex SHA-256", d)
		}
		tp.pinnedDigests[normalizeHex(d)] = true
	}
	return tp, nil
}

// Verify reports whether wasm is admitted under the policy as module id: a
// valid detached Ed25519 signature from a trusted key over id's module
// statement, and (if any digests are pinned) a matching content digest. A
// signature over bare module bytes, or over a manifest statement, does not
// verify (C0444). It fails closed — any failure
// (no trusted key, bad signature, unpinned digest) returns a non-nil error and
// the module must not run.
func (tp *TrustPolicy) Verify(id ModuleID, wasm, signature []byte) error {
	_, err := tp.VerifyProvenance(id, wasm, signature)
	return err
}

// VerifyProvenance performs Verify and returns the exact digest and trusted
// publisher key that matched. Callers must retain this result from admission;
// reconstructing it later from filenames would not describe what was verified.
func (tp *TrustPolicy) VerifyProvenance(id ModuleID, wasm, signature []byte) (Provenance, error) {
	if tp == nil || len(tp.trustedKeys) == 0 {
		return Provenance{}, fmt.Errorf("pluginhost: no plugin trust policy configured; refusing to load unverified module (fail closed)")
	}
	if len(signature) == 0 {
		return Provenance{}, fmt.Errorf("pluginhost: module has no provenance signature; refusing to load (SUPPLY-004)")
	}
	if err := id.Validate(); err != nil {
		return Provenance{}, err
	}
	digest := normalizeHex(crypto.SHA256Hex(wasm))
	statement := ModuleStatement(id, wasm)
	// Content pin (when configured) before signature, so a tampered/unknown
	// artifact is rejected even if it were somehow signed. The match is
	// constant-time per candidate so digest comparison does not leak via timing.
	if len(tp.pinnedDigests) > 0 {
		matched := false
		for want := range tp.pinnedDigests {
			if crypto.ConstantTimeEqual([]byte(digest), []byte(want)) {
				matched = true
			}
		}
		if !matched {
			return Provenance{}, fmt.Errorf("pluginhost: module digest %s is not in the pinned allowlist (SUPPLY-004)", digest)
		}
	}
	// A signature from ANY configured trusted key admits the module.
	for _, der := range tp.trustedKeys {
		if err := crypto.VerifyEd25519(der, statement, signature); err == nil {
			return Provenance{Digest: "sha256:" + digest, Publisher: "sha256:" + crypto.SHA256Hex(der)}, nil
		}
	}
	return Provenance{}, fmt.Errorf("pluginhost: module signature does not verify under any trusted key; refusing to load (SUPPLY-004)")
}

// LoadVerified is the only admission path a SERVED plugin surface uses: it
// verifies the module's provenance against tp BEFORE instantiating anything,
// then loads it under the capability grant. A module that is unsigned, was
// signed by an untrusted key, was tampered after signing, or is not in the
// pinned allowlist is REFUSED — the runtime is never even created for it. The
// wazero sandbox still applies as defense-in-depth (AN-7 bulkhead, no ambient
// capabilities, grant-gated host funcs); provenance is the layer that decides
// whether code the core team did not write is allowed to execute at all.
func (h *Host) LoadVerified(ctx context.Context, id ModuleID, wasm, signature []byte, tp *TrustPolicy, grant Grant) (*Plugin, error) {
	if err := tp.Verify(id, wasm, signature); err != nil {
		return nil, err
	}
	return h.instantiateUnverified(ctx, wasm, grant)
}

// LoadVerifiedWithProvenance is LoadVerified plus the matched admission
// metadata. The provenance result is emitted only after the module instantiates.
func (h *Host) LoadVerifiedWithProvenance(ctx context.Context, id ModuleID, wasm, signature []byte, tp *TrustPolicy, grant Grant) (*Plugin, Provenance, error) {
	provenance, err := tp.VerifyProvenance(id, wasm, signature)
	if err != nil {
		return nil, Provenance{}, err
	}
	p, err := h.instantiateUnverified(ctx, wasm, grant)
	if err != nil {
		return nil, Provenance{}, err
	}
	return p, provenance, nil
}

// LoadVerifiedModule is LoadVerifiedWithProvenance under resource limits
// (A242): the module's memory cannot grow past limits.MemoryPages and each
// call is interrupted after limits.Timeout.
func (h *Host) LoadVerifiedModule(ctx context.Context, id ModuleID, wasm, signature []byte, tp *TrustPolicy, grant Grant, limits Limits) (*Plugin, Provenance, error) {
	bounded, err := limits.normalize()
	if err != nil {
		return nil, Provenance{}, err
	}
	provenance, err := tp.VerifyProvenance(id, wasm, signature)
	if err != nil {
		return nil, Provenance{}, err
	}
	p, err := h.instantiate(ctx, wasm, grant, &bounded)
	if err != nil {
		return nil, Provenance{}, err
	}
	return p, provenance, nil
}

// VerifyPublisher reports whether signature over data verifies under the
// trusted key whose fingerprint is publisher ("sha256:<hex>", as Provenance
// names it). data is a ManifestStatement. A module's manifest must be signed by
// the key that signed the module, so one publisher's manifest can never speak
// for another's module.
func (tp *TrustPolicy) VerifyPublisher(publisher string, data, signature []byte) error {
	if tp == nil || len(signature) == 0 {
		return fmt.Errorf("pluginhost: no signature to verify (fail closed)")
	}
	for _, der := range tp.trustedKeys {
		if "sha256:"+crypto.SHA256Hex(der) != publisher {
			continue
		}
		if err := crypto.VerifyEd25519(der, data, signature); err != nil {
			return fmt.Errorf("pluginhost: signature does not verify under the module's publisher key")
		}
		return nil
	}
	return fmt.Errorf("pluginhost: the module's publisher is not a trusted key")
}

// normalizeHex lowercases a hex digest so pin comparison does not depend on the
// casing an operator wrote the digest in.
func normalizeHex(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'F' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}
