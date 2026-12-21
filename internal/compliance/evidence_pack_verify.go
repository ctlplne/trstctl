// SPDX-License-Identifier: BUSL-1.1

package compliance

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// EvidencePackSummary is what an offline verifier can state about a framework
// evidence pack once its signature checks out against the pinned key.
type EvidencePackSummary struct {
	TenantID    string
	Framework   string
	GeneratedAt time.Time
	From        time.Time
	Through     time.Time
	Controls    int
	Evidenced   int
	Gaps        int
	Unknown     int
	KeySHA256   string
	// Manifest is the exact signed manifest, the authoritative copy of every
	// field the pack also repeats outside its signature.
	Manifest json.RawMessage
}

// VerifyEvidencePack checks a saved framework evidence pack (the body of GET
// /api/v1/compliance/evidence-packs/{framework}, or its signed_export alone)
// against a separately pinned public key (PKIX DER). The signature covers the
// exact manifest bytes inside signed_export. The pack's own public_key_der is
// never trusted: a verifier that took the key from the file would accept a
// forgery that ships its own key. Nothing is sent anywhere.
func VerifyEvidencePack(pack, pinnedKeyDER []byte) (EvidencePackSummary, error) {
	var outer struct {
		SignedExport json.RawMessage `json:"signed_export"`
	}
	envelopeJSON := pack
	if err := json.Unmarshal(pack, &outer); err == nil && len(outer.SignedExport) > 0 {
		envelopeJSON = outer.SignedExport
	}
	var envelope struct {
		Manifest  json.RawMessage `json:"manifest"`
		Signature []byte          `json:"signature"`
	}
	if err := json.Unmarshal(envelopeJSON, &envelope); err != nil || len(envelope.Manifest) == 0 || len(envelope.Signature) == 0 {
		return EvidencePackSummary{}, errors.New("compliance: the file is not an evidence pack: it has no signed_export with a manifest and a signature")
	}
	if err := crypto.VerifyMessage(pinnedKeyDER, envelope.Manifest, envelope.Signature); err != nil {
		return EvidencePackSummary{}, fmt.Errorf("compliance: the evidence pack signature does not verify against the pinned key: %w", err)
	}
	var manifest struct {
		TenantID       string    `json:"tenant_id"`
		Framework      string    `json:"framework"`
		GeneratedAt    time.Time `json:"generated_at"`
		EvidenceWindow struct {
			From    time.Time `json:"from"`
			Through time.Time `json:"through"`
		} `json:"evidence_window"`
		Controls []struct {
			Status string `json:"status"`
		} `json:"controls"`
	}
	if err := json.Unmarshal(envelope.Manifest, &manifest); err != nil || manifest.TenantID == "" || manifest.Framework == "" {
		return EvidencePackSummary{}, errors.New("compliance: the signed manifest does not name a tenant and a framework")
	}
	out := EvidencePackSummary{
		TenantID: manifest.TenantID, Framework: manifest.Framework, GeneratedAt: manifest.GeneratedAt,
		From: manifest.EvidenceWindow.From, Through: manifest.EvidenceWindow.Through,
		Controls: len(manifest.Controls), KeySHA256: crypto.SHA256Hex(pinnedKeyDER),
		Manifest: append(json.RawMessage(nil), envelope.Manifest...),
	}
	for _, control := range manifest.Controls {
		switch control.Status {
		case "evidenced":
			out.Evidenced++
		case "gap":
			out.Gaps++
		default:
			out.Unknown++
		}
	}
	return out, nil
}
