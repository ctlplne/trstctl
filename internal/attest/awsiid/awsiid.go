// SPDX-License-Identifier: BUSL-1.1

// Package awsiid is the AWS IMDSv2 instance-identity attester (S11.4, F30). AWS
// publishes a PKCS#7 signature over an instance's identity document, signed by a
// regional AWS certificate. This attester verifies that signature against a
// trusted AWS root and establishes the EC2 instance as a verified subject; a
// forged document or one signed by an untrusted key is rejected (fail-closed).
package awsiid

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/crypto"
)

// Document is the subset of the AWS instance identity document this attester uses.
type Document struct {
	InstanceID   string `json:"instanceId"`
	AccountID    string `json:"accountId"`
	Region       string `json:"region"`
	InstanceType string `json:"instanceType"`
	ImageID      string `json:"imageId"`
	PendingTime  string `json:"pendingTime"`
}

// Attestor verifies AWS IMDSv2 identity documents (PKCS#7 / CMS).
type Attestor struct {
	// Roots are the trusted AWS regional signing certificates (DER).
	Roots [][]byte
	// AllowedAccounts, if non-empty, restricts attestation to these AWS accounts.
	AllowedAccounts map[string]bool
	// MaxAge, if positive, refuses a document whose pendingTime (the instance
	// launch time) is older than this. Zero keeps long-running instances valid.
	MaxAge time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// futureSkew is how far ahead of the server clock a pendingTime may be.
const futureSkew = 5 * time.Minute

// Method implements attest.Attestor.
func (a *Attestor) Method() string { return "aws_iid" }

// Attest verifies the CMS-signed identity document and returns the attestation.
func (a *Attestor) Attest(_ context.Context, payload []byte) (attest.Attestation, error) {
	content, signer, err := crypto.VerifyCMSSignatureSigner(payload, a.Roots)
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("aws_iid: %w", err)
	}
	// AWS signs identity documents with published self-signed regional
	// certificates. The signer is one of the trusted certificates itself; a
	// certificate merely issued under a trusted CA did not come from AWS.
	if !signer.Pinned {
		return attest.Attestation{}, fmt.Errorf("aws_iid: the document's signing certificate is not one of the trusted AWS certificates")
	}
	var doc Document
	if err := json.Unmarshal(content, &doc); err != nil {
		return attest.Attestation{}, fmt.Errorf("aws_iid: parse document: %w", err)
	}
	if doc.InstanceID == "" || doc.AccountID == "" {
		return attest.Attestation{}, fmt.Errorf("aws_iid: document missing instanceId/accountId")
	}
	if len(a.AllowedAccounts) > 0 && !a.AllowedAccounts[doc.AccountID] {
		return attest.Attestation{}, fmt.Errorf("aws_iid: account %s is not allowed", doc.AccountID)
	}
	if err := a.checkPendingTime(doc.PendingTime); err != nil {
		return attest.Attestation{}, err
	}
	return attest.Attestation{
		Subject: doc.InstanceID,
		Selectors: []string{
			"aws:account:" + doc.AccountID,
			"aws:region:" + doc.Region,
			"aws:instance-id:" + doc.InstanceID,
			"aws:image-id:" + doc.ImageID,
			"aws:instance-type:" + doc.InstanceType,
		},
		Claims: map[string]string{
			"account_id":  doc.AccountID,
			"region":      doc.Region,
			"instance_id": doc.InstanceID,
			"image_id":    doc.ImageID,
		},
	}, nil
}

// checkPendingTime enforces the document freshness window (M0037): a present
// pendingTime must parse, must not lie in the future, and, when MaxAge is set,
// must not be older than MaxAge.
func (a *Attestor) checkPendingTime(raw string) error {
	if raw == "" {
		if a.MaxAge > 0 {
			return fmt.Errorf("aws_iid: document has no pendingTime to check against the maximum age")
		}
		return nil
	}
	pending, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return fmt.Errorf("aws_iid: invalid pendingTime: %w", err)
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	at := now()
	if pending.After(at.Add(futureSkew)) {
		return fmt.Errorf("aws_iid: pendingTime is in the future")
	}
	if a.MaxAge > 0 && at.Sub(pending) > a.MaxAge {
		return fmt.Errorf("aws_iid: document is older than the allowed %s", a.MaxAge)
	}
	return nil
}
