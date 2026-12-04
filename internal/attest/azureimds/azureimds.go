// SPDX-License-Identifier: BUSL-1.1

// Package azureimds is the Azure IMDS attested-data attester (S11.6, F30). Azure
// IMDS returns a PKCS#7 signature over an attested document describing the VM,
// signed by an Azure certificate. This attester verifies that signature against a
// trusted Azure root and establishes the VM as a verified subject; a forged or
// untrusted document is rejected (fail-closed).
package azureimds

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/crypto"
)

// Document is the subset of the Azure attested document this attester uses.
type Document struct {
	VMID              string `json:"vmId"`
	SubscriptionID    string `json:"subscriptionId"`
	ResourceGroupName string `json:"resourceGroupName"`
	Location          string `json:"location"`
	Name              string `json:"name"`
	TimeStamp         struct {
		CreatedOn string `json:"createdOn"`
		ExpiresOn string `json:"expiresOn"`
	} `json:"timeStamp"`
}

// DefaultSignerNames are the names Azure's metadata service signs attested
// documents under in the public and sovereign clouds.
var DefaultSignerNames = []string{"metadata.azure.com", "metadata.azure.us", "metadata.azure.cn"}

// documentTimeLayout is the attested document's timestamp form.
const documentTimeLayout = "01/02/06 15:04:05 -0700"

// Attestor verifies Azure IMDS attested documents (PKCS#7 / CMS).
type Attestor struct {
	// Roots are the trusted Azure signing certificates (DER).
	Roots [][]byte
	// AllowedSubscriptions, if non-empty, restricts attestation to these subscriptions.
	AllowedSubscriptions map[string]bool
	// MaxAge, if positive, refuses a document created longer ago than this
	// (M0037). A document with no readable createdOn is refused then, because
	// its age cannot be checked. Zero applies no age limit.
	MaxAge time.Duration
	// SignerNames are the names the signing certificate must carry when it is
	// issued under a trusted CA instead of being a trusted certificate itself.
	// Empty means DefaultSignerNames.
	SignerNames []string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// signerAllowed decides whether the certificate that signed the document is
// the metadata service's. The CA above that certificate also issues to other
// parties, so chaining to it proves nothing about who signed: the signer is
// either a certificate the operator trusted exactly, or it carries one of the
// metadata service's names (the name itself or a host under it).
func (a *Attestor) signerAllowed(signer crypto.CMSSigner) bool {
	if signer.Pinned {
		return true
	}
	allowed := a.SignerNames
	if len(allowed) == 0 {
		allowed = DefaultSignerNames
	}
	for _, name := range signer.Names {
		name = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "*."))
		for _, want := range allowed {
			want = strings.ToLower(want)
			if name == want || strings.HasSuffix(name, "."+want) {
				return true
			}
		}
	}
	return false
}

// Method implements attest.Attestor.
func (a *Attestor) Method() string { return "azure_imds" }

// Attest verifies the CMS-signed attested document and returns the attestation.
func (a *Attestor) Attest(_ context.Context, payload []byte) (attest.Attestation, error) {
	content, signer, err := crypto.VerifyCMSSignatureSigner(payload, a.Roots)
	if err != nil {
		return attest.Attestation{}, fmt.Errorf("azure_imds: %w", err)
	}
	if !a.signerAllowed(signer) {
		return attest.Attestation{}, fmt.Errorf("azure_imds: the document was not signed by the Azure metadata service's certificate")
	}
	var doc Document
	if err := json.Unmarshal(content, &doc); err != nil {
		return attest.Attestation{}, fmt.Errorf("azure_imds: parse document: %w", err)
	}
	if doc.VMID == "" || doc.SubscriptionID == "" {
		return attest.Attestation{}, fmt.Errorf("azure_imds: document missing vmId/subscriptionId")
	}
	if doc.TimeStamp.ExpiresOn != "" {
		expires, err := time.Parse(documentTimeLayout, doc.TimeStamp.ExpiresOn)
		if err != nil {
			return attest.Attestation{}, fmt.Errorf("azure_imds: document expiry is not readable")
		}
		now := time.Now
		if a.Now != nil {
			now = a.Now
		}
		if !now().Before(expires) {
			return attest.Attestation{}, fmt.Errorf("azure_imds: document has expired")
		}
	}
	if err := a.checkCreatedOn(doc.TimeStamp.CreatedOn); err != nil {
		return attest.Attestation{}, err
	}
	if len(a.AllowedSubscriptions) > 0 && !a.AllowedSubscriptions[doc.SubscriptionID] {
		return attest.Attestation{}, fmt.Errorf("azure_imds: subscription %s is not allowed", doc.SubscriptionID)
	}
	return attest.Attestation{
		Subject: doc.VMID,
		Selectors: []string{
			"azure:subscription:" + doc.SubscriptionID,
			"azure:resource-group:" + doc.ResourceGroupName,
			"azure:location:" + doc.Location,
			"azure:vm-id:" + doc.VMID,
		},
		Claims: map[string]string{
			"subscription_id": doc.SubscriptionID,
			"resource_group":  doc.ResourceGroupName,
			"location":        doc.Location,
			"vm_id":           doc.VMID,
		},
	}, nil
}

// checkCreatedOn enforces MaxAge on the document's createdOn (M0037). A
// createdOn ahead of the clock by more than a few minutes is refused.
func (a *Attestor) checkCreatedOn(raw string) error {
	if a.MaxAge <= 0 {
		return nil
	}
	if raw == "" {
		return fmt.Errorf("azure_imds: document has no createdOn to check against the maximum age")
	}
	created, err := time.Parse(documentTimeLayout, raw)
	if err != nil {
		return fmt.Errorf("azure_imds: document creation time is not readable")
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	at := now()
	if created.After(at.Add(5 * time.Minute)) {
		return fmt.Errorf("azure_imds: document creation time is in the future")
	}
	if at.Sub(created) > a.MaxAge {
		return fmt.Errorf("azure_imds: document is older than the allowed %s", a.MaxAge)
	}
	return nil
}
