// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type endpointAuthoritySelection struct {
	Source string
	ID     string
}

func endpointIssuingAuthority(raw json.RawMessage) (endpointAuthoritySelection, error) {
	selection := endpointAuthoritySelection{Source: "platform", ID: "trstctl-issuing-ca"}
	if len(raw) == 0 {
		return selection, nil
	}
	var attrs map[string]any
	if err := json.Unmarshal(raw, &attrs); err != nil {
		return endpointAuthoritySelection{}, fmt.Errorf("server: decode identity issuing authority: %w", err)
	}
	source, sourceSet := attrs["issuing_authority_source"].(string)
	id, idSet := attrs["issuing_authority_id"].(string)
	source, id = strings.TrimSpace(source), strings.TrimSpace(id)
	if !sourceSet && !idSet {
		return selection, nil
	}
	if source == "" || id == "" {
		return endpointAuthoritySelection{}, errors.New("server: identity has an incomplete issuing authority selection; no CA was substituted")
	}
	switch source {
	case "platform":
		if id != "trstctl-issuing-ca" {
			return endpointAuthoritySelection{}, errors.New("server: identity names an unknown platform issuing authority; no CA was substituted")
		}
	case "private", "external":
	default:
		return endpointAuthoritySelection{}, errors.New("server: identity names an unsupported issuing authority source; no CA was substituted")
	}
	return endpointAuthoritySelection{Source: source, ID: id}, nil
}

func endpointBindingIssueKey(p transitionTrigger, message orchestrator.Message) string {
	if key := strings.TrimSpace(p.IdempotencyKey); key != "" {
		return ca.EndpointIssueKey(key)
	}
	return "lifecycle:" + strings.TrimSpace(message.IdempotencyKey)
}

// issueEndpointCSR is the single CA-selection seam for endpoint enrollment and
// renewal. It never substitutes another authority: a missing, mismatched, or
// unsupported selection fails before its certificate can be accepted.
func (d *issuanceDispatcher) issueEndpointCSR(
	ctx context.Context,
	tenantID string,
	selection endpointAuthoritySelection,
	issueKey string,
	csrDER []byte,
	dnsNames []string,
	ttl time.Duration,
	leafProfile crypto.LeafProfile,
	keyOrigin custody.KeyOrigin,
	binding *store.OperationApprovalIssuanceBinding,
) (leafPEM, chainPEM []byte, caID, source string, anchor *time.Time, err error) {
	if err := refuseCompromisedCSRKey(ctx, d.store, tenantID, csrDER); err != nil {
		return nil, nil, "", "", nil, err
	}
	if selection.Source != "platform" {
		// The authority is another system: what is recorded for it is on the disk
		// before it is asked.
		ctx = store.FlushHere(ctx)
	}
	var issued crypto.IssuedLeaf
	switch selection.Source {
	case "platform":
		if d.issue == nil {
			return nil, nil, "", "", nil, errors.New("server: selected platform issuing CA is unavailable; no CA was substituted")
		}
		issued, err = d.issue(ctx, csrDER, ttl, leafProfile)
		chainPEM, caID = append([]byte(nil), d.chainPEM...), IssuingCAID()
	case "private":
		if d.authorityIssue == nil {
			return nil, nil, "", "", nil, errors.New("server: selected private CA issuance is unavailable; no CA was substituted")
		}
		issued, chainPEM, caID, err = d.authorityIssue(ctx, tenantID, selection.ID, csrDER, ttl, leafProfile, keyOrigin)
		if err == nil && caID != selection.ID {
			return nil, nil, "", "", nil, errors.New("server: selected private CA returned a different authority; no certificate was accepted")
		}
	case "external":
		leafPEM, chainPEM, caID, source, err = d.issueEndpointCSRExternal(ctx, tenantID, selection.ID, issueKey, csrDER, dnsNames, ttl, binding)
		return leafPEM, chainPEM, caID, source, nil, err
	default:
		return nil, nil, "", "", nil, errors.New("server: unsupported endpoint issuing authority; no CA was substituted")
	}
	if err != nil {
		return nil, nil, "", "", nil, err
	}
	if !issued.ValidityAnchor.IsZero() {
		anchor = &issued.ValidityAnchor
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.DER}), chainPEM, caID, "issued", anchor, nil
}

func (d *issuanceDispatcher) issueEndpointCSRExternal(
	ctx context.Context,
	tenantID, authorityID, issueKey string,
	csrDER []byte,
	dnsNames []string,
	ttl time.Duration,
	binding *store.OperationApprovalIssuanceBinding,
) (leafPEM, chainPEM []byte, caID, source string, err error) {
	if d.externalCAs == nil {
		return nil, nil, "", "", errors.New("server: selected external CA is unavailable; no CA was substituted")
	}
	issueKey = strings.TrimSpace(issueKey)
	if issueKey == "" {
		return nil, nil, "", "", errors.New("server: selected external CA issuance has no idempotency key")
	}
	profileRecord, profileName, profiled, err := servedIssuanceProfile(ctx, d.store, d.defaultProfile, tenantID, binding)
	if err != nil {
		return nil, nil, "", "", err
	}
	var revision *ca.ExternalProfileRevision
	if profiled {
		revision = &ca.ExternalProfileRevision{Version: profileRecord.Version, Digest: store.ProfileSpecDigest(profileRecord.Spec)}
	}
	bindingBody, marshalErr := json.Marshal(struct {
		Operation       string                      `json:"operation"`
		TenantID        string                      `json:"tenant_id"`
		AuthorityID     string                      `json:"authority_id"`
		IssueKey        string                      `json:"issue_key"`
		CSRDER          []byte                      `json:"csr_der"`
		DNSNames        []string                    `json:"dns_names"`
		TTLNanos        int64                       `json:"ttl_nanos"`
		ProfileName     string                      `json:"profile_name,omitempty"`
		ProfileRevision *ca.ExternalProfileRevision `json:"profile_revision,omitempty"`
	}{"endpoint-binding.issue", tenantID, authorityID, issueKey, csrDER, dnsNames, int64(ttl), profileName, revision})
	if marshalErr != nil {
		return nil, nil, "", "", marshalErr
	}
	defer secret.Wipe(bindingBody)
	issued, issueErr := d.externalCAs.IssueExternalCA(ctx, tenantID, authorityID, issueKey,
		crypto.SHA256Hex(bindingBody), api.ExternalCAIssueRequest{
			ProfileName: profileName, ProfileRevision: revision,
			CSRDER: append([]byte(nil), csrDER...), DNSNames: append([]string(nil), dnsNames...), TTLSeconds: int64(ttl / time.Second),
			IdentityID: profileDecisionIdentity(ctx),
		})
	if issueErr != nil {
		return nil, nil, "", "", issueErr
	}
	block, rest := pem.Decode([]byte(issued.CertificatePEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, "", "", errors.New("server: selected external CA returned no leaf certificate")
	}
	// The leaf and chain go to hosts as files. Only certificates go on: PEM
	// headers and any text the CA's response carried around the blocks do not.
	chain, chainErr := certinfo.CanonicalCertificateChainPEM(rest)
	if chainErr != nil {
		return nil, nil, "", "", errors.New("server: selected external CA returned a chain that is not certificates")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}), chain, "", "issued", nil
}
