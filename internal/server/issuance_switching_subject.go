// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/switchkit"
)

// Look up the reserved import through its identity inside the authenticated
// tenant. A mutable target configuration cannot add names to this assignment.
func (d *issuanceDispatcher) reviewedSwitchingDNSNames(ctx context.Context, tenantID string, ident store.Identity) ([]string, error) {
	subject, err := d.store.LiveSwitchingIssuanceSubject(ctx, tenantID, ident.ID)
	if err != nil || subject == nil {
		return nil, err
	}
	if !strings.EqualFold(subject.CommonName, ident.Name) || subject.OwnerID != ident.OwnerID || subject.TargetID != deploymentTargetID(ident.Attributes) {
		return nil, errors.New("server: the imported certificate's name, owner or destination changed after renewal handoff")
	}
	if subject.Authority.Source != "" {
		selection, err := endpointIssuingAuthority(ident.Attributes)
		if err != nil {
			return nil, err
		}
		if selection.Source != subject.Authority.Source || selection.ID != subject.Authority.ID {
			return nil, errors.New("server: issuing authority differs from the reviewed renewal handoff")
		}
	}
	names, err := switchkit.RenewalDNSNames(subject.CommonName, subject.Fingerprint, subject.SANs, subject.DER)
	if err != nil {
		return nil, err
	}
	if name, other, err := d.store.ConflictingSwitchingIdentity(ctx, tenantID, ident.ID, names); err != nil {
		return nil, err
	} else if other != "" {
		return nil, fmt.Errorf("server: DNS name %s is now managed by another identity", name)
	}
	return names, nil
}

func validateReviewedDNSRequest(info crypto.CSRInfo, commonName string, names []string) error {
	if err := info.CheckExternalProfileSANs(); err != nil {
		return err
	}
	if err := info.CheckExternalProfileSubject(names); err != nil {
		return err
	}
	if !strings.EqualFold(info.CommonName, commonName) || len(info.IPAddresses)+len(info.EmailAddresses)+len(info.URIs) != 0 || !sameDNSNames(info.DNSNames, names) {
		return errors.New("server: the certificate request must preserve every reviewed DNS name on the imported certificate")
	}
	return nil
}

func sameDNSNames(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	counts := make(map[string]int, len(left))
	for _, name := range left {
		counts[strings.ToLower(name)]++
	}
	for _, name := range right {
		key := strings.ToLower(name)
		if counts[key] == 0 {
			return false
		}
		counts[key]--
	}
	return true
}
