// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

// sharesADeliveredName says whether an installed certificate that a host kept
// can be the earlier one of the destination: it names something that the
// delivered certificate names too. A pair with none of those names is another
// service's, whatever path it was read from, and nobody is offered a rollback
// to it. Where either certificate lists no names there is nothing to compare.
func (a *agentService) sharesADeliveredName(ctx context.Context, tenantID, delivered string, installed certinfo.Info) (bool, error) {
	names := append(slices.Clone(installed.DNSNames), installed.IPAddresses...)
	certificate, err := a.store.GetCertificateByFingerprint(ctx, tenantID, delivered)
	if store.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if len(names) == 0 || len(certificate.SANs) == 0 {
		return true, nil
	}
	return slices.ContainsFunc(names, func(name string) bool {
		return slices.ContainsFunc(certificate.SANs, func(other string) bool { return namesMeet(name, other) })
	}), nil
}

// namesMeet reports two certificate names that cover a common host.
func namesMeet(a, b string) bool {
	covers := func(pattern, name string) bool {
		suffix, wildcard := strings.CutPrefix(pattern, "*")
		label, matched := strings.CutSuffix(name, suffix)
		return wildcard && matched && label != "" && !strings.Contains(label, ".")
	}
	a, b = strings.ToLower(a), strings.ToLower(b)
	return a == b || covers(a, b) || covers(b, a)
}
