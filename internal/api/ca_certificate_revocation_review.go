// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/oneline"
	"trstctl.com/trstctl/internal/store"
)

const (
	// belowCandidatesPerName bounds the certificates read for one issuer name.
	belowCandidatesPerName = 1000
	// belowExaminedMost bounds the certificates examined for one CA certificate.
	belowExaminedMost = 5000
	// belowDepthMost bounds how many CA levels are followed below a CA certificate.
	belowDepthMost = 8
)

// certificatesKnownBelow counts the certificates in the inventory that chain to a
// CA certificate: those it signed, and those signed by a CA certificate it signed,
// each checked by its signature and not by its name. trstctl holds only what it
// issued, imported or found, so the count is a lower bound. exact is false when
// the search stopped at one of its bounds.
func certificatesKnownBelow(ctx context.Context, st *store.Store, tenantID string, ca store.Certificate) (count int, exact bool, err error) {
	type parent struct {
		name string
		der  []byte
	}
	root, err := certinfo.Inspect(ca.CertificateDER)
	if err != nil {
		return 0, false, nil
	}
	seen := map[string]bool{strings.ToLower(root.SHA256Fingerprint): true}
	level, examined, exact := []parent{{root.Subject, ca.CertificateDER}}, 0, true
	for depth := 0; depth < belowDepthMost && len(level) > 0; depth++ {
		var next []parent
		for _, p := range level {
			candidates, more, err := st.CertificatesIssuedBy(ctx, tenantID, p.name, belowCandidatesPerName)
			if err != nil {
				return 0, false, err
			}
			exact = exact && !more
			for _, c := range candidates {
				if examined++; examined > belowExaminedMost {
					return count, false, nil
				}
				fingerprint := strings.ToLower(c.Fingerprint)
				if seen[fingerprint] || crypto.VerifyLeafSignedByCA(c.CertificateDER, p.der) != nil {
					continue
				}
				seen[fingerprint] = true
				count++
				if info, err := certinfo.Inspect(c.CertificateDER); err == nil && info.IsCA {
					next = append(next, parent{info.Subject, c.CertificateDER})
				}
			}
		}
		level = next
	}
	return count, exact && len(level) == 0, nil
}

// caCertificateReview is the sentence reviewers read about the CA certificates in a
// set: what each is, and how far revoking it reaches.
func (a *API) caCertificateReview(ctx context.Context, tenantID string, found []store.Certificate, signed map[string]bool) (string, error) {
	var parts []string
	for _, certificate := range found {
		if !signed[certificate.ID] {
			continue
		}
		count, exact, err := certificatesKnownBelow(ctx, a.store, tenantID, certificate)
		if err != nil {
			return "", err
		}
		known := fmt.Sprintf("%d", count)
		if !exact {
			known = "at least " + known
		}
		parts = append(parts, fmt.Sprintf("%s (serial %s) is a CA certificate signed for a key that trstctl does not hold; "+
			"revoking it ends every certificate below it where clients check revocation, and trstctl knows %s of them",
			oneline.Text(certificate.Subject, reviewedText), store.DisplaySerial(certificate.Serial), known))
	}
	return strings.Join(parts, "; "), nil
}
