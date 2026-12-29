// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// pkiEngineRecent is how far back the upgrade looks for clients of the engine.
const pkiEngineRecent = 90 * 24 * time.Hour

// issuanceProfileSchema is the migration that records a certificate's rule.
const issuanceProfileSchema = 659

// pkiEngineNotices says, for each organization whose clients got certificates
// from the secret store's PKI engine without a certificate rule, what changes.
// Earlier releases did not record the role that a client asked for, so the
// names of the certificates are what identifies the clients.
func pkiEngineNotices(ctx context.Context, st *store.Store, now time.Time) ([]UpgradeFinding, error) {
	uses, err := st.PKIEngineUseWithoutRule(ctx, now.Add(-pkiEngineRecent))
	if err != nil {
		return nil, err
	}
	out := make([]UpgradeFinding, 0, len(uses))
	for _, use := range uses {
		who := fmt.Sprintf("organization %q got %d certificate(s) from the secret store's PKI engine in the last 90 days (%s)",
			use.Organization, use.Certificates, strings.Join(use.Names, ", "))
		if len(use.Rules) == 0 {
			out = append(out, UpgradeFinding{Code: "pki_engine_without_rules", Detail: who +
				". It has no certificate rule, so the engine goes on as before for it"})
			continue
		}
		out = append(out, UpgradeFinding{Code: "pki_engine_needs_rules", Detail: who +
			". The engine now issues only under the certificate rule named like the role that a client asks for (pki/sign/<role>); this organization's rules are " +
			strings.Join(use.Rules, ", ") + ". Make a rule for every other role your clients call (docs/runbooks/upgrade-rollback.md, \"PKI engine roles\")"})
	}
	return out, nil
}
