// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// RevocationRequiresApproval evaluates only the additional profile requirement.
// The caller still runs the deployment's complete revocation policy.
func (o *Orchestrator) RevocationRequiresApproval(ctx context.Context, tenantID string, identity store.Identity, servedProfile string) (bool, error) {
	return o.revocationReview(ctx, tenantID, identity, servedProfile, o.store)
}

func (o *Orchestrator) revocationReview(ctx context.Context, tenantID string, identity store.Identity, servedProfile string, reader identityProfileReader) (bool, error) {
	if identity.TenantID != tenantID || tenantID == "" {
		return false, store.ErrApprovalDrifted
	}
	if identity.Kind != store.KindX509Certificate && identity.Kind != "x509" {
		return false, nil
	}
	name, err := profileNameFromIdentityAttributes(identity.Attributes)
	if err != nil {
		return false, err
	}
	if name == "" {
		name, err = o.readRetainedIdentityProfile(ctx, tenantID, identity.ID, reader)
		if err != nil {
			return false, err
		}
	}
	if name == "" {
		name = strings.TrimSpace(servedProfile)
	}
	if name == "" {
		return false, nil
	}
	profile, err := reader.GetActiveProfile(ctx, tenantID, name)
	if store.IsNotFound(err) {
		// A retired named profile must not turn reviewed revocation into
		// an unreviewed change. Allow the individual approval route.
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return profileSpecRequiresApproval(profile.Spec)
}

// CertificateRevocationRequiresApproval says whether a certificate's
// revocation needs two-person control: it does when any identity bound to the
// certificate is governed by a profile that asks for approval. Inside an
// exact-certificate batch it uses the transaction that holds the selected leaf;
// outside one it reads. A shared leaf must satisfy every bound identity. Never
// infer an identity from the common name, owner, or issuer.
func (o *Orchestrator) CertificateRevocationRequiresApproval(ctx context.Context, tenantID, certificateID, servedProfile string) (bool, error) {
	required := false
	check := func(tx pgx.Tx) error {
		links, err := o.store.CertificateIdentityBindingsTx(ctx, tx, tenantID, []string{certificateID})
		if err != nil {
			return err
		}
		for _, id := range links[certificateID] {
			identity, _, err := o.store.IdentityApprovalTargetTx(ctx, tx, tenantID, id, false)
			if err != nil {
				return err
			}
			required, err = o.revocationReview(ctx, tenantID, identity, servedProfile, store.ProfileReaderTx{Tx: tx})
			if err != nil || required {
				return err
			}
		}
		return nil
	}
	found, err := o.store.UseTenantEventTx(ctx, tenantID, check)
	if found {
		return required, err
	}
	return required, o.store.WithTenant(ctx, tenantID, check)
}
