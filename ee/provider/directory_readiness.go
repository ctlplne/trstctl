// SPDX-License-Identifier: LicenseRef-trstctl-Commercial

package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	corestore "trstctl.com/trstctl/internal/store"
)

// GrantHolder is an operator who holds customer delegations.
type GrantHolder struct {
	OperatorID string `json:"operator_id"`
	Customers  int    `json:"customers"`
}

// directoryReadiness is who would be refused at sign-in once only directory accounts may sign in.
type directoryReadiness struct {
	DirectoryConnected bool          `json:"directory_connected"`
	WithoutAccount     []GrantHolder `json:"without_account"`
}

// GrantHoldersWithoutAccount lists the operators who hold delegations and have no active
// directory account with a role under the same identifier or subject.
func (p *PGAccessStore) GrantHoldersWithoutAccount(ctx context.Context) ([]GrantHolder, error) {
	out := []GrantHolder{}
	if p == nil || p.store == nil {
		return out, errors.New("provider: operator access store is not configured")
	}
	//trstctl:system-query — Provider-global authority, read before any customer is selected: cross-tenant by design, over the Provider's own grant and operator tables.
	rows, err := p.store.SystemPool().Query(ctx, `SELECT operator_id, count(DISTINCT customer_tenant_id)
		FROM provider_operator_delegations
		WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
		  AND operator_id NOT IN (SELECT id FROM provider_operators WHERE tenant_id = $1 AND active AND role <> '')
		  AND operator_id NOT IN (SELECT external_id FROM provider_operators WHERE tenant_id = $1 AND active AND role <> '')
		GROUP BY operator_id ORDER BY operator_id`, providerAuthorityTenant)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var holder GrantHolder
		if err := rows.Scan(&holder.OperatorID, &holder.Customers); err != nil {
			return out, err
		}
		out = append(out, holder)
	}
	return out, rows.Err()
}

type grantHolderLister interface {
	GrantHoldersWithoutAccount(context.Context) ([]GrantHolder, error)
}

func (h *handler) getDirectoryReadiness(w http.ResponseWriter, r *http.Request) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	if err := h.svc.requireAdminAccessRead(r.Context(), op); err != nil {
		writeProviderError(w, err)
		return
	}
	lister, ok := h.svc.access.(grantHolderLister)
	if !ok {
		writeProviderError(w, ErrNotFound)
		return
	}
	holders, err := lister.GrantHoldersWithoutAccount(r.Context())
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, directoryReadiness{DirectoryConnected: h.scim != nil, WithoutAccount: holders})
}

// printDirectoryCheck is the host command's answer to the same question.
func printDirectoryCheck(ctx context.Context, st *corestore.Store, stdout io.Writer) error {
	holders, err := NewPGAccessStore(st).GrantHoldersWithoutAccount(ctx)
	if err != nil {
		return fmt.Errorf("provider-grant: read grants and directory accounts: %w", err)
	}
	if len(holders) == 0 {
		_, err = fmt.Fprintln(stdout, "Everybody who holds a grant has an active directory account with a role.")
		return err
	}
	if _, err := fmt.Fprintln(stdout, "These operators hold grants and have no active directory account with a role. With the directory on, they cannot sign in:"); err != nil {
		return err
	}
	for _, holder := range holders {
		if _, err := fmt.Fprintf(stdout, "  %s  (customers: %d)\n", holder.OperatorID, holder.Customers); err != nil {
			return err
		}
	}
	return nil
}
