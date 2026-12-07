// SPDX-License-Identifier: BUSL-1.1

package store

// Zero-trust approval mode: a tenant's own approver key is pinned in the
// signer, so signatures for the tenant's CA keys need the tenant's approval and
// the deployment host cannot approve for it. The pin lives with the signer,
// not in the database, so the server hands the store a probe that asks the
// signer's pinned set. Single-operator mode lets one person approve their own
// requests; the two are opposite stances on who approves, so a tenant never
// holds both.

// SetTenantApprovalPinnedProbe installs the probe that reports whether a
// tenant is in zero-trust approval mode. It is called once at startup; a nil
// probe means no tenant is.
func (s *Store) SetTenantApprovalPinnedProbe(probe func(tenantID string) bool) {
	if probe == nil {
		s.tenantApprovalPinned.Store(nil)
		return
	}
	s.tenantApprovalPinned.Store(&probe)
}

// TenantApprovalPinned reports whether the tenant runs zero-trust approval
// mode.
func (s *Store) TenantApprovalPinned(tenantID string) bool {
	probe := s.tenantApprovalPinned.Load()
	return probe != nil && (*probe)(tenantID)
}
