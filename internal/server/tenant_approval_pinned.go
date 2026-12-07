// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"os"
	"path/filepath"

	"github.com/google/uuid"
)

// tenantApprovalPinnedProbe reports, for the child signer's pinned approver
// directory, whether a tenant runs zero-trust approval mode: a
// "<tenant-id>.pem" file is there. The directory is read on every call, so an
// approver pinned after startup counts at once, the same moment the signer
// starts demanding that tenant's approval. An empty dir means no tenant does.
// A signer on another host (signer.mode external) holds its own directory the
// control plane cannot see; there the probe cannot tell, and
// signer.tenant_approvers_dir is refused by configuration validation.
func tenantApprovalPinnedProbe(dir string) func(tenantID string) bool {
	if dir == "" {
		return nil
	}
	return func(tenantID string) bool {
		id, err := uuid.Parse(tenantID)
		if err != nil || id.String() != tenantID {
			return false
		}
		info, err := os.Stat(filepath.Join(dir, tenantID+".pem")) // #nosec G304 -- operator-configured signer directory, tenant id is a canonical UUID (CWE-22)
		return err == nil && info.Mode().IsRegular()
	}
}
