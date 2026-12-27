// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// keylessProjectorFiles are the files that build a projector without the
// protected receipt key. Each applies only events without sealed values, which
// the ingress stages without that key. A file that records a sealed event gets
// its projector from the deployment (the API's eventProjector, the service's
// own projector); a new file on this list needs the same check of its events.
var keylessProjectorFiles = []string{
	"api/acme_dns01.go",
	"api/api.go",
	"api/mdm_scep.go",
	"api/notifications.go",
	"api/secret_sync_workload_identity.go",
	"api/secrets_identity.go",
	"api/service_account_reconciliation.go",
	"api/service_account_reconciliation_fence.go",
	"api/service_account_reconciliation_review.go",
	"api/service_account_rotation.go",
	"api/service_account_rotation_cursor.go",
	"api/service_account_rotation_manifest.go",
	"api/service_account_step_recovery.go",
	"api/workload_attester_trust.go",
	"server/adcs_posture.go",
	"server/agent_certificate_binding.go",
	"server/agent_legacy_binding.go",
	"server/agentchannel.go",
	"server/agentchannel_kubernetes_posture.go",
	"server/attester_trust_recovery.go",
	"server/aws_honeytoken_scan.go",
	"server/breakglass_rotation.go",
	"server/ca_cross_sign_receipt.go",
	"server/ca_hierarchy.go",
	"server/ca_hierarchy_cancel.go",
	"server/ca_hierarchy_event.go",
	"server/ca_hierarchy_reconcile.go",
	"server/ca_hierarchy_rekey_execute.go",
	"server/ca_hierarchy_revoke.go",
	"server/ca_upstream_standing_approval.go",
	"server/cbom.go",
	"server/certificate_metadata_direct_append.go",
	"server/certificate_receipt_worker.go",
	"server/certificate_revocation_authority_recovery.go",
	"server/connector_right_size.go",
	"server/dynamic_secret_revocation.go",
	"server/ephemeral.go",
	"server/event_protection_source.go",
	"server/external_ca_ari_worker.go",
	"server/identity_terminal_recovery.go",
	"server/host_files.go", // paths, modes and fingerprints of files; no value of any
	"server/issuance.go",
	"server/issuance_recovery.go",
	"server/pam.go",
	"server/pkisecret_inventory_recovery.go",
	"server/secret_integrations.go",
	"server/secret_scoped_sync_worker.go",
	"server/secret_sync_reconcile.go",
	"server/secrets.go",
	"server/service_account_dependents_agent.go",
	"server/tsa_certificates.go",
	"server/windows_local_accounts_agent.go",
	"server/windows_local_rotation_agent.go",
}

// A projector built without the receipt key refuses an event with sealed
// values that the ingress staged under it, and the first call that records
// one answers 500. Nothing new may build one without being named here.
func TestKeylessProjectorsAreOnlyInReviewedFiles(t *testing.T) {
	keyless := regexp.MustCompile(`projections\.New\([^,()]*\)`)
	var found []string
	for prefix, dir := range map[string]string{"server/": ".", "api/": "../api"} {
		paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			source, err := os.ReadFile(path) // #nosec G304 -- a source file of this repository (CWE-22)
			if err != nil {
				t.Fatal(err)
			}
			if keyless.Match(source) {
				found = append(found, prefix+filepath.Base(path))
			}
		}
	}
	for _, name := range found {
		if !slices.Contains(keylessProjectorFiles, name) {
			t.Errorf("%s builds a projector without the receipt key; use the deployment's projector, or name the file in keylessProjectorFiles after checking that its events carry no sealed values", name)
		}
	}
	for _, name := range keylessProjectorFiles {
		if !slices.Contains(found, name) {
			t.Errorf("%s no longer builds a keyless projector; remove it from keylessProjectorFiles", name)
		}
	}
}
