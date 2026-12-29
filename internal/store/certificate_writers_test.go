// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// certificateWriters are the functions that write the certificates table. A statement on that
// table must come from an event that took the tenant's certificate order before it was appended
// (projections.CertificateMetadataEventTypes): any other event that reaches the read model after
// a later certificate would ask for a complete rebuild, and the read model stops. Scans run
// beside issuance, and once their findings wrote a status here directly. Before you add a
// function, name the event that calls it and check that the event is in that list.
var certificateWriters = map[string]string{
	"internal/store/broker_issuance.go:applyBrokerIssuanceTx":                          "part of recording a certificate",
	"internal/store/certificate.go:UpsertCertificate":                                  "tests and tools without an event log",
	"internal/store/certificate_der_recovery.go:ApplyCertificateDERRecoveredTx":        "certificate.der.recovered",
	"internal/store/certificate_key_attestation.go:ApplyCertificateDeviceCustodyTx":    "certificate.custody.device_attested",
	"internal/store/certificate_not_found.go:ApplyCertificatePresenceTx":               "certificate.presence.changed",
	"internal/store/certificate_not_found.go:applyReplacedByScanTx":                    "certificate.presence.changed",
	"internal/store/certificate_recording.go:ApplyCertificateRecordingHeadTx":          "part of recording a certificate; writes cursor columns that need no order",
	"internal/store/certificate_reprotection.go:ApplyCertificateReprotectionCutoverTx": "certificate.reprotection.cutover",
	"internal/store/certificate_restored.go:ApplyCertificateInServiceAgainTx":          "certificate.in_service_again",
	"internal/store/certificate_supersede.go:SupersedeObservedCertificatesAtTx":        "endpoint.verified",
	"internal/store/certificate_taken_back.go:MarkCertificateTakenBackTx":              "taken_back_at only, which needs no order",
	"internal/store/client_renewal.go:supersedeByClientSQL":                            "part of recording a certificate",
	"internal/store/client_renewal.go:supersedeInClusterSQL":                           "part of recording a certificate",
	"internal/store/lifecycle.go:MarkCertificateAlertedTx":                             "alerted_at only, which needs no order",
	"internal/store/lifecycle.go:RestoreCertificateAlertTx":                            "alerted_at only, which needs no order",
	"internal/store/migration_run.go:restoreMigrationCertificateTx":                    "migration.run.recorded",
	"internal/store/ownership_assignment.go:ApplyOwnershipAssignmentTx":                "ownership.assigned",
	"internal/store/privacy.go:ApplyPrivacyRetentionEnforcedTx":                        "privacy.retention.enforced",
	"internal/store/privacy.go:ApplyPrivacySubjectErasedTx":                            "privacy.subject.erased",
	"internal/store/projection.go:ApplyCertificateCustodyAttestedTx":                   "certificate.custody.attested",
	"internal/store/projection.go:ApplyCertificateRecordedTx":                          "certificate.recorded and the CA's own issuance events",
	"internal/store/projection.go:SetCertificateRevokedTx":                             "certificate.revoked and certificate.revocation_batch.applied",
	"internal/store/projection.go:SetCertificateSupersededTx":                          "certificate.superseded",
	"internal/store/projection.go:finishCertificateRecordingTx":                        "part of recording a certificate",
	"internal/store/projection.go:retireUnusedCertificatesTx":                          "part of recording a certificate",
	"internal/store/projection.go:supersedePredecessorTx":                              "part of recording a certificate",
}

func TestEveryWriterOfCertificatesIsKnown(t *testing.T) {
	writes := regexp.MustCompile(`(?:UPDATE|INSERT INTO|DELETE FROM) certificates\b`)
	functions := regexp.MustCompile(`(?m)^func (?:\([^)]*\) )?([A-Za-z0-9_]+)\(|^(?:const|var) ([A-Za-z0-9_]+) =`)
	found := map[string]bool{}
	repository := os.DirFS("../..")
	for _, tree := range repotree.Trees(t, "internal", "ee", "cmd") {
		if err := fs.WalkDir(repository, tree, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
				return err
			}
			source, err := fs.ReadFile(repository, path)
			if err != nil {
				return err
			}
			starts := functions.FindAllSubmatchIndex(source, -1)
			for _, at := range writes.FindAllIndex(source, -1) {
				name := ""
				for _, start := range starts {
					if start[0] > at[0] {
						break
					}
					if start[2] >= 0 {
						name = string(source[start[2]:start[3]])
					} else {
						name = string(source[start[4]:start[5]])
					}
				}
				found[path+":"+name] = true
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for writer := range found {
		if certificateWriters[writer] == "" {
			t.Errorf("%s writes the certificates table and is not in certificateWriters: read its comment first", writer)
		}
	}
	known := make([]string, 0, len(certificateWriters))
	for writer := range certificateWriters {
		known = append(known, writer)
	}
	slices.Sort(known)
	for _, writer := range known {
		if !found[writer] {
			t.Errorf("%s writes no certificates any more: take it out of certificateWriters", writer)
		}
	}
}
