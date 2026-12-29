// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// RecoverCertificateHistoryForTest lets real-PG integration tests measure the
// recovery boundary without adding a production hook. The caller holds the same
// privacy and certificate-order fences as the normal recording command.
func RecoverCertificateHistoryForTest(o *Orchestrator, ctx context.Context, tx pgx.Tx, tenantID, fingerprint string) error {
	start, err := o.store.StartCertificateRecordingTx(ctx, tx, tenantID, fingerprint)
	if err != nil {
		return err
	}
	_, _, _, err = o.catchUpCertificateRecordingTx(ctx, tx, tenantID, start, "", 0)
	return err
}

// ReverifyCertificateHistoryAlwaysForTest checks a page with every recording, however fast
// they follow each other.
func ReverifyCertificateHistoryAlwaysForTest(o *Orchestrator) { o.certificateReverifyEvery = 0 }

// CertificateHistoryReverifyPageForTest is how many already-verified history
// events one recording re-checks.
const CertificateHistoryReverifyPageForTest = certificateHistoryReverifyPage

// CertificateHistoryReverifyDueForTest asks whether a recording of the tenant at this time
// checks a page.
func CertificateHistoryReverifyDueForTest(o *Orchestrator, tenantID string, now time.Time) bool {
	return o.certificateHistoryReverifyDue(tenantID, now)
}
