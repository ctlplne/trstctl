// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/switchkit"
)

// Rebuild the preview instead of trusting caller-supplied counts or digest.
// Only fixed labels, totals and the verified digest may enter review. Keep
// the export, display name, owner details and endpoints out of the queue.
func (a *API) describeSwitchingReview(ctx context.Context, r *http.Request, body []byte, tenant string, intent *orchestrator.OperationApprovalIntent) error {
	view := r.WithContext(ctx)
	view.Body = io.NopCloser(bytes.NewReader(body))
	req, report, err := a.checkedSwitchingImport(ctx, view, tenant)
	if err != nil {
		return err
	}
	source := "file"
	if req.AccountOrder != nil {
		source = "CA account order"
	}
	created := 0
	for _, owner := range report.Owners {
		if owner.Create {
			created++
		}
	}
	counts := report.Counts
	intent.ResourceName = fmt.Sprintf("Observe certificates from a %s · rows %d · mapped %d · with gaps %d · expired %d · withheld %d · duplicates %d · unreadable %d · already known %d · new owners %d",
		source, report.Rows, counts[switchkit.OutcomeMapped], counts[switchkit.OutcomeMappedWithGaps], counts[switchkit.OutcomeExpired], counts[switchkit.OutcomeWithheld], counts[switchkit.OutcomeDuplicate], counts[switchkit.OutcomeUnparseable], report.Known, created)
	intent.EvidenceRefs = append(intent.EvidenceRefs, "preview:"+report.Digest)
	return nil
}
