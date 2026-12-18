// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/store"
)

type identityIssuanceResultResponse struct {
	IssuanceFailureCode string                            `json:"issuance_failure_code,omitempty"`
	IdentityID          string                            `json:"identity_id"`
	RequestKey          string                            `json:"request_key"`
	State               string                            `json:"state"`
	Certificate         *certificateResponse              `json:"certificate,omitempty"`
	CertificatePEM      string                            `json:"certificate_pem,omitempty"` // Public certificates only.
	Delivery            *identityIssuanceDeliveryResponse `json:"delivery,omitempty"`
	Retry               *FirstIssuanceRetryReadiness      `json:"retry,omitempty"`
}

type identityIssuanceDeliveryResponse struct {
	Status   string `json:"status"`
	Attempts int    `json:"attempts"`
}

func (a *API) getIdentityIssuanceResult(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	keys, present := r.URL.Query()["request_key"]
	if !present || len(keys) != 1 || strings.TrimSpace(keys[0]) == "" || len(keys[0]) > 256 {
		a.writeError(w, errStatus(http.StatusBadRequest, "one bounded request_key is required"))
		return
	}
	result, err := a.store.GetIdentityIssuanceResult(r.Context(), tenantID, r.PathValue("id"), keys[0])
	if errors.Is(err, store.ErrIdempotencyConflict) {
		a.writeError(w, errStatus(http.StatusConflict, "the issuance result is ambiguous"))
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	out := identityIssuanceResultResponse{IdentityID: result.IdentityID, RequestKey: result.RequestKey, State: "unavailable"}
	if delivery := result.Delivery; delivery != nil {
		if result.Certificate == nil {
			out.IssuanceFailureCode = delivery.FailureCode
		}
		out.Delivery = &identityIssuanceDeliveryResponse{Status: delivery.Status, Attempts: delivery.Attempts}
		// A completed receiver without a leaf or a pending child job has
		// nothing left to poll. Preserve its receipt and report uncertainty.
		switch delivery.Status {
		case "pending", "processing":
			out.State = "pending"
		case "failed", "cancelled":
			out.State = delivery.Status
		}
		if delivery.Status == "cancelled" {
			out.Retry = &FirstIssuanceRetryReadiness{Reason: "This issuance was canceled after the identity was revoked or retired. It cannot be retried."}
		}
	}
	if cert := result.Certificate; cert != nil {
		chain, _, err := cert.RetainedPublicCertificate()
		if err != nil {
			a.writeError(w, errStatusFrom(http.StatusConflict, err))
			return
		}
		metadata := toCertificateResponse(*cert)
		out.State, out.Certificate, out.CertificatePEM = "issued", &metadata, string(chain)
	}
	if result.Delivery != nil && result.Delivery.Status == "failed" && result.Delivery.Agent {
		out.Retry = &FirstIssuanceRetryReadiness{Reason: "The agent job failed. Check the agent and the exact certificate result before recovering the deployment. Retrying the original CA handoff cannot repair the agent job."}
	} else if result.Delivery != nil && result.Delivery.Status == "failed" && a.firstIssuanceRetry != nil {
		readiness, err := a.firstIssuanceRetry.FirstIssuanceRetryReadiness(r.Context(), tenantID, result.IdentityID, result.RequestKey)
		if err != nil {
			readiness = FirstIssuanceRetryReadiness{Reason: "Recovery evidence could not be checked. Refresh after restoring service health."}
		}
		if readiness.VaultRefusalSHA256 != "" && !canRetryVaultSigning(r.Context(), tenantID) {
			readiness = FirstIssuanceRetryReadiness{Reason: "A new signing attempt needs both identity write and certificate issuance permissions. Ask an authorized operator to verify the Vault refusal."}
		}
		out.Retry = &readiness
	}
	// Issued means a recorded public result; certificate.status still reports
	// revocation/supersession. This never claims deployment or TLS verification.
	w.Header().Set("Cache-Control", "no-store")
	a.writeJSON(w, http.StatusOK, out)
}
