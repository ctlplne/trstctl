// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"strings"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

// deliveryReceiptsRead is how many of an identity's newest receipts one answer
// looks at, and failuresShown how many failed ones it lists.
const (
	deliveryReceiptsRead = 50
	failuresShown        = 5
)

// deliveryQuestion reports whether a question asks why a delivery failed.
func deliveryQuestion(question string) bool {
	q := strings.ToLower(question)
	has := func(words ...string) bool {
		for _, word := range words {
			if strings.Contains(q, word) {
				return true
			}
		}
		return false
	}
	return has("deploy", "deliver", "install") && has("why", "fail", "cause", "wrong")
}

// deliveryFailureAnswer answers why a certificate's delivery failed from the
// failed receipts of that identity, which record the reason, instead of from
// every event of the organization. The subject is an identity's ID or name.
func (a *API) deliveryFailureAnswer(r *http.Request, principal authz.Principal, req rcaRequest) (aiAnswer, bool, error) {
	subject := strings.TrimSpace(req.Subject)
	if a.store == nil || subject == "" || !deliveryQuestion(req.Question) {
		return aiAnswer{}, false, nil
	}
	ctx, tenantID := r.Context(), principal.TenantID
	scope := authz.Scope{TenantID: tenantID}
	if !principal.Can(authz.ConnectorsRead, scope) || !principal.Can(authz.IdentitiesRead, scope) {
		return aiAnswer{}, false, nil
	}
	var identity store.Identity
	var err error
	if _, parseErr := googleuuid.Parse(subject); parseErr == nil {
		identity, err = a.store.GetIdentity(ctx, tenantID, subject)
		if store.IsNotFound(err) {
			return aiAnswer{}, false, nil
		}
	} else {
		var found bool
		identity, found, err = a.store.FindIdentityByName(ctx, tenantID, subject)
		if err == nil && !found {
			return aiAnswer{}, false, nil
		}
	}
	if err != nil {
		return aiAnswer{}, false, err
	}
	receipts, err := a.store.ListConnectorDeliveryReceiptsNewestPage(ctx, tenantID, identity.ID, "", store.ZeroUUID, nil, deliveryReceiptsRead)
	if err != nil {
		return aiAnswer{}, false, err
	}
	var failed []store.ConnectorDeliveryReceipt
	for _, receipt := range receipts {
		if receipt.Status == servedstatus.ConnectorFailed || receipt.Status == servedstatus.ConnectorVerifyFailed {
			failed = append(failed, receipt)
		}
	}
	if len(failed) == 0 {
		return aiAnswer{}, false, nil
	}
	certificate, err := a.certificateWords(r, tenantID, identity)
	if err != nil {
		return aiAnswer{}, false, err
	}
	var text strings.Builder
	text.WriteString("The delivery of " + certificate + " failed. The receipts of this identity record why, newest first:\n")
	var citations []string
	for i, receipt := range failed {
		if i == failuresShown {
			break
		}
		citation := "delivery#" + receipt.ID
		citations = append(citations, citation)
		why := receipt.Detail
		if why == "" {
			why = receipt.Reason
		}
		text.WriteString("- [" + citation + "] " + receipt.UpdatedAt.UTC().Format("2006-01-02 15:04:05 UTC") + ", " +
			receipt.Connector + " to " + quotedName(receipt.Target) + ": " + aimodel.LocalRedactor(strings.Join(strings.Fields(why), " ")) + "\n")
	}
	if receipts[0].Status != servedstatus.ConnectorFailed && receipts[0].Status != servedstatus.ConnectorVerifyFailed {
		text.WriteString("A later attempt succeeded; the newest receipt is " + receipts[0].Status + ".\n")
	}
	payload, err := json.Marshal(struct {
		Subject string `json:"subject"`
		Items   int    `json:"items"`
	}{Subject: identity.ID, Items: len(citations)})
	if err != nil {
		return aiAnswer{}, false, err
	}
	audit := a.ai.be.Audit
	if audit == nil {
		audit = auditsink.Nop{}
	}
	if err := auditsink.Emit(ctx, audit, nil, "rca.evidence.gathered", tenantID, payload); err != nil {
		return aiAnswer{}, false, errStatus(http.StatusServiceUnavailable, "AI query audit is unavailable; retry the question")
	}
	return aiAnswer{Text: text.String(), Citations: citations, Sufficient: true, Grounded: true}, true, nil
}

// certificateWords names the identity's certificate by its names and serial.
func (a *API) certificateWords(r *http.Request, tenantID string, identity store.Identity) (string, error) {
	words := quotedName(identity.Name)
	cert, found, err := a.store.LatestActiveIdentityCertificate(r.Context(), tenantID, identity.ID)
	if err != nil || !found {
		return words, err
	}
	if len(cert.SANs) > 0 {
		words += " (names " + quotedName(strings.Join(cert.SANs, ", ")) + ", serial " + store.DisplaySerial(cert.Serial) + ")"
	} else {
		words += " (serial " + store.DisplaySerial(cert.Serial) + ")"
	}
	return words, nil
}
