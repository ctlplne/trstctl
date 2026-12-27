// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// objectRefPrefix marks the evidence that names an object a request acts on, so that what the
// request would do can be read when somebody decides.
const objectRefPrefix = "object:"

const (
	mcpHeadlineSize     = 200
	mcpEffectObjects    = 20
	mcpRequestNamedRefs = 100
)

var transitionVerbs = map[string]string{
	string(orchestrator.StateIssued): "Issue", string(orchestrator.StateRenewing): "Renew",
	string(orchestrator.StateRevoked): "Revoke", string(orchestrator.StateRetired): "Retire",
	string(orchestrator.StateDeployed): "Mark as deployed",
}

// askedHeadline says in one line what is asked, for the list of waiting approvals. It is
// read from the lines of the request, so it says nothing that they do not.
func askedHeadline(operation, summary, fallback string, lines []string) string {
	facts := map[string]string{}
	var certified []string
	seen := map[string]bool{}
	for _, fact := range askedFromEvidence(lines) {
		facts[fact.Argument] = fact.Text
		kind, _, _ := strings.Cut(fact.Argument, " ")
		named := fact.Argument == "common name" || strings.HasPrefix(fact.Argument, "DNS name") ||
			strings.HasPrefix(fact.Argument, "email address") || strings.HasPrefix(fact.Argument, "IP address") || kind == "URI"
		if named && !seen[fact.Text] {
			seen[fact.Text] = true
			// The common name leads.
			if fact.Argument == "common name" {
				certified = append([]string{fact.Text}, certified...)
				continue
			}
			certified = append(certified, fact.Text)
		}
	}
	// An object with its ID, as the line has it, or "" when only the ID is known.
	object := func(argument string) string {
		name, _, _ := strings.Cut(facts[argument], " (")
		if _, isID := mcpPublicUUID(name); isID || strings.HasPrefix(name, mcpNotShown) {
			return ""
		}
		return name
	}
	headline := ""
	if operation == "transitionIdentity" {
		verb := transitionVerbs[facts["to"]]
		if verb == "" {
			verb = "Move to " + facts["to"]
		}
		switch {
		case len(certified) > 1:
			headline = fmt.Sprintf("%s for %s and %d more %s", verb, certified[0], len(certified)-1, plural(len(certified)-1, "name"))
		case len(certified) == 1:
			headline = verb + " for " + certified[0]
		case object("id") != "":
			headline = verb + " for " + object("id")
		}
	} else {
		for _, argument := range []string{"id", "name", "display name", "label", "identity id", "certificate id", "certificate ids", "owner id"} {
			if object(argument) != "" {
				// The ID stays beside the name: two objects can share one.
				headline = summary + " · " + facts[argument]
				break
			}
		}
	}
	if headline == "" {
		return fallback
	}
	return mcpCleanText(headline, mcpHeadlineSize)
}

// askedObjects are the evidence references of the objects a request acts on.
func askedObjects(r *http.Request, operation, path string, body []byte) []string {
	var refs []string
	if id, ok := mcpPublicUUID(r.PathValue("id")); ok {
		if kind := mcpObjectKind("id", path); kind == "identity" || kind == "certificate" {
			refs = append(refs, objectRefPrefix+kind+":"+id)
		}
	}
	var many struct {
		Certificates []string `json:"certificate_ids"`
	}
	if operation == "bulkRevokeCertificates" && json.Unmarshal(body, &many) == nil {
		for _, raw := range many.Certificates[:min(len(many.Certificates), mcpRequestNamedRefs)] {
			if id, ok := mcpPublicUUID(raw); ok {
				refs = append(refs, objectRefPrefix+"certificate:"+id)
			}
		}
	}
	return refs
}

// requestEffects says what a waiting request of an assistant would do, as things stand now.
// It is read when somebody looks and is not stored.
func (a *API) requestEffects(ctx context.Context, tenantID string, record ApprovalRequestRecord) []approvalAsked {
	if a.store == nil || record.ResourceKind != store.MCPApprovalKind || record.Status != store.ApprovalStatusPending {
		return nil
	}
	operation := ""
	var identities, certificates []string
	for _, ref := range record.EvidenceRefs {
		if op, ok := strings.CutPrefix(ref, "operation:"); ok {
			operation = op
		}
		if id, ok := strings.CutPrefix(ref, objectRefPrefix+"identity:"); ok {
			identities = append(identities, id)
		}
		if id, ok := strings.CutPrefix(ref, objectRefPrefix+"certificate:"); ok {
			certificates = append(certificates, id)
		}
	}
	var out []string
	for _, id := range identities {
		if operation == "transitionIdentity" {
			out = append(out, a.transitionEffects(ctx, tenantID, id, record.EvidenceRefs)...)
		}
	}
	for _, id := range certificates[:min(len(certificates), mcpEffectObjects)] {
		cert, err := a.store.GetCertificate(ctx, tenantID, id)
		if err != nil {
			out = append(out, "The certificate "+id+" cannot be read now.")
			continue
		}
		out = append(out, a.certificateSentence(ctx, tenantID, cert))
	}
	if more := len(certificates) - mcpEffectObjects; more > 0 {
		out = append(out, strconv.Itoa(more)+" more certificates are listed above by ID.")
	}
	if len(certificates) > 0 && strings.Contains(strings.ToLower(operation), "revoke") {
		out = append(out, "Revocation cannot be undone.")
	}
	asked := make([]approvalAsked, 0, len(out))
	for i, text := range out {
		asked = append(asked, approvalAsked{Argument: "what it does " + strconv.Itoa(i+1), Text: mcpCleanText(text, mcpAskedTextSize)})
	}
	return asked
}

func (a *API) certificateSentence(ctx context.Context, tenantID string, cert store.Certificate) string {
	words := "Certificate " + cert.Subject + ", serial " + cert.Serial + ", " + cert.Status
	if cert.NotAfter != nil {
		words += ", ends " + cert.NotAfter.UTC().Format(time.DateOnly)
	}
	if cert.OwnerID != nil {
		if owner, err := a.store.GetOwner(ctx, tenantID, *cert.OwnerID); err == nil {
			words += ", owner " + owner.Name
		}
	}
	if cert.DeploymentLocation != "" {
		words += ", installed at " + cert.DeploymentLocation
	}
	return words + "."
}

// transitionEffects reads the preview of a lifecycle change for the person who decides.
func (a *API) transitionEffects(ctx context.Context, tenantID, id string, evidence []string) []string {
	var to, reason string
	for _, fact := range askedFromEvidence(evidence) {
		switch fact.Argument {
		case "to":
			to = fact.Text
		case "reason":
			reason = fact.Text
		}
	}
	plan, err := a.identityTransitionPlan(ctx, tenantID, id, transitionRequest{To: to, Reason: reason})
	if err != nil {
		var refusal *apiError
		if errors.As(err, &refusal) {
			return []string{"This change can no longer be made: " + refusal.detail}
		}
		var transition *orchestrator.TransitionError
		if errors.As(err, &transition) {
			return []string{"This change can no longer be made: the certificate is " + string(transition.From) + " now."}
		}
		return []string{"What this change would do cannot be read now."}
	}
	out := []string{fmt.Sprintf("%s moves from %s to %s. Owner: %s.", plan.IdentityName, plan.From, plan.To, plan.OwnerName)}
	certs, err := a.store.IdentityRevocationCertificates(ctx, tenantID, id, mcpEffectObjects+1)
	if err != nil {
		return append(out, "Its certificates cannot be read now.")
	}
	for _, cert := range certs[:min(len(certs), mcpEffectObjects)] {
		out = append(out, a.certificateSentence(ctx, tenantID, cert))
	}
	if len(certs) > mcpEffectObjects {
		out = append(out, "There are more certificates; see the identity.")
	}
	if identity, err := a.store.GetIdentity(ctx, tenantID, id); err == nil {
		if target, err := a.store.GetDeploymentTarget(ctx, tenantID, boundTargetID(identity)); err == nil {
			out = append(out, "Destination: "+target.Name+".")
		}
		// The preview of an issuance is made without the certificate request, so of its
		// warnings only the fact of who signs holds.
		if to == string(orchestrator.StateIssued) {
			fact, _ := issuingAuthorityFacts(identity.Attributes)
			return append(out, fact)
		}
	}
	out = append(out, plan.ExecutionEffects...)
	for _, warning := range plan.Warnings {
		// The advice to call another route is for the requester, not for the reviewer.
		warning, _, _ = strings.Cut(warning, " To withdraw the certificate")
		if !slices.Contains(out, warning) {
			out = append(out, warning)
		}
	}
	if to == string(orchestrator.StateRevoked) || to == string(orchestrator.StateRetired) {
		out = append(out, "This cannot be undone.")
	}
	return out
}
