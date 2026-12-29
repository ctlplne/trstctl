// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/oneline"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// maxHandedOverTo bounds the recorded name of who takes a site.
const maxHandedOverTo = 200

type identityHandOverRequest struct {
	IdentityIDs []string `json:"identity_ids"`
	HandedTo    string   `json:"handed_to"`
	Preview     bool     `json:"preview,omitempty"`
}

// Results of handing over one site.
const (
	siteHandedOver        = "handed_over"
	siteWouldHandOver     = "would_hand_over"
	siteAlreadyHandedOver = "already_handed_over"
	siteCannotHandOver    = "cannot_hand_over"
	siteHandOverFailed    = "failed"
)

// handOverItem is what whoever takes a site needs to know about it.
type handOverItem struct {
	IdentityID   string               `json:"identity_id"`
	Name         string               `json:"name"`
	State        string               `json:"state"`
	Result       string               `json:"result,omitempty"`
	Detail       string               `json:"detail,omitempty"`
	HandedOverAt *time.Time           `json:"handed_over_at,omitempty"`
	HandedTo     string               `json:"handed_to,omitempty"`
	Certificate  *handOverCertificate `json:"certificate,omitempty"`
	Owner        *handOverOwner       `json:"owner,omitempty"`
	Destination  *handOverDestination `json:"destination,omitempty"`
}

type handOverCertificate struct {
	Serial      string     `json:"serial"`
	Fingerprint string     `json:"fingerprint"`
	Issuer      string     `json:"issuer"`
	DNSNames    []string   `json:"dns_names"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
}

type handOverOwner struct {
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
}

type handOverDestination struct {
	Name      string `json:"name"`
	Connector string `json:"connector"`
	Agent     string `json:"agent,omitempty"`
	// Files maps each setting of the destination that names a file, a place or
	// the address checked to its value.
	Files map[string]string `json:"files"`
}

type identityHandOverResponse struct {
	Preview bool `json:"preview"`
	// ApprovalRequired says that another person approves the hand-over before anything happens.
	ApprovalRequired bool           `json:"approval_required"`
	Items            []handOverItem `json:"items"`
}

type handedOverListResponse struct {
	Items []handOverItem `json:"items"`
	// Truncated says that older hand-overs exist than the list holds.
	Truncated bool `json:"truncated,omitempty"`
}

// handOverSettings are the destination settings that say where things are on the
// host. Settings that hold or point at a credential are never listed.
var handOverSettings = []string{"cert_path", "key_path", "chain_path", "fullchain_path", "ca_path", "keystore_path",
	"truststore_path", "profile", "site", "verify_address", "verify_server_name"}

// handOverIdentities ends trstctl's part in sites that somebody else takes:
// renewal and watching stop, and the certificate stays valid and in place. It
// ends the care for a site as closing it does, so it asks what closing asks:
// the right to revoke, the organization's rules on each site, and, where two
// people decide, one approval for exactly this set. Nothing changes before all
// of that holds. The owner and the deputy of each site are told.
//
//trstctl:mutation
func (a *API) handOverIdentities(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "handing sites over is not configured")
		}
		var req identityHandOverRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		ids, ok := selectedUUIDs(req.IdentityIDs, maxClosedSites)
		if !ok {
			return 0, nil, errStatus(http.StatusBadRequest, "name between 1 and 200 identities to hand over, each by its ID")
		}
		to := strings.TrimSpace(req.HandedTo)
		if to == "" || utf8.RuneCountInString(to) > maxHandedOverTo || strings.IndexFunc(to, unicode.IsControl) >= 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "say in handed_to who takes the sites, in at most 200 characters on one line")
		}
		set, err := a.handOverSet(ctx, tenantID, ids)
		if err != nil {
			return 0, nil, err
		}
		set.to = to
		principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
		resp := identityHandOverResponse{Preview: req.Preview, ApprovalRequired: set.approvalRequired, Items: set.items}
		if !req.Preview {
			if err := a.handOverSites(ctx, tenantID, idempotencyKey, principal, set); err != nil {
				return 0, nil, err
			}
		}
		if slices.ContainsFunc(resp.Items, func(i handOverItem) bool { return i.Result == siteHandOverFailed }) {
			return 0, nil, &waitingAnswer{status: http.StatusOK, body: resp}
		}
		return http.StatusOK, resp, nil
	})
}

// handOverCommand is the named sites of one hand-over and what it would do to each.
type handOverCommand struct {
	to    string
	items []handOverItem
	// named are the sites that are or can be handed over: a repeat after a stop
	// names the same set. eligible are those that still are to be.
	named, eligible  []string
	identities       map[string]store.Identity
	approvalRequired bool
}

func (a *API) handOverSet(ctx context.Context, tenantID string, ids []string) (*handOverCommand, error) {
	items, err := a.handOverItems(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	found, err := a.store.ListIdentitiesByIDs(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	set := &handOverCommand{items: items, identities: make(map[string]store.Identity, len(found))}
	for _, identity := range found {
		set.identities[identity.ID] = identity
	}
	for i := range items {
		item := &items[i]
		switch state := orchestrator.State(item.State); {
		case state == orchestrator.StateHandedOver:
			item.Result, item.Detail = siteAlreadyHandedOver, "This site was handed over already."
		case state != orchestrator.StateIssued && state != orchestrator.StateDeployed &&
			state != orchestrator.StateRenewing && state != orchestrator.StateRenewalFailed:
			item.Result, item.Detail = siteCannotHandOver, "Only a site with a certificate in use can be handed over."
			continue
		default:
			item.Result = siteWouldHandOver
			set.eligible = append(set.eligible, item.IdentityID)
			gate, err := a.revocationGate(ctx, tenantID, set.identities[item.IdentityID])
			if err != nil {
				return nil, err
			}
			set.approvalRequired = set.approvalRequired || gate.RequireApproval
		}
		set.named = append(set.named, item.IdentityID)
	}
	return set, nil
}

// handOverSites runs every check, spends the approval of the set where one is
// needed, hands each site over and tells the owners. It returns an error only
// while the command can be repeated as it is.
func (a *API) handOverSites(ctx context.Context, tenantID, commandKey string, principal authz.Principal, set *handOverCommand) error {
	reason := store.HandOverReasonPrefix + set.to
	if len(set.eligible) > 0 {
		if err := a.authorizeHandOver(ctx, tenantID, commandKey, principal, reason, set); err != nil {
			return err
		}
	}
	for i := range set.items {
		item := &set.items[i]
		if item.Result != siteWouldHandOver {
			continue
		}
		if err := a.orch.HandOver(ctx, tenantID, item.IdentityID, reason); err != nil {
			item.Result, item.Detail = siteHandOverFailed, "The site could not be handed over: "+closeFailure(err)+" Repeat the command."
			continue
		}
		now := time.Now().UTC()
		item.Result, item.State, item.HandedOverAt, item.HandedTo = siteHandedOver, string(orchestrator.StateHandedOver), &now, set.to
	}
	return a.tellOwners(ctx, tenantID, principal, set)
}

func (a *API) authorizeHandOver(ctx context.Context, tenantID, commandKey string, principal authz.Principal, reason string, set *handOverCommand) error {
	if !principal.Can(authz.CertsRevoke, authz.Scope{TenantID: tenantID}) {
		return errStatus(http.StatusForbidden, "forbidden: handing a site over ends its renewal and its warnings, so it requires the "+
			string(authz.CertsRevoke)+" authority, as closing it does")
	}
	recorded, err := a.orch.RecordedHandOverApproval(ctx, tenantID, commandKey)
	if err != nil {
		return err
	}
	authorize := a.endOfCareAuthorize(tenantID, principal, orchestrator.StateHandedOver, true)
	for _, id := range set.eligible {
		if err := authorize(ctx, set.identities[id]); err != nil {
			return a.handOverRefusal(err, len(set.named))
		}
	}
	if recorded != nil && set.approvalRequired {
		// The approval was for the sites as they were. A site that was taken back since
		// is another site to decide about, however long ago the command first ran.
		members, err := a.orch.IdentityRevocationMembers(ctx, tenantID, set.eligible)
		if err != nil {
			return err
		}
		if !projections.RevocationSetMembersUnchanged(*recorded, members) {
			return errStatus(http.StatusConflict, "a site of this command changed since it was approved, for example because it was taken back. "+
				"Nothing was handed over. To ask for a new approval, send the command with a new Idempotency-Key")
		}
	}
	if recorded == nil {
		if !set.approvalRequired {
			return nil
		}
		members, err := a.orch.IdentityRevocationMembers(ctx, tenantID, set.named)
		if err != nil {
			return err
		}
		review, asked := handOverReview(set)
		recorded, err = a.requireSetApproval(ctx, tenantID, commandKey, principal, projections.RevocationSetActionHandOver,
			reason, review, asked, members)
		if err != nil {
			return a.handOverRefusal(err, len(set.named))
		}
	}
	return approvalAPIError(a.orch.SpendHandOverApproval(ctx, tenantID, commandKey, reason, set.named, *recorded))
}

func (a *API) handOverRefusal(err error, sites int) error {
	var denial *gateError
	if !errors.As(err, &denial) {
		return approvalAPIError(err)
	}
	return setApprovalRefusal(denial, "certificate_approval_required",
		fmt.Sprintf("Handing over %d %s", sites, plural(sites, "site")), map[string]any{"identity_count": sites})
}

// handOverReview is the line reviewers read, and every site by name beside it.
func handOverReview(set *handOverCommand) (string, approvalresource.Asked) {
	sites := make([]string, 0, len(set.named))
	for _, id := range set.named {
		sites = append(sites, fmt.Sprintf("%s (%s)", oneline.Text(set.identities[id].Name, reviewedText), set.identities[id].Status))
	}
	named := sites[:min(len(sites), namedMembersInReview)]
	var asked approvalresource.Asked
	asked.Add("handed to", set.to)
	asked.Each("site", sites, "none")
	review := fmt.Sprintf("%d %s: %s", len(set.named), plural(len(set.named), "site"), strings.Join(named, "; "))
	if more := len(set.named) - len(named); more > 0 {
		review += fmt.Sprintf("; and %d more", more)
	}
	return review + ". Handing them to " + set.to + " ends their renewal and the warnings about them; their certificates stay valid.", asked
}

// tellOwners queues the message about every named site that is handed over to
// whoever this command names, so that a repeat after a stop tells what the first
// run did not.
func (a *API) tellOwners(ctx context.Context, tenantID string, principal authz.Principal, set *handOverCommand) error {
	handed, err := a.store.HandOversOf(ctx, tenantID, set.named)
	if err != nil {
		return err
	}
	var sites []handedOverSite
	for i := range set.items {
		item := &set.items[i]
		record, ok := handed[item.IdentityID]
		if !ok || record.To != set.to {
			continue
		}
		line := oneline.Text(item.Name, reviewedText)
		if item.Certificate != nil && item.Certificate.NotAfter != nil {
			line += " (certificate ends " + item.Certificate.NotAfter.UTC().Format("2006-01-02") + ")"
		}
		sites = append(sites, handedOverSite{identity: set.identities[item.IdentityID], line: line, sequence: record.Sequence})
	}
	if len(sites) == 0 {
		return nil
	}
	return a.tellOwnersOfHandOver(ctx, tenantID, set.to, principal.Subject, sites)
}

// listHandedOver lists the handed-over sites with what whoever took them needs.
func (a *API) listHandedOver(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	records, err := a.store.HandedOverIdentities(r.Context(), tenantID, wholeListPage+1)
	if err != nil {
		a.writeError(w, err)
		return
	}
	truncated := len(records) > wholeListPage
	records = records[:min(len(records), wholeListPage)]
	ids := make([]string, 0, len(records))
	for _, record := range records {
		ids = append(ids, record.IdentityID)
	}
	items, err := a.handOverItems(r.Context(), tenantID, ids)
	if err != nil {
		a.writeError(w, err)
		return
	}
	for i := range items {
		at := records[i].At.UTC()
		items[i].HandedOverAt, items[i].HandedTo = &at, records[i].To
	}
	a.writeJSON(w, http.StatusOK, handedOverListResponse{Items: items, Truncated: truncated})
}

// handOverItems reads each site, in the order named.
func (a *API) handOverItems(ctx context.Context, tenantID string, ids []string) ([]handOverItem, error) {
	items := make([]handOverItem, 0, len(ids))
	if len(ids) == 0 {
		return items, nil
	}
	found, err := a.store.ListIdentitiesByIDs(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	mayReadTargets := applicationSectionAllowed(ctx, tenantID, authz.ConnectorsRead)
	for _, id := range ids {
		index := slices.IndexFunc(found, func(identity store.Identity) bool { return identity.ID == id })
		if index < 0 {
			return nil, errStatus(http.StatusNotFound, "identity "+id+" was not found")
		}
		identity := found[index]
		if identity.Kind != store.KindX509Certificate {
			return nil, errStatus(http.StatusBadRequest, identity.Name+" is no certificate of a site, so there is no site to hand over")
		}
		item := handOverItem{IdentityID: identity.ID, Name: identity.Name, State: identity.Status}
		if item.Certificate, err = a.handOverCertificate(ctx, tenantID, identity); err != nil {
			return nil, err
		}
		if applicationSectionAllowed(ctx, tenantID, authz.OwnersRead) {
			if owner, err := a.store.GetOwner(ctx, tenantID, identity.OwnerID); err == nil {
				item.Owner = &handOverOwner{Name: owner.Name, Email: owner.Email}
			} else if !store.IsNotFound(err) {
				return nil, err
			}
		}
		if mayReadTargets {
			if item.Destination, err = a.handOverDestination(ctx, tenantID, identity); err != nil {
				return nil, err
			}
		}
		items = append(items, item)
	}
	return items, nil
}

// handOverCertificate is the certificate the site serves: the last one delivered,
// or else the newest active one issued for it.
func (a *API) handOverCertificate(ctx context.Context, tenantID string, identity store.Identity) (*handOverCertificate, error) {
	var cert store.Certificate
	fingerprint, delivered, err := a.store.LatestDeployedCertificateFingerprintForIdentity(ctx, tenantID, identity.ID)
	if err != nil {
		return nil, err
	}
	if delivered {
		cert, err = a.store.GetCertificateByFingerprint(ctx, tenantID, fingerprint)
		if err != nil && !store.IsNotFound(err) {
			return nil, err
		}
	}
	if cert.ID == "" {
		active, err := a.store.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, identity.OwnerID, identity.Name)
		if err != nil || len(active) == 0 {
			return nil, err
		}
		cert = active[len(active)-1]
	}
	return &handOverCertificate{Serial: cert.Serial, Fingerprint: cert.Fingerprint, Issuer: cert.Issuer,
		DNSNames: append([]string{}, cert.SANs...), NotAfter: cert.NotAfter}, nil
}

func (a *API) handOverDestination(ctx context.Context, tenantID string, identity store.Identity) (*handOverDestination, error) {
	targetID := targetIDFromIdentityAttrs(identity.Attributes)
	if targetID == "" {
		return nil, nil
	}
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, targetID)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := &handOverDestination{Name: target.Name, Connector: target.Type, Files: map[string]string{}}
	var config map[string]any
	if json.Unmarshal(target.Config, &config) == nil {
		for _, key := range handOverSettings {
			if value, ok := config[key].(string); ok && value != "" {
				out.Files[key] = value
			}
		}
	}
	if agentID, err := connector.TargetHostAgentID(target.Config); err == nil && agentID != "" && applicationSectionAllowed(ctx, tenantID, authz.AgentsRead) {
		if agent, err := a.store.GetAgent(ctx, tenantID, agentID); err == nil {
			out.Agent = agent.Name
		} else if !store.IsNotFound(err) {
			return nil, err
		}
	}
	return out, nil
}
