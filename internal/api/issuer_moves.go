// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/heldkey"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

// Moving every certificate that one authority issued. The preview builds one ordinary
// endpoint binding request for each site and reviews it with that binding's own preview.
// The start records the reviewed requests, then creates each binding through the ordinary
// command, under an idempotency key derived from the move and the site. Waiting for an
// approval, a second press, a reload and a second browser therefore all continue the same
// work, and progress is read from each identity and its delivery receipts.

const (
	issuerMoveBound            = "bound"
	issuerMoveAwaitingApproval = "awaiting_approval"
	issuerMoveFailed           = "failed"

	issuerStateCannotMove      = "cannot_move"
	issuerStateNotStarted      = "not_started"
	issuerStateWaitingApproval = "waiting_approval"
	issuerStateIssuing         = "issuing"
	issuerStateInstalled       = "installed"
	issuerStateServed          = "served"
	issuerStateFailed          = "failed"
	issuerStateRollingBack     = "rolling_back"
	issuerStateRolledBack      = "rolled_back"

	maxIssuerMoves = 50
)

// issuerMoveChoice is what only a person knows about one site. A value left empty takes
// what trstctl knows, then the value given once for the whole move.
type issuerMoveChoice struct {
	Key  string `json:"key"`
	Skip bool   `json:"skip,omitempty"`
	// Confirmed is a person's word that the host of a found site serves it, needed where the
	// host cannot prove the key: a certificate is public, so a host could claim any site.
	Confirmed     bool   `json:"confirmed,omitempty"`
	OwnerID       string `json:"owner_id,omitempty"`
	Connector     string `json:"connector,omitempty"`
	HostProfile   string `json:"host_profile,omitempty"`
	CertPath      string `json:"cert_path,omitempty"`
	KeyPath       string `json:"key_path,omitempty"`
	VerifyAddress string `json:"verify_address,omitempty"`
	// A found site with a wildcard name needs the person's acceptance, and a
	// name under the wildcard to check the listener with.
	VerifyServerName     string `json:"verify_server_name,omitempty"`
	WildcardAcknowledged bool   `json:"wildcard_blast_radius_acknowledged,omitempty"`
}

type issuerMoveRequest struct {
	issuerMoveSelector
	ToIssuer            endpointIssuerRequest `json:"to_issuer"`
	ProfileName         string                `json:"profile_name,omitempty"`
	OwnerID             string                `json:"owner_id,omitempty"`
	SubjectKeyAlgorithm string                `json:"subject_key_algorithm,omitempty"`
	Connector           string                `json:"connector,omitempty"`
	HostProfile         string                `json:"host_profile,omitempty"`
	Reason              string                `json:"reason,omitempty"`
	Sites               []issuerMoveChoice    `json:"sites,omitempty"`
	PreviewDigest       string                `json:"preview_digest,omitempty"`
}

type issuerMovePlanSite struct {
	issuerSite
	Movable        bool                            `json:"movable"`
	Needs          []string                        `json:"needs,omitempty"`
	NewKey         string                          `json:"new_key,omitempty"`
	KeyTypeChanges bool                            `json:"key_type_changes,omitempty"`
	Preview        *endpointBindingPreviewResponse `json:"preview,omitempty"`
}

type issuerMovePreview struct {
	Authority  string               `json:"authority"`
	IssuerName string               `json:"issuer_name"`
	Digest     string               `json:"digest"`
	Items      []issuerMovePlanSite `json:"items"`
	Movable    int                  `json:"movable"`
	Blocked    int                  `json:"blocked"`
	Total      int                  `json:"total"`
	// Selected counts the sites that the request names; all of them when it names none.
	Selected  int  `json:"selected"`
	Truncated bool `json:"truncated,omitempty"`
}

type issuerMoveSiteView struct {
	Ordinal           int    `json:"ordinal"`
	Key               string `json:"key"`
	Name              string `json:"name"`
	Place             string `json:"place"`
	State             string `json:"state"`
	Detail            string `json:"detail,omitempty"`
	CurrentKey        string `json:"current_key,omitempty"`
	NewKey            string `json:"new_key,omitempty"`
	IdentityID        string `json:"identity_id,omitempty"`
	TargetID          string `json:"target_id,omitempty"`
	ApprovalRequestID string `json:"approval_request_id,omitempty"`
	CanRetry          bool   `json:"can_retry"`
	CanRollback       bool   `json:"can_rollback"`
	RollbackRefused   string `json:"rollback_refused,omitempty"`
	// Unused is the certificate of this site that nothing renews any more and that its
	// CA still calls valid: the old one after the move, the new one after going back.
	Unused *issuerMoveUnused `json:"unused_certificate,omitempty"`
}

// issuerMoveUnused names what is left to revoke, by the identity that revokes it.
type issuerMoveUnused struct {
	IdentityID string     `json:"identity_id"`
	Serial     string     `json:"serial"`
	Issuer     string     `json:"issuer"`
	NotAfter   *time.Time `json:"not_after,omitempty"`
}

type issuerMoveView struct {
	ID          string               `json:"id"`
	Authority   string               `json:"authority"`
	IssuerName  string               `json:"issuer_name"`
	CreatedBy   string               `json:"created_by"`
	CreatedAt   time.Time            `json:"created_at"`
	CanContinue bool                 `json:"can_continue"`
	Sites       []issuerMoveSiteView `json:"sites"`
	// WayBack says what taking a site back does.
	WayBack string `json:"way_back"`
}

// issuerMoveSummary is one row of the list, read from the move as it was stored. Where each
// site stands now is read only for one move, because that costs several reads per site.
type issuerMoveSummary struct {
	ID         string    `json:"id"`
	Authority  string    `json:"authority"`
	IssuerName string    `json:"issuer_name"`
	CreatedBy  string    `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
	Sites      int       `json:"sites"`
	// These count what creating each site's binding last answered.
	Requested        int `json:"requested"`
	AwaitingApproval int `json:"awaiting_approval"`
	Failed           int `json:"failed"`
	NotStarted       int `json:"not_started"`
	CannotMove       int `json:"cannot_move"`
}

func summarizeIssuerMove(move store.IssuerMove) issuerMoveSummary {
	out := issuerMoveSummary{ID: move.ID, Authority: move.Authority, IssuerName: move.IssuerName,
		CreatedBy: move.CreatedBy, CreatedAt: move.CreatedAt, Sites: len(move.Sites)}
	for _, site := range move.Sites {
		switch {
		case len(site.Request) == 0:
			out.CannotMove++
		case site.Outcome == issuerMoveBound:
			out.Requested++
		case site.Outcome == issuerMoveAwaitingApproval:
			out.AwaitingApproval++
		case site.Outcome == issuerMoveFailed:
			out.Failed++
		default:
			out.NotStarted++
		}
	}
	return out
}

type issuerMoveActionRequest struct {
	Sites  []int  `json:"sites,omitempty"`
	Reason string `json:"reason,omitempty"`
}

func decodeIssuerMoveRequest(r *http.Request) (issuerMoveRequest, error) {
	var req issuerMoveRequest
	if err := decodeJSON(r, &req); err != nil {
		return req, errWithStatus(http.StatusBadRequest, err)
	}
	if len(req.Sites) > maxEndpointBindingBatch {
		return req, errStatus(http.StatusBadRequest, "sites holds at most 100 choices")
	}
	if req.ToIssuer.Source == "" || req.ToIssuer.ID == "" {
		return req, errStatus(http.StatusBadRequest, "to_issuer is required: choose the authority that issues the replacements")
	}
	if req.ToIssuer.Source == endpointIssuerPrivate && req.ToIssuer.ID == req.AuthorityID {
		return req, errStatus(http.StatusBadRequest, "choose another authority: these certificates come from the one selected")
	}
	if req.Reason = strings.TrimSpace(req.Reason); req.Reason == "" {
		req.Reason = "move to another certificate authority"
	}
	if len(req.Reason) > 200 {
		return req, errStatus(http.StatusBadRequest, "reason is at most 200 characters")
	}
	return req, nil
}

func requireTenantReads(ctx context.Context, tenantID string, permissions ...authz.Permission) error {
	p, _ := ctx.Value(principalCtxKey).(authz.Principal)
	for _, permission := range permissions {
		if !p.Can(permission, authz.Scope{TenantID: tenantID}) {
			return errStatus(http.StatusForbidden, "this list names hosts, files and destinations, so it also requires "+string(permission))
		}
	}
	return nil
}

// issuerSiteRequest is the endpoint binding request of one site, or what is still needed.
func issuerSiteRequest(req issuerMoveRequest, site issuerSite, choice issuerMoveChoice) (endpointBindingRequest, []string, error) {
	out := endpointBindingRequest{IdentityName: site.Name, ProfileName: req.ProfileName, Issuer: req.ToIssuer,
		SubjectKeyAlgorithm: req.SubjectKeyAlgorithm, Reason: req.Reason,
		OwnerID: firstNonEmpty(choice.OwnerID, site.OwnerID, req.OwnerID), WildcardAcknowledged: choice.WildcardAcknowledged}
	var needs []string
	if out.OwnerID == "" {
		needs = append(needs, "owner_id")
	}
	if site.Kind == issuerSiteManaged {
		out.ReplaceIdentityID, out.TargetID = site.IdentityID, site.TargetID
		return out, needs, nil
	}
	service := firstNonEmpty(choice.Connector, req.Connector)
	if proof, _ := issuerSiteProof(site, service); proof != issuerProofHost && !choice.Confirmed {
		needs = append(needs, "confirmation")
	}
	certPath := firstNonEmpty(choice.CertPath, site.CertPath)
	keyPath := firstNonEmpty(choice.KeyPath, site.KeyPath)
	if !hostFileConnector(service) {
		needs = append(needs, "connector")
	}
	if keyPath == "" {
		needs = append(needs, "key_path")
	}
	config := map[string]any{"executor": "agent", "required_agent_id": site.AgentID, "required_agent_role": "host",
		"profile": firstNonEmpty(choice.HostProfile, req.HostProfile, "default"), "cert_path": certPath, "key_path": keyPath}
	// A host that can prove the key is asked to, also when a person confirmed the site.
	switch {
	case site.hostProves && relay.CanProveHeldKey(service):
		config[heldkey.ConfigDemand] = transport.HeldKeyDemand{CertificateSHA256: site.Fingerprint, SPKISHA256: site.spki,
			Issuer: site.issuerName, IssuerSignatureRequired: !choice.Confirmed}
	case choice.Confirmed:
		// No proof can be had, so the person's word stands in its place.
		config[heldkey.ConfigOldKeyLost] = true
	}
	wildcard := strings.HasPrefix(site.Name, "*.")
	if wildcard && !choice.WildcardAcknowledged {
		needs = append(needs, "wildcard_acknowledgement")
	}
	if address := choice.VerifyAddress; address != "" {
		serverName := firstNonEmpty(choice.VerifyServerName, site.Name)
		if wildcard && choice.VerifyServerName == "" {
			needs = append(needs, "verify_server_name")
		}
		config["verify_address"], config["verify_server_name"] = address, serverName
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return out, nil, err
	}
	out.Target = &deploymentTargetRequest{Name: site.Name + " on " + site.AgentName + " (" + certPath + ")", Connector: service, Config: raw}
	return out, needs, nil
}

func issuerNeedsText(needs []string) string {
	words := map[string]string{"confirmation": "your confirmation that this host serves the site", "owner_id": "an owner", "connector": "the service that uses the certificate", "key_path": "the private key file",
		"wildcard_acknowledgement": "your acceptance that the wildcard certificate works for every host under its domain", "verify_server_name": "a host name under the wildcard to check the address with"}
	parts := make([]string, len(needs))
	for i, need := range needs {
		parts[i] = words[need]
	}
	return "Still needed: " + strings.Join(parts, ", ") + "."
}

// planIssuerMove reviews every site and returns, for each movable one, the exact request
// with its preview fingerprint.
func (a *API) planIssuerMove(r *http.Request, tenantID string, req issuerMoveRequest) (issuerMovePreview, []store.IssuerMoveSite, error) {
	ctx := r.Context()
	list, err := a.issuerSites(ctx, tenantID, req.issuerMoveSelector)
	if err != nil {
		return issuerMovePreview{}, nil, err
	}
	choices, shown, err := issuerMoveScope(list.Items, req.Sites)
	if err != nil {
		return issuerMovePreview{}, nil, err
	}
	out := issuerMovePreview{Authority: list.Authority, IssuerName: list.IssuerName, Total: list.Total,
		Truncated: len(shown) < list.Total, Items: make([]issuerMovePlanSite, 0, len(shown))}
	sites := make([]store.IssuerMoveSite, 0, len(shown))
	names := map[string]bool{}
	for _, found := range shown {
		item := issuerMovePlanSite{issuerSite: found}
		if found.Kind == issuerSiteFound {
			item.Proof, item.ProofNote = issuerSiteProof(found, firstNonEmpty(choices[found.Key].Connector, req.Connector))
		}
		// A site's ordinal is its place in the stored move, which holds only the
		// selected sites: what each site answers is recorded by that place.
		kept := store.IssuerMoveSite{Ordinal: len(sites), Key: found.Key, Name: found.Name, Place: issuerSitePlace(found), CurrentKey: found.CurrentKey}
		choice, named := choices[found.Key]
		// A request that names sites moves those and no other.
		if len(req.Sites) > 0 && !named {
			item.Reason = "Not named in this move."
			out.Items = append(out.Items, item)
			continue
		}
		out.Selected++
		switch {
		case found.Kind == issuerSiteCannotMove:
		case choice.Skip:
			item.Reason = "Left out of this move."
		default:
			binding, needs, err := issuerSiteRequest(req, found, choice)
			if err != nil {
				return out, nil, err
			}
			if item.Needs = needs; len(needs) > 0 {
				item.Reason = issuerNeedsText(needs)
				break
			}
			// A second server of one name is added to the first one after it is installed.
			if found.Kind == issuerSiteFound && names[found.Name] {
				item.Reason = "Another site in this move has the same name. Move that one first, then add this server on the Destinations page."
				break
			}
			names[found.Name] = true
			if err := a.reviewIssuerSite(r, tenantID, binding, &item, &kept); err != nil {
				return out, nil, err
			}
		}
		if item.Movable {
			out.Movable++
		} else {
			out.Blocked++
			kept.Detail = item.Reason
		}
		out.Items = append(out.Items, item)
		sites = append(sites, kept)
	}
	reviewed, err := json.Marshal(struct {
		Authority string
		Sites     []store.IssuerMoveSite
	}{list.Authority, sites})
	if err != nil {
		return out, nil, err
	}
	out.Digest = "sha256:" + crypto.SHA256Hex(reviewed)
	return out, sites, nil
}

// issuerMoveScope returns what the request says about each site it names, and the sites that
// the review shows: the first page, and every named site beyond it. A request that names
// none takes the first page.
func issuerMoveScope(all []issuerSite, named []issuerMoveChoice) (map[string]issuerMoveChoice, []issuerSite, error) {
	known := make(map[string]bool, len(all))
	for _, site := range all {
		known[site.Key] = true
	}
	choices := make(map[string]issuerMoveChoice, len(named))
	for _, choice := range named {
		if !known[choice.Key] {
			return nil, nil, errStatus(http.StatusBadRequest, "sites names "+choice.Key+", which is not a site of this authority; read the list of sites again")
		}
		choices[choice.Key] = choice
	}
	first := min(len(all), maxEndpointBindingBatch)
	shown := slices.Clone(all[:first])
	for _, site := range all[first:] {
		if _, ok := choices[site.Key]; ok {
			shown = append(shown, site)
		}
	}
	return choices, shown, nil
}

// reviewIssuerSite holds one site to the ordinary preview of its binding.
func (a *API) reviewIssuerSite(r *http.Request, tenantID string, binding endpointBindingRequest, item *issuerMovePlanSite, kept *store.IssuerMoveSite) error {
	raw, err := json.Marshal(binding)
	if err != nil {
		return err
	}
	review, err := a.previewBatchSite(r, tenantID, kept.Ordinal, raw)
	if err != nil {
		return err
	}
	item.Movable, item.Preview, item.NewKey, item.KeyTypeChanges = review.Movable, review.Preview, review.NewKey, review.KeyTypeChanges
	if !review.Movable {
		item.Reason = review.Reason
		return nil
	}
	item.CurrentKey = firstNonEmpty(review.CurrentKey, item.CurrentKey)
	binding.PreviewFingerprint = review.Preview.RequestFingerprint
	kept.CurrentKey, kept.NewKey = item.CurrentKey, review.NewKey
	kept.Request, err = json.Marshal(binding)
	return err
}

func issuerSitePlace(site issuerSite) string {
	switch {
	case site.TargetName != "":
		return site.TargetName
	case site.AgentName != "":
		return site.AgentName + ": " + site.CertPath
	default:
		return site.Address
	}
}

func (a *API) previewIssuerMove(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := requireEndpointIssuancePermission(r.Context(), tenantID); err != nil {
		a.writeError(w, err)
		return
	}
	if err := requireTenantReads(r.Context(), tenantID, authz.DiscoveryRead, authz.CertsRead); err != nil {
		a.writeError(w, err)
		return
	}
	req, err := decodeIssuerMoveRequest(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	preview, _, err := a.planIssuerMove(r, tenantID, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, preview)
}

// withIssuerMoveSite runs fn on one site as it now stands, under the organization's move
// lock. A move takes the lock for one site at a time: there are few lock connections, and
// a run of a hundred sites must not keep one of them from everything else that locks.
func (a *API) withIssuerMoveSite(ctx context.Context, tenantID, moveID string, ordinal int, fn func(store.IssuerMoveSite) error) error {
	return a.store.WithIssuerMoveLock(ctx, tenantID, func() error {
		move, err := a.store.GetIssuerMove(ctx, tenantID, moveID)
		if err != nil {
			return err
		}
		for _, site := range move.Sites {
			if site.Ordinal == ordinal {
				return fn(site)
			}
		}
		return nil
	})
}

//trstctl:mutation
func (a *API) startIssuerMove(w http.ResponseWriter, r *http.Request) {
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if err := requireEndpointIssuancePermission(ctx, tenantID); err != nil {
			return 0, nil, err
		}
		if err := requireTenantReads(ctx, tenantID, authz.DiscoveryRead, authz.CertsRead); err != nil {
			return 0, nil, err
		}
		req, err := decodeIssuerMoveRequest(r)
		if err != nil {
			return 0, nil, err
		}
		view, err := a.startReviewedIssuerMove(r.WithContext(ctx), tenantID, req)
		return http.StatusCreated, view, err
	})
}

// startReviewedIssuerMove records the reviewed move and runs what it can. The
// move has the same identifier for the same person and review, so a second call
// continues it.
func (a *API) startReviewedIssuerMove(r *http.Request, tenantID string, req issuerMoveRequest) (issuerMoveView, error) {
	ctx := r.Context()
	if req.PreviewDigest == "" {
		return issuerMoveView{}, errStatus(http.StatusBadRequest, "preview_digest is required: preview the move, review it, then start that digest")
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	id := orchestrator.IssuerMoveID(tenantID, principal.Subject, req.PreviewDigest)
	move, err := a.store.GetIssuerMove(ctx, tenantID, id)
	if errors.Is(err, store.ErrIssuerMoveNotFound) {
		move, err = a.recordIssuerMove(r, tenantID, id, principal.Subject, req)
	}
	if err != nil {
		return issuerMoveView{}, err
	}
	if err := a.advanceIssuerMove(ctx, tenantID, move, nil); err != nil {
		return issuerMoveView{}, err
	}
	return a.issuerMoveDetail(ctx, tenantID, id)
}

func (a *API) recordIssuerMove(r *http.Request, tenantID, id, subject string, req issuerMoveRequest) (store.IssuerMove, error) {
	preview, sites, err := a.planIssuerMove(r, tenantID, req)
	if err != nil {
		return store.IssuerMove{}, err
	}
	if preview.Digest != req.PreviewDigest {
		return store.IssuerMove{}, errStatus(http.StatusConflict, "a site, its owner, its destination or a rule changed since the preview; preview again")
	}
	if preview.Movable == 0 {
		return store.IssuerMove{}, errStatus(http.StatusBadRequest, "no site can be moved; read the reason on each site in the preview")
	}
	// The review of every site above took no lock. Only the record itself does, and a
	// parallel start that got there first has recorded the same move.
	var move store.IssuerMove
	err = a.store.WithIssuerMoveLock(r.Context(), tenantID, func() error {
		move, err = a.store.GetIssuerMove(r.Context(), tenantID, id)
		if !errors.Is(err, store.ErrIssuerMoveNotFound) {
			return err
		}
		if err := a.orch.RecordIssuerMoveStarted(r.Context(), tenantID, projections.IssuerMoveStarted{MoveID: id,
			Authority: preview.Authority, IssuerName: preview.IssuerName, CreatedBy: subject, Sites: sites}); err != nil {
			return err
		}
		move, err = a.store.GetIssuerMove(r.Context(), tenantID, id)
		return err
	})
	return move, err
}

// advanceIssuerMove runs every selected site that has something left to do. A refusal
// stays with its site; only a failure of the service stops the move.
func (a *API) advanceIssuerMove(ctx context.Context, tenantID string, move store.IssuerMove, only []int) error {
	for _, listed := range move.Sites {
		if len(listed.Request) == 0 || (only != nil && !slices.Contains(only, listed.Ordinal)) {
			continue
		}
		if err := a.withIssuerMoveSite(ctx, tenantID, move.ID, listed.Ordinal, func(site store.IssuerMoveSite) error {
			return a.advanceIssuerSite(ctx, tenantID, move.ID, site)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (a *API) advanceIssuerSite(ctx context.Context, tenantID, moveID string, site store.IssuerMoveSite) error {
	progress, err := a.issuerSiteProgress(ctx, tenantID, site)
	if err != nil {
		return err
	}
	switch {
	case progress.retry != nil:
		if err := a.orch.RetryHostDelivery(ctx, tenantID, progress.retryReceipt, *progress.retry); err != nil && !errors.Is(err, store.ErrHostRetryChanged) {
			return err
		}
	case progress.unbound:
		return a.bindIssuerSite(ctx, tenantID, moveID, site)
	}
	return nil
}

func (a *API) bindIssuerSite(ctx context.Context, tenantID, moveID string, site store.IssuerMoveSite) error {
	req, err := parseEndpointBindingRequest(site.Request)
	if err != nil {
		return err
	}
	out := projections.IssuerMoveSiteRecorded{MoveID: moveID, Ordinal: site.Ordinal, Outcome: issuerMoveBound}
	_, prepared, err := a.bindEndpoint(ctx, tenantID, req, "issuer-move:"+moveID+":"+strconv.Itoa(site.Ordinal))
	out.IdentityID, out.TargetID = firstNonEmpty(prepared.Identity.ID, site.IdentityID), firstNonEmpty(prepared.Target.ID, site.TargetID)
	if err != nil {
		var refusal *apiError
		switch {
		case store.IsBusy(err) || store.IsUnavailable(err) || ctx.Err() != nil:
			return err
		case errors.As(err, &refusal) && refusal.status < http.StatusInternalServerError:
			out.Outcome, out.Detail = issuerMoveFailed, refusal.detail
			if refusal.ext["code"] == "identity_approval_required" {
				out.Outcome = issuerMoveAwaitingApproval
				out.ApprovalRequestID, _ = refusal.ext["approval_request_id"].(string)
			}
		case store.IsNotFound(err):
			out.Outcome, out.Detail = issuerMoveFailed, "The owner, destination or authority of this site no longer exists."
		default:
			return err
		}
	}
	if out.IdentityID == site.IdentityID && out.TargetID == site.TargetID && out.Outcome == site.Outcome &&
		out.Detail == site.Detail && out.ApprovalRequestID == site.ApprovalRequestID {
		return nil
	}
	return a.orch.RecordIssuerMoveSite(ctx, tenantID, out)
}

type issuerSiteState struct {
	state, detail string
	// unbound means creating the binding has not finished, so continuing runs it.
	unbound      bool
	canRollback  bool
	retry        *store.HostDeliveryRetry
	retryReceipt string
	// neverInstalled is a replacement whose delivery failed: going back ends it, and
	// no host has anything to restore.
	neverInstalled *store.UnfinishedReplacement
}

// issuerRollbackRefusal says, before anybody presses, why an installed site cannot go back:
// its host keeps one earlier certificate and key, so only the last change there can be undone.
// It is empty when the restore is possible, or when the site is not one that a host restores.
func (a *API) issuerRollbackRefusal(ctx context.Context, tenantID string, site store.IssuerMoveSite) (string, error) {
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, site.TargetID)
	if store.IsNotFound(err) {
		return "Its destination no longer exists.", nil
	} else if err != nil {
		return "", err
	}
	if !connector.CanRollbackOnHost(target.Type) {
		return "", nil
	}
	evidence, found, err := a.store.LastSuccessfulHostDeployEvidence(ctx, tenantID, target.ID)
	switch {
	case err != nil:
		return "", err
	case !found || evidence.PredecessorFingerprint == "":
		return "This host keeps no earlier certificate for this site. Issue a new certificate from the CA of before instead.", nil
	case evidence.IdentityID != site.IdentityID:
		return "A later change replaced this certificate, and the host keeps only one earlier one. Issue a new certificate from the CA of before instead.", nil
	}
	return "", nil
}

// issuerSiteProgress reads where one site stands from its identity and delivery receipts.
func (a *API) issuerSiteProgress(ctx context.Context, tenantID string, site store.IssuerMoveSite) (issuerSiteState, error) {
	if len(site.Request) == 0 {
		return issuerSiteState{state: issuerStateCannotMove, detail: site.Detail}, nil
	}
	unbound := issuerSiteState{state: issuerStateNotStarted, unbound: true}
	switch site.Outcome {
	case issuerMoveAwaitingApproval:
		unbound.state = issuerStateWaitingApproval
	case issuerMoveFailed:
		unbound.state, unbound.detail = issuerStateFailed, site.Detail
	}
	if site.IdentityID == "" {
		return unbound, nil
	}
	identity, err := a.store.GetIdentity(ctx, tenantID, site.IdentityID)
	if store.IsNotFound(err) {
		return unbound, nil
	} else if err != nil {
		return issuerSiteState{}, err
	}
	if identity.Status == string(orchestrator.StateRequested) && site.Outcome != issuerMoveBound {
		return unbound, nil
	}
	if ended := endedReplacement(identity); ended {
		return issuerSiteState{state: issuerStateRolledBack, detail: issuerTakenBackDetail}, nil
	}
	if unfinished, err := a.store.ListUnfinishedReplacements(ctx, tenantID, identity.ID); err != nil {
		return issuerSiteState{}, err
	} else if len(unfinished) == 1 && !unfinished[0].Restored {
		return issuerSiteState{state: issuerStateFailed, canRollback: true, neverInstalled: &unfinished[0],
			detail: "The new certificate was not installed. Retry the delivery, or take this site back to keep the certificate it has."}, nil
	}
	receipts, err := a.store.ListConnectorDeliveryReceiptsNewestPage(ctx, tenantID, identity.ID, "", store.ZeroUUID, nil, 20)
	if err != nil {
		return issuerSiteState{}, err
	}
	for _, receipt := range receipts {
		out := issuerSiteState{detail: receipt.Detail}
		switch {
		case receipt.Status == servedstatus.ConnectorRolledBack:
			out.state = issuerStateRolledBack
		case receipt.Status == servedstatus.ConnectorRollbackQueued:
			out.state = issuerStateRollingBack
		case receipt.Status == servedstatus.ConnectorRollbackFailed || receipt.Status == servedstatus.ConnectorRollbackRefused:
			out.state, out.canRollback = issuerStateFailed, true
		case receipt.Status == servedstatus.ConnectorVerifyFailed || receipt.Reason == "agent_delivered_verification_failed":
			out.state, out.canRollback = issuerStateFailed, true
			out.retry, _, err = a.store.HostDeliveryRetryReview(ctx, tenantID, receipt.ID)
			if err != nil {
				return issuerSiteState{}, err
			}
			out.retryReceipt = receipt.ID
		case receipt.Status == servedstatus.ConnectorFailed:
			out.state = issuerStateFailed
		case receipt.Status == servedstatus.ConnectorVerified || receipt.Reason == "agent_delivered_and_verified":
			out.state, out.detail, out.canRollback = issuerStateServed, "", true
		case receipt.Status == servedstatus.ConnectorDelivered:
			out.state, out.detail, out.canRollback = issuerStateInstalled, "", true
		default:
			continue
		}
		return out, nil
	}
	view, err := a.observedIdentity(ctx, tenantID, identity)
	if err != nil {
		return issuerSiteState{}, err
	}
	if view.IssuanceFailureCode != "" {
		return issuerSiteState{state: issuerStateFailed, detail: firstNonEmpty(view.IssuanceFailureDetail, view.IssuanceFailureCode)}, nil
	}
	return issuerSiteState{state: issuerStateIssuing}, nil
}

func (a *API) issuerMoveDetail(ctx context.Context, tenantID, id string) (issuerMoveView, error) {
	move, err := a.store.GetIssuerMove(ctx, tenantID, id)
	if errors.Is(err, store.ErrIssuerMoveNotFound) {
		return issuerMoveView{}, errStatus(http.StatusNotFound, "move not found")
	} else if err != nil {
		return issuerMoveView{}, err
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenantID}
	view := issuerMoveView{ID: move.ID, Authority: move.Authority, IssuerName: move.IssuerName, CreatedBy: move.CreatedBy,
		CreatedAt: move.CreatedAt, Sites: make([]issuerMoveSiteView, 0, len(move.Sites)), WayBack: issuerWayBack,
		CanContinue: principal.Subject == move.CreatedBy && principal.Can(authz.ConnectorsWrite, scope) && principal.Can(authz.CertsIssue, scope)}
	for _, site := range move.Sites {
		progress, err := a.issuerSiteProgress(ctx, tenantID, site)
		if err != nil {
			return issuerMoveView{}, err
		}
		refusal := ""
		if progress.canRollback && progress.neverInstalled == nil {
			if refusal, err = a.issuerRollbackRefusal(ctx, tenantID, site); err != nil {
				return issuerMoveView{}, err
			}
			progress.canRollback = refusal == ""
		}
		unused, err := a.issuerSiteUnused(ctx, tenantID, site.IdentityID, progress.state)
		if err != nil {
			return issuerMoveView{}, err
		}
		view.Sites = append(view.Sites, issuerMoveSiteView{Unused: unused, RollbackRefused: refusal, Ordinal: site.Ordinal, Key: site.Key, Name: site.Name, Place: site.Place,
			State: progress.state, Detail: progress.detail, CurrentKey: site.CurrentKey, NewKey: site.NewKey,
			IdentityID: site.IdentityID, TargetID: site.TargetID, ApprovalRequestID: site.ApprovalRequestID,
			CanRetry: progress.retry != nil || (progress.unbound && progress.state != issuerStateNotStarted), CanRollback: progress.canRollback})
	}
	return view, nil
}

func (a *API) listIssuerMoves(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	moves, err := a.store.ListIssuerMoves(r.Context(), tenantID, maxIssuerMoves)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]issuerMoveSummary, 0, len(moves))
	for _, move := range moves {
		items = append(items, summarizeIssuerMove(move))
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) getIssuerMove(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	view, err := a.issuerMoveDetail(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, view)
}

//trstctl:mutation
func (a *API) continueIssuerMove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.mutateDurable(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if err := requireEndpointIssuancePermission(ctx, tenantID); err != nil {
			return 0, nil, err
		}
		var req issuerMoveActionRequest
		if err := decodeOptionalJSON(r, &req); err != nil {
			return 0, nil, err
		}
		move, err := a.store.GetIssuerMove(ctx, tenantID, id)
		if errors.Is(err, store.ErrIssuerMoveNotFound) {
			return 0, nil, errStatus(http.StatusNotFound, "move not found")
		} else if err != nil {
			return 0, nil, err
		}
		// An approval names who asked, so only that person can carry the request on.
		if principal, _ := ctx.Value(principalCtxKey).(authz.Principal); principal.Subject != move.CreatedBy {
			return 0, nil, errStatus(http.StatusForbidden, "only "+move.CreatedBy+", who reviewed this move, can continue it")
		}
		if err := a.advanceIssuerMove(ctx, tenantID, move, req.Sites); err != nil {
			return 0, nil, err
		}
		view, err := a.issuerMoveDetail(ctx, tenantID, id)
		return http.StatusOK, view, err
	})
}

//trstctl:mutation
func (a *API) rollbackIssuerMove(w http.ResponseWriter, r *http.Request) {
	id, key := r.PathValue("id"), r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		var req issuerMoveActionRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.Reason = strings.TrimSpace(req.Reason); req.Reason == "" || len(req.Reason) > 200 {
			return 0, nil, errStatus(http.StatusBadRequest, "reason is required (at most 200 characters)")
		}
		return a.undoIssuerMove(ctx, tenantID, id, key, req)
	})
}

// undoIssuerMove queues the ordinary rollback of each selected installed site.
func (a *API) undoIssuerMove(ctx context.Context, tenantID, id, key string, req issuerMoveActionRequest) (int, any, error) {
	move, err := a.store.GetIssuerMove(ctx, tenantID, id)
	if errors.Is(err, store.ErrIssuerMoveNotFound) {
		return 0, nil, errStatus(http.StatusNotFound, "move not found")
	} else if err != nil {
		return 0, nil, err
	}
	refused := map[int]string{}
	queued := 0
	for _, listed := range move.Sites {
		if req.Sites != nil && !slices.Contains(req.Sites, listed.Ordinal) {
			continue
		}
		if err := a.withIssuerMoveSite(ctx, tenantID, id, listed.Ordinal, func(site store.IssuerMoveSite) error {
			progress, err := a.issuerSiteProgress(ctx, tenantID, site)
			if err != nil || !progress.canRollback {
				return err
			}
			if never := progress.neverInstalled; never != nil {
				queued++
				return a.endNeverInstalled(ctx, tenantID, *never, req.Reason)
			}
			// The same answer as the page gives before anybody presses.
			if reason, err := a.issuerRollbackRefusal(ctx, tenantID, site); err != nil || reason != "" {
				if reason != "" {
					refused[site.Ordinal] = reason
				}
				return err
			}
			_, _, err = a.queueTargetRollback(ctx, tenantID, site.TargetID,
				connectorTargetActionRequest{IdentityID: site.IdentityID, Reason: req.Reason, takesMoveBack: true}, key+":"+strconv.Itoa(site.Ordinal))
			var refusal *apiError
			switch {
			case err == nil:
				queued++
			case errors.As(err, &refusal) && refusal.status < http.StatusInternalServerError:
				refused[site.Ordinal] = refusal.detail
			default:
				return err
			}
			return nil
		}); err != nil {
			return 0, nil, err
		}
	}
	view, err := a.issuerMoveDetail(ctx, tenantID, id)
	if err != nil {
		return 0, nil, err
	}
	for i, site := range view.Sites {
		if reason := refused[site.Ordinal]; reason != "" {
			view.Sites[i].RollbackRefused = reason
		}
	}
	// A command that took nothing back ends with an error, so that a script stops too.
	if queued == 0 {
		var reasons []string
		for _, site := range view.Sites {
			if (req.Sites == nil || slices.Contains(req.Sites, site.Ordinal)) && site.RollbackRefused != "" {
				reasons = append(reasons, site.Name+": "+site.RollbackRefused)
			}
		}
		if len(reasons) == 0 {
			return 0, nil, errStatus(http.StatusConflict, "none of the selected sites has an installed certificate to roll back")
		}
		return 0, nil, errStatus(http.StatusConflict, "nothing was taken back. "+strings.Join(reasons, " "))
	}
	return http.StatusOK, view, nil
}

// issuerWayBack says what taking a site back does, before and after anybody presses.
const issuerWayBack = "Taking a site back puts the certificate it had back on the host. That certificate is renewed from the CA of before again, as before the move. " +
	"The certificate from the new CA is no longer renewed and stays valid until you revoke it."

const issuerTakenBackDetail = "Taken back. The certificate of before is renewed from its CA again. The certificate from the new CA is no longer renewed; revoke it when you no longer need it."

func endedReplacement(identity store.Identity) bool {
	var attrs struct {
		EndedAt string `json:"replacement_ended_at"`
	}
	return json.Unmarshal(identity.Attributes, &attrs) == nil && attrs.EndedAt != ""
}

// endNeverInstalled stops the delivery of a replacement that no host installed and hands
// the site back to the original.
func (a *API) endNeverInstalled(ctx context.Context, tenantID string, row store.UnfinishedReplacement, reason string) error {
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	if row.TargetID != "" {
		if _, err := a.orch.CancelConnectorTargetWork(ctx, tenantID, orchestrator.CancelConnectorWorkRequest{
			TargetID: row.TargetID, IdentityID: row.IdentityID, Reason: reason, RequestedBy: principal.Subject}); err != nil {
			return err
		}
	}
	row.PauseReason = ""
	return a.orch.EndReplacement(ctx, tenantID, row)
}

func (a *API) issuerSiteUnused(ctx context.Context, tenantID, identityID, state string) (*issuerMoveUnused, error) {
	identity, found, err := a.issuerSiteLeftBehind(ctx, tenantID, identityID, state)
	if err != nil || !found || identity.Status == string(orchestrator.StateRevoked) {
		return nil, err
	}
	certificate, found, err := a.unusedCertificate(ctx, tenantID, identity.ID, state)
	if err != nil || !found {
		return nil, err
	}
	return &issuerMoveUnused{IdentityID: identity.ID, Serial: certificate.Serial, Issuer: certificate.Issuer, NotAfter: certificate.NotAfter}, nil
}

// unusedCertificate is the certificate to name for an identity that nothing renews any more.
// After going back the inventory calls the taken-back certificate superseded, and its CA still
// calls it valid: the newest one that is not revoked is named.
func (a *API) unusedCertificate(ctx context.Context, tenantID, identityID, state string) (store.Certificate, bool, error) {
	if state != issuerStateRolledBack {
		return a.store.LatestActiveIdentityCertificate(ctx, tenantID, identityID)
	}
	page, err := a.store.IdentityRevocationCertificatesPage(ctx, tenantID, identityID, nil, 1)
	if err != nil || len(page) == 0 {
		return store.Certificate{}, false, err
	}
	return page[0], true, nil
}

// issuerSiteLeftBehind is the identity of a site that nothing renews any more: after the
// move the one that was replaced, after going back the replacement.
func (a *API) issuerSiteLeftBehind(ctx context.Context, tenantID, identityID, state string) (store.Identity, bool, error) {
	var none store.Identity
	if identityID == "" || (state != issuerStateInstalled && state != issuerStateServed && state != issuerStateRolledBack) {
		return none, false, nil
	}
	identity, err := a.store.GetIdentity(ctx, tenantID, identityID)
	if store.IsNotFound(err) {
		return none, false, nil
	} else if err != nil {
		return none, false, err
	}
	if state == issuerStateRolledBack {
		return identity, endedReplacement(identity), nil
	}
	var attrs struct {
		Replaces string `json:"endpoint_replaces_identity_id"`
	}
	if json.Unmarshal(identity.Attributes, &attrs) != nil || attrs.Replaces == "" {
		return none, false, nil
	}
	replaced, err := a.store.GetIdentity(ctx, tenantID, attrs.Replaces)
	if store.IsNotFound(err) {
		return none, false, nil
	}
	return replaced, err == nil, err
}
