// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A certificate the requester installed by hand is issued but unproven. An
// installation check asks the destination's enrolled host agent to compare
// the installed files with the active leaf, confirm the local key matches and
// read the chain the listener serves over three fresh connections. The host
// changes nothing. If the operator chose a host-generated renewal key, a
// verified answer moves the certificate into managed renewal.

type installationCheckRequest struct {
	TargetID     string `json:"target_id"`
	RenewalKey   string `json:"renewal_key"`
	ReviewSHA256 string `json:"review_sha256"`
}

type installationRenewalKeyOption struct {
	Choice      string `json:"value"`
	Label       string `json:"label"`
	Consequence string `json:"consequence"`
}

type installationCheckPreview struct {
	Ready             bool                           `json:"ready"`
	Reasons           []string                       `json:"reasons"`
	IdentityID        string                         `json:"identity_id"`
	IdentityName      string                         `json:"identity_name,omitempty"`
	IdentityStatus    string                         `json:"identity_status,omitempty"`
	CertificateID     string                         `json:"certificate_id,omitempty"`
	Fingerprint       string                         `json:"fingerprint,omitempty"`
	Serial            string                         `json:"serial,omitempty"`
	Issuer            string                         `json:"issuer,omitempty"`
	NotAfter          *time.Time                     `json:"not_after,omitempty"`
	KeyOrigin         string                         `json:"key_origin,omitempty"`
	TargetID          string                         `json:"target_id"`
	TargetName        string                         `json:"target_name,omitempty"`
	TargetRevision    string                         `json:"target_revision,omitempty"`
	Connector         string                         `json:"connector,omitempty"`
	AgentID           string                         `json:"agent_id,omitempty"`
	VerifyAddress     string                         `json:"verify_address,omitempty"`
	ServerName        string                         `json:"server_name,omitempty"`
	RenewalKey        string                         `json:"renewal_key"`
	RenewalKeyOptions []installationRenewalKeyOption `json:"renewal_key_options"`
	ReviewSHA256      string                         `json:"review_sha256,omitempty"`
	Checks            []string                       `json:"checks"`
	Current           *installationCheckResponse     `json:"current,omitempty"`
}

type installationCheckResponse struct {
	CheckID        string     `json:"check_id"`
	IdentityID     string     `json:"identity_id"`
	CertificateID  string     `json:"certificate_id"`
	Fingerprint    string     `json:"fingerprint"`
	TargetID       string     `json:"target_id"`
	TargetRevision string     `json:"target_revision"`
	AgentID        string     `json:"agent_id"`
	Connector      string     `json:"connector"`
	VerifyAddress  string     `json:"verify_address"`
	ServerName     string     `json:"server_name"`
	RenewalKey     string     `json:"renewal_key"`
	RequestedBy    string     `json:"requested_by"`
	RequestedAt    time.Time  `json:"requested_at"`
	Status         string     `json:"status"`
	ObservedAt     *time.Time `json:"observed_at,omitempty"`
	EvidenceDigest string     `json:"evidence_digest,omitempty"`
	FailureCode    string     `json:"failure_code,omitempty"`
	Explanation    string     `json:"explanation"`
	NextStep       string     `json:"next_step,omitempty"`
	ManagedRenewal bool       `json:"managed_renewal"`
}

// identityInventoryEvidence adds an answered installation check for an
// identity that has no connector delivery evidence. Receipts always win.
func (a *API) identityInventoryEvidence(ctx context.Context, tenantID string, ids []string) (map[string]store.InventoryEvidence, error) {
	evidence, err := a.store.IdentityInventoryEvidence(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, id := range ids {
		if _, ok := evidence[id]; !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) == 0 {
		return evidence, nil
	}
	installed, err := a.store.InstallationInventoryEvidence(ctx, tenantID, missing)
	if err != nil {
		return nil, err
	}
	for id, e := range installed {
		evidence[id] = e
	}
	return evidence, nil
}

// installationFailureHelp turns a closed failure code into the operator's next step.
var installationFailureHelp = map[string]string{
	"invalid_request":   "The host rejected the request as incomplete. Review the destination's certificate path, key path, verification address and server name, then check again.",
	"unreadable_files":  "The host agent could not read the configured certificate or key files. Check the paths in the destination and the host profile's allowed directory, then check again.",
	"material_mismatch": "The installed files do not hold this certificate with its matching private key, or the server name is not in the certificate. Install the downloaded leaf next to the key you created, then check again.",
	"listener_mismatch": "The listener did not serve this certificate and chain on three fresh connections. Reload the service so every worker serves the installed files, confirm the verification address and server name, then check again.",
	"host_refused":      "The host agent refused the check. Read " + transport.AgentLog + " and its host profile, then check again.",
}

func toInstallationCheckResponse(c store.InstallationCheck, identityStatus string) installationCheckResponse {
	out := installationCheckResponse{
		CheckID: c.CheckID, IdentityID: c.IdentityID, CertificateID: c.CertificateID, Fingerprint: c.Fingerprint,
		TargetID: c.TargetID, TargetRevision: c.TargetRevision, AgentID: c.AgentID, Connector: c.Connector,
		VerifyAddress: c.VerifyAddress, ServerName: c.ServerName, RenewalKey: c.RenewalKey,
		RequestedBy: c.RequestedBy, RequestedAt: c.RequestedAt, Status: c.Status, ObservedAt: c.ObservedAt,
		EvidenceDigest: c.EvidenceDigest, FailureCode: c.FailureCode,
	}
	managed := identityStatus == string(orchestrator.StateDeployed) || identityStatus == string(orchestrator.StateRenewing) ||
		identityStatus == string(orchestrator.StateRenewalFailed)
	switch c.Status {
	case store.InstallationCheckQueued:
		out.Explanation = "Waiting for the destination's host agent to claim and answer the check."
		out.NextStep = "If this stays queued, confirm the agent is connected and that the server allows endpoint.renew jobs in Jobs and queues → Agent job ledger."
	case store.InstallationCheckVerified:
		out.Explanation = "The host agent found this certificate installed with its matching key and saw " + c.VerifyAddress +
			" serve it as " + c.ServerName + " on three fresh connections."
		if c.RenewalKey == store.InstallationRenewalKeyHostGenerated {
			out.ManagedRenewal = managed
			if managed {
				out.NextStep = "Managed renewal is on. The next renewal creates a new key on the host, keeps this pair as the rollback copy and verifies the listener again."
			} else {
				out.NextStep = "The certificate or destination changed after the check, so managed renewal did not start. Check again."
			}
		} else {
			out.NextStep = "Automatic renewal stays off because the requester keeps the key. To let trstctl renew, check again and choose a new key on the host."
		}
	case store.InstallationCheckFailed:
		out.Explanation = "The host agent could not confirm the installation."
		out.NextStep = installationFailureHelp[c.FailureCode]
		if out.NextStep == "" {
			out.NextStep = installationFailureHelp["host_refused"]
		}
	}
	return out
}

func installationRenewalKeyOptions(keyOrigin string) []installationRenewalKeyOption {
	keep := "trstctl records the verified installation and leaves automatic renewal off. Renew by creating a new request where your key lives."
	host := "At each renewal the host agent creates a new private key in the destination's key path, gets it signed by the same issuer, installs it, reloads the service and verifies the listener. The current pair is kept as the rollback copy until the new certificate is served."
	if keyOrigin == string(custody.OriginRequester) {
		host = "This replaces the key you created. " + host
	}
	return []installationRenewalKeyOption{
		{Choice: store.InstallationRenewalKeyUnchanged, Label: "Keep my key and renew manually", Consequence: keep},
		{Choice: store.InstallationRenewalKeyHostGenerated, Label: "Let the host agent create a new key at each renewal", Consequence: host},
	}
}

var installationChecks = []string{
	"The installed certificate file holds this exact leaf (SHA-256 fingerprint).",
	"The installed private key matches the leaf's public key. The key never leaves the host.",
	"The server name is one of the certificate's names.",
	"Three consecutive fresh TLS connections to the verification address serve this leaf and the same chain.",
}

func installationIdentityID(r *http.Request) (string, error) {
	id := strings.TrimSpace(r.PathValue("id"))
	parsed, err := googleuuid.Parse(id)
	if err != nil || parsed == googleuuid.Nil || parsed.String() != id {
		return "", errStatus(http.StatusBadRequest, "identity id must be a canonical non-zero UUID")
	}
	return id, nil
}

func installationTargetID(value string) (string, error) {
	value = strings.TrimSpace(value)
	parsed, err := googleuuid.Parse(value)
	if err != nil || parsed == googleuuid.Nil || parsed.String() != value {
		return "", errStatus(http.StatusBadRequest, "target_id must name the destination by its canonical UUID")
	}
	return value, nil
}

// installationExecutionReady says whether a host can claim the job at all.
func (a *API) installationExecutionReady() string {
	if a.agentJobClaimable == nil || !a.agentJobClaimable(relay.KindEndpointInstallationCheck) {
		return "This server does not let host agents run certificate jobs. Ask the control-plane administrator to add endpoint.renew to agent_channel.claimable_job_kinds, restart, and preview again."
	}
	return ""
}

func requireInstallationRead(r *http.Request, tenantID string) error {
	p, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	if !p.Can(authz.IdentitiesRead, authz.Scope{TenantID: tenantID}) {
		return errStatus(http.StatusForbidden, "reading an installation check requires identities:read as well as connectors:read")
	}
	return nil
}

func requireInstallationAuthority(ctx context.Context, tenantID, renewalKey string) error {
	p, _ := ctx.Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenantID}
	if !p.Can(authz.IdentitiesWrite, scope) {
		return errStatus(http.StatusForbidden, "an installation check records evidence on the certificate and requires identities:write as well as connectors:write; nothing was queued")
	}
	if renewalKey == "host_generated" && !p.Can(authz.CertsIssue, scope) {
		return errStatus(http.StatusForbidden, "choosing a host-generated renewal key starts managed renewal and requires certs:issue; nothing was queued")
	}
	return nil
}

func installationRefusalError(err error) error {
	var refusal *orchestrator.InstallationRefusal
	if errors.As(err, &refusal) {
		return errStatus(http.StatusConflict, refusal.Reason+" Nothing was queued.")
	}
	if errors.Is(err, orchestrator.ErrStaleLifecyclePreview) {
		return errStatus(http.StatusConflict, "the certificate, destination or renewal choice changed after your review; preview again. Nothing was queued.")
	}
	return err
}

func (a *API) previewInstallationCheck(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := requireInstallationRead(r, tenantID); err != nil {
		a.writeError(w, err)
		return
	}
	identityID, err := installationIdentityID(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	targetID, err := installationTargetID(r.URL.Query().Get("target_id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	renewalKey := strings.TrimSpace(r.URL.Query().Get("renewal_key"))
	if renewalKey == "" {
		renewalKey = store.InstallationRenewalKeyUnchanged
	}
	if a.orch == nil {
		a.writeError(w, errors.New("installation check orchestrator is unavailable"))
		return
	}
	preview := installationCheckPreview{IdentityID: identityID, TargetID: targetID, RenewalKey: renewalKey,
		Reasons: []string{}, Checks: installationChecks, RenewalKeyOptions: installationRenewalKeyOptions("")}
	if current, found, err := a.store.LatestInstallationCheck(r.Context(), tenantID, identityID); err != nil {
		a.writeError(w, err)
		return
	} else if found {
		status := ""
		if ident, err := a.store.GetIdentity(r.Context(), tenantID, identityID); err == nil {
			status = ident.Status
		}
		response := toInstallationCheckResponse(current, status)
		preview.Current = &response
	}
	review, err := a.orch.ReviewInstallationCheck(r.Context(), tenantID, identityID, targetID, renewalKey)
	var refusal *orchestrator.InstallationRefusal
	switch {
	case errors.As(err, &refusal):
		preview.Reasons = append(preview.Reasons, refusal.Reason)
		a.writeJSON(w, http.StatusOK, preview)
		return
	case err != nil:
		a.writeError(w, err)
		return
	}
	notAfter := review.NotAfter
	preview.IdentityName, preview.IdentityStatus = review.IdentityName, review.IdentityStatus
	preview.CertificateID, preview.Fingerprint, preview.Serial, preview.Issuer = review.CertificateID, review.Fingerprint, review.Serial, review.Issuer
	preview.NotAfter, preview.KeyOrigin = &notAfter, review.KeyOrigin
	preview.TargetName, preview.TargetRevision, preview.Connector = review.TargetName, review.TargetRevision, review.Connector
	preview.AgentID, preview.VerifyAddress, preview.ServerName = review.AgentID, review.VerifyAddress, review.ServerName
	preview.RenewalKeyOptions = installationRenewalKeyOptions(review.KeyOrigin)
	preview.ReviewSHA256 = review.Digest()
	if reason := a.installationExecutionReady(); reason != "" {
		preview.Reasons = append(preview.Reasons, reason)
	}
	preview.Ready = len(preview.Reasons) == 0
	a.writeJSON(w, http.StatusOK, preview)
}

func (a *API) getInstallationCheck(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := requireInstallationRead(r, tenantID); err != nil {
		a.writeError(w, err)
		return
	}
	identityID, err := installationIdentityID(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	check, found, err := a.store.LatestInstallationCheck(r.Context(), tenantID, identityID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if !found {
		a.writeError(w, errStatus(http.StatusNotFound, "no installation check of this certificate yet"))
		return
	}
	status := ""
	if ident, err := a.store.GetIdentity(r.Context(), tenantID, identityID); err == nil {
		status = ident.Status
	}
	a.writeJSON(w, http.StatusOK, toInstallationCheckResponse(check, status))
}

//trstctl:mutation
func (a *API) requestInstallationCheck(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.orch == nil {
			return 0, nil, errors.New("installation check orchestrator is unavailable")
		}
		identityID, err := installationIdentityID(r)
		if err != nil {
			return 0, nil, err
		}
		var request installationCheckRequest
		if err := decodeJSON(r, &request); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		targetID, err := installationTargetID(request.TargetID)
		if err != nil {
			return 0, nil, err
		}
		if err := requireInstallationAuthority(ctx, tenantID, request.RenewalKey); err != nil {
			return 0, nil, err
		}
		if reason := a.installationExecutionReady(); reason != "" {
			return 0, nil, errStatus(http.StatusServiceUnavailable, reason+" Nothing was queued.")
		}
		principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
		requested, err := a.orch.RequestInstallationCheck(ctx, tenantID, orchestrator.InstallationCheckRequest{
			IdentityID: identityID, TargetID: targetID, RenewalKey: request.RenewalKey,
			ReviewSHA256: request.ReviewSHA256, RequestedBy: principal.Subject, IdempotencyKey: idempotencyKey,
		})
		if err != nil {
			return 0, nil, installationRefusalError(err)
		}
		check, found, err := a.store.LatestInstallationCheck(ctx, tenantID, identityID)
		if err != nil {
			return 0, nil, err
		}
		if !found || check.CheckID != requested.CheckID {
			return 0, nil, errStatus(http.StatusConflict, "a newer installation check of this certificate replaced this one")
		}
		status := ""
		if ident, err := a.store.GetIdentity(ctx, tenantID, identityID); err == nil {
			status = ident.Status
		}
		return http.StatusAccepted, toInstallationCheckResponse(check, status), nil
	})
}

// renewalKeyPlan states who creates the next key, in the order the renewal
// dispatcher decides it: an appliance or host destination first, and a host
// replaces a requester's key only under the recorded installation-check
// choice for that exact certificate and destination.
type renewalKeyPlan struct {
	NextKey              string `json:"next_key"`
	ReplacesRequesterKey bool   `json:"replaces_requester_key"`
	TargetID             string `json:"target_id,omitempty"`
	ConsentCheckID       string `json:"consent_check_id,omitempty"`
	ConsentBy            string `json:"consent_by,omitempty"`
	Explanation          string `json:"explanation"`
}

func (a *API) renewalKeyPlan(ctx context.Context, tenantID string, identity store.Identity) (renewalKeyPlan, error) {
	cert, found, err := a.store.LatestActiveIdentityCertificate(ctx, tenantID, identity.ID)
	if err != nil {
		return renewalKeyPlan{}, err
	}
	if !found {
		return renewalKeyPlan{NextKey: "unknown", Explanation: "This identity has no active certificate, so the next key cannot be determined."}, nil
	}
	var attrs struct {
		TargetID string `json:"deployment_target_id"`
	}
	if len(identity.Attributes) != 0 {
		_ = json.Unmarshal(identity.Attributes, &attrs)
	}
	requester := cert.KeyOrigin == string(custody.OriginRequester)
	if targetID := strings.TrimSpace(attrs.TargetID); targetID != "" {
		target, err := a.store.GetDeploymentTarget(ctx, tenantID, targetID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return renewalKeyPlan{}, err
		}
		if err == nil && target.Enabled {
			switch {
			case custody.TargetGeneratesKeyOnAppliance(target.Type, target.Config):
				return renewalKeyPlan{NextKey: "appliance", TargetID: target.ID,
					Explanation: "The appliance behind " + target.Name + " creates the next key. trstctl never receives it."}, nil
			case custody.TargetGeneratesKeyOnHost(target.Type, target.Config) && !requester:
				return renewalKeyPlan{NextKey: "host_generated", TargetID: target.ID,
					Explanation: "The host agent creates a new key on " + target.Name + ", installs the renewed certificate and checks the listener. The key never leaves the host."}, nil
			case custody.TargetGeneratesKeyOnHost(target.Type, target.Config):
				consented, err := a.store.HostKeyConsent(ctx, tenantID, identity.ID, cert.ID, target.ID)
				if err != nil {
					return renewalKeyPlan{}, err
				}
				if consented {
					plan := renewalKeyPlan{NextKey: "host_generated", ReplacesRequesterKey: true, TargetID: target.ID,
						Explanation: "The host agent creates a new key on " + target.Name + ". This replaces the key the requester created, as recorded in the installation check. The current pair stays as the rollback copy until the new certificate is served."}
					if check, found, err := a.store.LatestInstallationCheck(ctx, tenantID, identity.ID); err == nil && found {
						plan.ConsentCheckID, plan.ConsentBy = check.CheckID, check.RequestedBy
					}
					return plan, nil
				}
				return renewalKeyPlan{NextKey: "requester_retained", TargetID: target.ID,
					Explanation: "The requester holds this key and no host-key choice is recorded. Renewal reissues for the same key from the original request; install the new certificate where the key lives. To automate, run an installation check and choose a new key on the host."}, nil
			}
		}
	}
	switch {
	case requester:
		return renewalKeyPlan{NextKey: "requester_retained",
			Explanation: "The requester holds this key. Renewal reissues for the same key from the original request; install the new certificate where the key lives."}, nil
	case cert.KeyOrigin == string(custody.OriginControlPlane):
		return renewalKeyPlan{NextKey: "control_plane",
			Explanation: "The control plane creates the next key under this tenant's key-generation setting and seals it to the delivery."}, nil
	}
	return renewalKeyPlan{NextKey: "unknown", Explanation: "Who created the current key is not recorded. Check the certificate's key custody before renewing."}, nil
}
