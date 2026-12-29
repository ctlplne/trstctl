// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/store"
)

// KubernetesPostureReader is the narrow production seam for the two served
// controller-posture routes. Keeping it separate from API.store makes binary
// assembly explicit: a generic datastore no longer makes these routes appear
// wired unless buildRunDeps deliberately attaches both readers.
type KubernetesPostureReader interface {
	ListKubernetesControllerPosture(context.Context, string, string) ([]store.KubernetesControllerPosture, error)
}

// WithKubernetesCSRPosture wires real CertificateSigningRequest controller
// projections into the served CAP-K8S-04 route.
func WithKubernetesCSRPosture(reader KubernetesPostureReader) Option {
	return func(c *config) { c.kubernetesCSRPosture = reader }
}

// WithKubernetesCertManagerPosture attaches the event-projected cert-manager
// request observations from enrolled agents.
func WithKubernetesCertManagerPosture(reader KubernetesPostureReader) Option {
	return func(c *config) { c.kubernetesCMPosture = reader }
}

// WithKubernetesNativeCertificatePosture attaches the event-projected observations of
// trstctl's own Certificate objects from enrolled agents.
func WithKubernetesNativeCertificatePosture(reader KubernetesPostureReader) Option {
	return func(c *config) { c.kubernetesNativePosture = reader }
}

// WithKubernetesTrustBundlePosture wires real TrustBundle controller projections
// into the served CAP-K8S-07 route.
func WithKubernetesTrustBundlePosture(reader KubernetesPostureReader) Option {
	return func(c *config) { c.kubernetesTrustPosture = reader }
}

// KubernetesCSRSupportRule remains in the response for wire compatibility with
// pre-posture clients. These structural Kubernetes permissions are not the source
// of served truth; controller reports below are.
type KubernetesCSRSupportRule struct {
	APIGroup string   `json:"api_group"`
	Resource string   `json:"resource"`
	Verbs    []string `json:"verbs"`
	Scope    string   `json:"scope,omitempty"` // namespaced when this is a Role grant, never a default ClusterRole grant
}

type KubernetesPostureSummary struct {
	Controllers int `json:"controllers"`
	Complete    int `json:"complete_controllers"`
	Stale       int `json:"stale_controllers"`
	Observed    int `json:"observed"`
	Ready       int `json:"ready"`
	Pending     int `json:"pending"`
	Failed      int `json:"failed"`
}

type KubernetesPostureController struct {
	ControllerID      string `json:"controller_id"`
	ClusterID         string `json:"cluster_id"`
	ReportID          string `json:"report_id"`
	ReconcileComplete bool   `json:"reconcile_complete"`
	FailureCode       string `json:"failure_code,omitempty"`
	Total             int    `json:"total,omitempty"`
	LastSync          string `json:"last_sync"`
	Stale             bool   `json:"stale"`
	Observed          int    `json:"observed"`
	Ready             int    `json:"ready"`
	Pending           int    `json:"pending"`
	Failed            int    `json:"failed"`
}

type KubernetesPostureObject struct {
	ControllerID    string `json:"controller_id"`
	ClusterID       string `json:"cluster_id"`
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resource_version"`
	State           string `json:"state"`
	Reason          string `json:"reason"`
	PublicHash      string `json:"public_hash,omitempty"`
	ParentUID       string `json:"parent_uid,omitempty"`
	ParentName      string `json:"parent_name,omitempty"`
}

type KubernetesCertManagerRequests struct {
	Reason      string                        `json:"reason,omitempty"`
	Capability  string                        `json:"capability"`
	Served      bool                          `json:"served"`
	GeneratedAt string                        `json:"generated_at"`
	LastSync    string                        `json:"last_sync"`
	Summary     KubernetesPostureSummary      `json:"summary"`
	Controllers []KubernetesPostureController `json:"controllers"`
	Objects     []KubernetesPostureObject     `json:"objects"`
}

type KubernetesCSRSupport struct {
	Reason                 string                        `json:"reason,omitempty"`
	Capability             string                        `json:"capability"`
	Served                 bool                          `json:"served"`
	GeneratedAt            string                        `json:"generated_at"`
	LastSync               string                        `json:"last_sync"`
	APIGroup               string                        `json:"api_group"`
	APIVersion             string                        `json:"api_version"`
	Resource               string                        `json:"resource"`
	Summary                KubernetesPostureSummary      `json:"summary"`
	Controllers            []KubernetesPostureController `json:"controllers"`
	Objects                []KubernetesPostureObject     `json:"objects"`
	SignerNames            []string                      `json:"signer_names"`
	ControllerFlow         []string                      `json:"controller_flow"`
	RBACRules              []KubernetesCSRSupportRule    `json:"rbac_rules"`
	StatusFields           []string                      `json:"status_fields"`
	ArchitectureControls   []string                      `json:"architecture_controls"`
	EvidenceRefs           []string                      `json:"evidence_refs"`
	Residuals              []string                      `json:"residuals"`
	RecommendedNextActions []string                      `json:"recommended_next_actions"`
}

type KubernetesTrustBundleDistribution struct {
	Reason                 string                        `json:"reason,omitempty"`
	Capability             string                        `json:"capability"`
	Served                 bool                          `json:"served"`
	GeneratedAt            string                        `json:"generated_at"`
	LastSync               string                        `json:"last_sync"`
	APIGroup               string                        `json:"api_group"`
	APIVersion             string                        `json:"api_version"`
	Resource               string                        `json:"resource"`
	Summary                KubernetesPostureSummary      `json:"summary"`
	Controllers            []KubernetesPostureController `json:"controllers"`
	Objects                []KubernetesPostureObject     `json:"objects"`
	DistributionTargets    []string                      `json:"distribution_targets"`
	ControllerFlow         []string                      `json:"controller_flow"`
	RBACRules              []KubernetesCSRSupportRule    `json:"rbac_rules"`
	StatusFields           []string                      `json:"status_fields"`
	ArchitectureControls   []string                      `json:"architecture_controls"`
	EvidenceRefs           []string                      `json:"evidence_refs"`
	Residuals              []string                      `json:"residuals"`
	RecommendedNextActions []string                      `json:"recommended_next_actions"`
}

// KubernetesNoCluster says that the posture is empty because no cluster has reported: a
// normal state of a product without Kubernetes, not a failed read.
const KubernetesNoCluster = "no_cluster"

// The narrative arrays below were hardcoded to empty literals with no code path
// that could ever populate them (AUD-8): the console rendered "zero distribution
// targets, zero architecture controls" as posture rather than as unimplemented.
// The static sets now state what the SHIPPED in-cluster controller actually does
// (grounded in internal/agent/k8s), and the recommended actions are DERIVED from
// the same posture rows the summary is built from.

var kubernetesCSRControllerFlow = []string{
	"the in-cluster agent controller lists and watches certificates.k8s.io/v1 CertificateSigningRequests, converging each one as its watch event arrives",
	"with --k8s-csr-approver it first asks the issuing CA about each pending CSR whose spec.signerName maps to an installed trstctl Issuer or ClusterIssuer (POST /api/v1/ca/authorities/{id}/issue/evaluate, the checks issuance makes, without signing) and writes Approved, or Denied with the CA's reason, through the approval subresource (condition reason TrstctlProfilePolicy)",
	"it selects unfinished, Approved CSRs whose spec.signerName maps to an installed trstctl Issuer or ClusterIssuer",
	"spec.request travels OUTBOUND to the control plane's issuance URL; the certificate travels back (CSR up, certificate down)",
	"the signed chain is patched into status.certificate and the CSR conditions are updated",
	"after each burst of changes, and on its heartbeat, the controller posts an idempotent, metadata-only posture report over the authenticated agent channel — that report is what this surface serves",
}

var kubernetesArchitectureControls = []string{
	"execution lives in the cluster: the control plane never reaches into it; the agent controller performs every Kubernetes API call (D1)",
	"one-way outbound: the controller initiates every connection; no inbound port is opened on the cluster (D2)",
	"private keys never leave the cluster: only the CSR travels up, and signing happens inside the isolated signer process (D3, AN-4)",
	"posture reports carry metadata only — names, UIDs, states, content hashes — never key material or bundle contents",
	"report freshness is policed: a controller overdue against its reconcile interval is flagged stale on this surface",
	"the controller's RBAC is scoped to exactly the listed rules",
}

var kubernetesCSREvidenceRefs = []string{
	"kubernetes_controller_posture read model: authenticated, event-sequence-guarded controller reports (report_id on each controller row here)",
	"per-object rows on this surface carry resource UID, resourceVersion, state, and failure reason",
}

var kubernetesCSRResiduals = []string{
	"by default the controller signs only CSRs a Kubernetes approver approved; the opt-in --k8s-csr-approver (with deploy/kubernetes/rbac-csr-approver.yaml) lets the issuing CA's profile approve or deny trstctl signer names, and cert-manager CertificateRequests keep their own approver",
	"CSRs for signer names outside the trstctl prefix are never touched",
	"a CSR bridged while its Issuer/ClusterIssuer is not installed is left for the owning controller",
}

var kubernetesTrustBundleFlow = []string{
	"the in-cluster agent controller lists and watches trstctl.com/v1alpha1 TrustBundle resources and the ConfigMaps it distributed",
	"it validates all target names and the local --k8s-trust-namespaces allowlist before distributing canonical public certificates. Existing ConfigMaps require both agent and bundle ownership labels",
	"when a locally authored bundle names them, it also writes an Opaque Secret (spec.target.secret.name, key spec.target.secret.key, default ca.crt) in every target namespace and a ClusterTrustBundle (spec.target.clusterTrustBundle.name) that pods mount through a projected clusterTrustBundle volume; it never changes a Secret or ClusterTrustBundle it did not create",
	"writes are content-compared, so an unchanged bundle rewrites nothing, and an edited or deleted copy is put back",
	"status.targets, status.secretTargets, status.clusterTrustBundle, status.bundleSHA256 and the Ready condition are updated on the TrustBundle when they change; an eligible TrustBundle identity that cannot distribute gets Ready=False with DistributionFailed. Reserved names and unowned remote identities receive no status write",
	"after each burst of changes, and on its heartbeat, the controller posts an idempotent, metadata-only posture report over the authenticated agent channel — that report is what this surface serves",
}

var kubernetesTrustBundleEvidenceRefs = []string{
	"kubernetes_controller_posture read model: authenticated, event-sequence-guarded controller reports (report_id on each controller row here)",
	"per-object rows on this surface carry the distributed bundle's content hash (public_hash = bundleSHA256)",
}

var kubernetesTrustBundleResiduals = []string{
	"the empty local namespace allowlist denies distribution. Configured targets need RBAC and exact local consent. Trust distribution always refuses kube-* namespaces",
	"stored and incoming remote rollouts require --k8s-trust-rollouts=true and an admitted canonical bundle hash for fan-out. The CSI trust plugin needs its own opt-in",
	"the TrustBundle CRD must be installed in the cluster; without it the controller reports failure rather than inventing targets",
	"only public trust material (CA certificates) is distributed — never private keys",
	"Secret targets outside the agent's namespace need the opt-in grant in deploy/kubernetes/rbac-trust-secrets.yaml, which lets the agent read any Secret by name; without it the TrustBundle reports the namespace it could not write",
	"ClusterTrustBundle targets need a cluster that serves certificates.k8s.io/v1beta1 clustertrustbundles (beta and off by default through Kubernetes 1.35) and, for pods to mount one, kubelets with the ClusterTrustBundleProjection feature gate",
	"the CSI trust driver (deploy/kubernetes/csi-trust.yaml, driver trust.csi.trstctl.com) is a separate node plugin that runs as root to write into the kubelet's pod directories; a changed bundle reaches running pods on the kubelet's next republish, not instantly",
}

// kubernetesRecommendedActions derives the operator to-do list from the same
// posture rows the summary counts. A healthy estate returns an empty list, which
// now truthfully means "nothing to do" rather than "field never wired".
func kubernetesRecommendedActions(state kubernetesPostureState) []string {
	actions := make([]string, 0, 4)
	if state.summary.Failed > 0 {
		actions = append(actions, "investigate the failed objects listed on this surface — each row carries the controller's failure reason")
	}
	if state.summary.Stale > 0 {
		actions = append(actions, "check the stale controllers' connectivity and reconcile cadence; their last report is older than twice the reconcile interval")
	}
	if state.summary.Controllers > state.summary.Complete {
		actions = append(actions, "at least one controller has not completed a full reconcile; consult its failure_code and the agent logs")
	}
	for _, controller := range state.controllers {
		if controller.FailureCode == "too_many" {
			actions = append(actions, "a cluster holds more objects than one report lists; the controller lists them in turns, so each one appears after a few reports")
			break
		}
	}
	if state.summary.Pending > 0 {
		actions = append(actions, "pending objects are awaiting issuance or distribution; re-check after the next reconcile")
	}
	return actions
}

// kubernetesDistributionTargets summarizes where the shipped controller
// distributes trust, per the CRD contract it reconciles.
var kubernetesDistributionTargets = []string{
	"ConfigMap spec.target.configMapName (default: the TrustBundle's name), key spec.target.key (default: ca-bundle.pem), in every namespace of spec.target.namespaces",
	"Secret spec.target.secret.name, key spec.target.secret.key (default: ca.crt), in every namespace of spec.target.namespaces, when named (opt-in grant: deploy/kubernetes/rbac-trust-secrets.yaml)",
	"ClusterTrustBundle spec.target.clusterTrustBundle.name, for projected clusterTrustBundle volumes, when named",
	"inline CSI volume (driver trust.csi.trstctl.com, volumeAttributes trustBundle and optional key, default ca.crt) served by the node plugin in deploy/kubernetes/csi-trust.yaml",
}

func (a *API) getKubernetesCSRSupport(w http.ResponseWriter, r *http.Request) {
	rows, ok := a.kubernetesPostureRows(w, r, a.kubernetesCSRPosture, store.KubernetesPostureCertificateSigningRequests)
	if !ok {
		return
	}
	generatedAt := time.Now().UTC()
	state := buildKubernetesPosture(rows, generatedAt)
	a.writeJSON(w, http.StatusOK, KubernetesCSRSupport{
		Capability: "CAP-K8S-04", Served: state.served, Reason: state.reason,
		GeneratedAt: generatedAt.Format(time.RFC3339), LastSync: state.lastSync,
		APIGroup: "certificates.k8s.io", APIVersion: "certificates.k8s.io/v1", Resource: "certificatesigningrequests",
		Summary: state.summary, Controllers: state.controllers, Objects: state.objects,
		SignerNames: []string{"trstctl.com/trstctl", "trstctl.com/<clusterissuer-name>", "trstctl.com/<issuer-name>"},
		RBACRules: []KubernetesCSRSupportRule{
			{APIGroup: "certificates.k8s.io", Resource: "certificatesigningrequests", Verbs: []string{"get", "list", "watch"}},
			{APIGroup: "certificates.k8s.io", Resource: "certificatesigningrequests/status", Verbs: []string{"update", "patch"}},
			{APIGroup: "certificates.k8s.io", Resource: "signers", Verbs: []string{"sign"}},
		},
		StatusFields:           []string{"status.certificate", "status.conditions[type=Approved|Denied|Failed]"},
		ControllerFlow:         kubernetesCSRControllerFlow,
		ArchitectureControls:   kubernetesArchitectureControls,
		EvidenceRefs:           kubernetesCSREvidenceRefs,
		Residuals:              kubernetesCSRResiduals,
		RecommendedNextActions: kubernetesRecommendedActions(state),
	})
}

func (a *API) getKubernetesCertManagerRequests(w http.ResponseWriter, r *http.Request) {
	a.writeKubernetesObjects(w, r, a.kubernetesCMPosture, store.KubernetesPostureCertManagerRequests)
}

func (a *API) getKubernetesCertificates(w http.ResponseWriter, r *http.Request) {
	a.writeKubernetesObjects(w, r, a.kubernetesNativePosture, store.KubernetesPostureNativeCertificates)
}

func (a *API) writeKubernetesObjects(w http.ResponseWriter, r *http.Request, reader KubernetesPostureReader, capability string) {
	rows, ok := a.kubernetesPostureRows(w, r, reader, capability)
	if !ok {
		return
	}
	generatedAt := time.Now().UTC()
	state := buildKubernetesPosture(rows, generatedAt)
	a.writeJSON(w, http.StatusOK, KubernetesCertManagerRequests{
		Capability: capability, Reason: state.reason,
		Served: state.served, GeneratedAt: generatedAt.Format(time.RFC3339), LastSync: state.lastSync,
		Summary: state.summary, Controllers: state.controllers, Objects: state.objects,
	})
}

func (a *API) getKubernetesTrustBundleDistribution(w http.ResponseWriter, r *http.Request) {
	rows, ok := a.kubernetesPostureRows(w, r, a.kubernetesTrustPosture, store.KubernetesPostureTrustBundles)
	if !ok {
		return
	}
	generatedAt := time.Now().UTC()
	state := buildKubernetesPosture(rows, generatedAt)
	a.writeJSON(w, http.StatusOK, KubernetesTrustBundleDistribution{
		Capability: "CAP-K8S-07", Served: state.served, Reason: state.reason,
		GeneratedAt: generatedAt.Format(time.RFC3339), LastSync: state.lastSync,
		APIGroup: "trstctl.com", APIVersion: "trstctl.com/v1alpha1", Resource: "trustbundles",
		Summary: state.summary, Controllers: state.controllers, Objects: state.objects,
		RBACRules: []KubernetesCSRSupportRule{
			{APIGroup: "trstctl.com", Resource: "trustbundles", Verbs: []string{"get", "list", "watch", "create", "update", "patch"}},
			{APIGroup: "trstctl.com", Resource: "trustbundles/status", Verbs: []string{"update", "patch"}},
			{APIGroup: "", Resource: "configmaps", Verbs: []string{"get", "create", "update", "patch"}, Scope: "namespaced"},
			{APIGroup: "certificates.k8s.io", Resource: "clustertrustbundles", Verbs: []string{"get", "list", "watch", "create", "update", "patch"}},
		},
		StatusFields:           []string{"status.targets", "status.secretTargets", "status.clusterTrustBundle", "status.bundleSHA256", "status.conditions[type=Ready]"},
		DistributionTargets:    kubernetesDistributionTargets,
		ControllerFlow:         kubernetesTrustBundleFlow,
		ArchitectureControls:   kubernetesArchitectureControls,
		EvidenceRefs:           kubernetesTrustBundleEvidenceRefs,
		Residuals:              kubernetesTrustBundleResiduals,
		RecommendedNextActions: kubernetesRecommendedActions(state),
	})
}

func (a *API) kubernetesPostureRows(w http.ResponseWriter, r *http.Request, reader KubernetesPostureReader, capability string) ([]store.KubernetesControllerPosture, bool) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return nil, false
	}
	if reader == nil {
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "Kubernetes controller posture store is not configured"))
		return nil, false
	}
	rows, err := reader.ListKubernetesControllerPosture(r.Context(), tenantID, capability)
	if err != nil {
		a.writeError(w, err)
		return nil, false
	}
	return rows, true
}

type kubernetesPostureState struct {
	reason      string
	served      bool
	lastSync    string
	summary     KubernetesPostureSummary
	controllers []KubernetesPostureController
	objects     []KubernetesPostureObject
}

func buildKubernetesPosture(rows []store.KubernetesControllerPosture, now time.Time) kubernetesPostureState {
	state := kubernetesPostureState{
		controllers: make([]KubernetesPostureController, 0, len(rows)),
		objects:     make([]KubernetesPostureObject, 0),
	}
	if len(rows) == 0 {
		state.reason = KubernetesNoCluster
	}
	var latest time.Time
	for _, row := range rows {
		controller := KubernetesPostureController{
			ControllerID: row.ControllerID, ClusterID: row.ClusterID, ReportID: row.ReportID,
			ReconcileComplete: row.ReconcileComplete, FailureCode: row.FailureCode, Total: row.Total,
			LastSync: row.ReportedAt.UTC().Format(time.RFC3339), Observed: len(row.Resources),
		}
		staleAfter := 2 * time.Duration(row.ReconcileIntervalSeconds) * time.Second
		if staleAfter < time.Minute {
			staleAfter = time.Minute
		}
		controller.Stale = now.Sub(row.ReportedAt) > staleAfter
		for _, resource := range row.Resources {
			switch resource.State {
			case "ready":
				controller.Ready++
			case "pending":
				controller.Pending++
			case "failed":
				controller.Failed++
			}
			state.objects = append(state.objects, KubernetesPostureObject{
				ControllerID: row.ControllerID, ClusterID: row.ClusterID,
				Namespace: resource.Namespace, Name: resource.Name, UID: resource.UID,
				ResourceVersion: resource.ResourceVersion, State: resource.State,
				Reason: resource.Reason, PublicHash: resource.PublicHash,
				ParentUID: resource.ParentUID, ParentName: resource.ParentName,
			})
		}
		state.summary.Controllers++
		if controller.Stale {
			state.summary.Stale++
		}
		if row.ReconcileComplete {
			state.summary.Complete++
			if !controller.Stale {
				state.served = true
			}
		}
		state.summary.Observed += controller.Observed
		state.summary.Ready += controller.Ready
		state.summary.Pending += controller.Pending
		state.summary.Failed += controller.Failed
		state.controllers = append(state.controllers, controller)
		if row.ReportedAt.After(latest) {
			latest = row.ReportedAt
		}
	}
	if !latest.IsZero() {
		state.lastSync = latest.UTC().Format(time.RFC3339)
	}
	return state
}
