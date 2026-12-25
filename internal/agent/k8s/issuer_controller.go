// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultIssuerGroup is the Kubernetes API group used by the trstctl
	// cert-manager external issuer CRDs.
	DefaultIssuerGroup = "trstctl.com"

	trstctlAPIVersion  = "trstctl.com/v1alpha1"
	issuersPlural      = "issuers"
	clusterPlural      = "clusterissuers"
	certificatesPlural = "certificates"
	trustBundlesPlural = "trustbundles"
)

// IssuerReconcileResult summarizes one external-issuer controller reconcile.
type IssuerReconcileResult struct {
	ClusterIssuersReady           int
	IssuersReady                  int
	SignedRequests                int
	CertificateRequestComplete    bool
	CertificateRequestFailureCode string
	CertificateRequestPosture     []PostureResource
	NativeCertificatesIssued      int
	NativeCertificateComplete     bool
	NativeCertificateFailureCode  string
	NativeCertificatePosture      []PostureResource
	KubernetesCSRsSigned          int
	TrustBundlesDistributed       int
	KubernetesCSRComplete         bool
	KubernetesCSRFailureCode      string
	KubernetesCSRPosture          []PostureResource
	TrustBundleComplete           bool
	TrustBundleFailureCode        string
	TrustBundlePosture            []PostureResource
}

// IssuerController is the trstctl Kubernetes CRD controller. It marks trstctl
// Issuer and ClusterIssuer resources Ready, signs cert-manager CertificateRequests,
// and fulfills trstctl-native Certificate resources into TLS Secrets. It
// intentionally follows the repository's dependency-free Kubernetes pattern:
// direct JSON/HTTPS API calls with the service-account token instead of
// client-go/controller-runtime.
type IssuerController struct {
	client      *Client
	signer      Signer
	group       string
	signerURL   string
	trustPolicy TrustDistributionPolicy
	// clusterTrustBundles remembers which API version serves
	// ClusterTrustBundle targets (A139).
	clusterTrustBundles clusterTrustBundleAPI
	// approver, when set, decides pending native CSRs for trstctl signer
	// names by the issuing CA's answer (A195); nil leaves approval to a
	// Kubernetes approver.
	approver Approver
	// csrRequesters, when non-nil, limits the approver to those requesters.
	csrRequesters []string
	// pending holds certificates issued but not yet delivered (C0253).
	pending nativePendingStore
	// logf, when set, receives a line for each Certificate that could not
	// be issued (C-05); the agent prints it to stderr.
	logf func(format string, args ...any)
	// token tracks whether the control plane accepts the issuer token.
	token tokenHealth
	// refusals holds, by "Kind/key", why an issuer cannot sign, for the messages of
	// the objects that wait on it.
	refusalsMu sync.Mutex
	refusals   map[string]string
}

// WithLogger sets where the controller reports a Certificate it could not
// issue, besides the Certificate's own Ready condition.
func (c *IssuerController) WithLogger(logf func(format string, args ...any)) *IssuerController {
	c.logf = logf
	c.token.mu.Lock()
	c.token.logf = logf
	c.token.mu.Unlock()
	return c
}

type issuerConfig struct {
	ttlCap time.Duration
	// profileName is the certificate rule that every certificate of this issuer is issued
	// under (spec.profileName). Empty leaves the choice to the control plane.
	profileName string
}

func (config issuerConfig) limitTTL(requested time.Duration) time.Duration {
	if config.ttlCap > 0 && requested > config.ttlCap {
		return config.ttlCap
	}
	return requested
}

// NewIssuerController returns a controller for trstctl Issuer and ClusterIssuer
// resources in group. signerURL is the operator-configured, TLS-authenticated
// CA endpoint. A resource that names any other endpoint is never usable.
func NewIssuerController(client *Client, signer Signer, group, signerURL string, trustPolicies ...TrustDistributionPolicy) (*IssuerController, error) {
	if group == "" {
		group = DefaultIssuerGroup
	}
	parsed, err := url.Parse(signerURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("k8s: issuer controller requires a configured HTTPS signer URL without credentials, query, or fragment")
	}
	if len(trustPolicies) > 1 {
		return nil, fmt.Errorf("k8s: issuer controller accepts one local trust distribution policy")
	}
	controller := &IssuerController{client: client, group: group, signerURL: signerURL}
	controller.signer = &watchedSigner{inner: signer, health: &controller.token}
	if len(trustPolicies) == 1 {
		controller.trustPolicy = trustPolicies[0]
	}
	return controller, nil
}

func issuerCollectionPath(namespace string) string {
	if namespace == "" {
		return fmt.Sprintf("/apis/%s/%s", trstctlAPIVersion, issuersPlural)
	}
	return fmt.Sprintf("/apis/%s/namespaces/%s/%s", trstctlAPIVersion, namespace, issuersPlural)
}

func clusterIssuerCollectionPath() string {
	return fmt.Sprintf("/apis/%s/%s", trstctlAPIVersion, clusterPlural)
}

func nativeCertificateCollectionPath(namespace string) string {
	if namespace == "" {
		return fmt.Sprintf("/apis/%s/%s", trstctlAPIVersion, certificatesPlural)
	}
	return fmt.Sprintf("/apis/%s/namespaces/%s/%s", trstctlAPIVersion, namespace, certificatesPlural)
}

func trustBundleCollectionPath() string {
	return fmt.Sprintf("/apis/%s/%s", trstctlAPIVersion, trustBundlesPlural)
}

// Reconcile checks trstctl Issuer/ClusterIssuer configuration, signs approved
// cert-manager CertificateRequests in their own namespaces, issues trstctl-native
// Certificates into Secrets in their own namespaces, signs approved Kubernetes
// CertificateSigningRequests whose signerName maps to a trstctl issuer, and
// distributes cluster-scoped public trust bundles into namespace ConfigMaps.
func (c *IssuerController) Reconcile(ctx context.Context, namespace string) (IssuerReconcileResult, error) {
	var result IssuerReconcileResult

	clusterIssuers, err := c.reconcileIssuerResources(ctx, clusterIssuerCollectionPath(), "ClusterIssuer")
	if err != nil {
		return result, err
	}
	result.ClusterIssuersReady = len(clusterIssuers)

	issuers, err := c.reconcileIssuerResources(ctx, issuerCollectionPath(""), "Issuer")
	if err != nil {
		return result, err
	}
	result.IssuersReady = len(issuers)

	result.CertificateRequestFailureCode = "reconcile_failed"
	signed, requestPosture, err := c.reconcileCertificateRequests(ctx, issuers, clusterIssuers)
	result.CertificateRequestPosture = requestPosture
	if err != nil {
		return result, err
	}
	result.SignedRequests = signed
	result.CertificateRequestComplete = true
	result.CertificateRequestFailureCode = ""

	result.NativeCertificateFailureCode = "reconcile_failed"
	nativeIssued, nativePosture, err := c.reconcileNativeCertificates(ctx, issuers, clusterIssuers)
	result.NativeCertificatePosture = nativePosture
	if err != nil {
		return result, err
	}
	result.NativeCertificatesIssued = nativeIssued
	result.NativeCertificateComplete = true
	result.NativeCertificateFailureCode = ""

	result.KubernetesCSRFailureCode = "reconcile_failed"
	kubernetesCSRs, csrPosture, err := c.reconcileKubernetesCSRs(ctx, issuers, clusterIssuers)
	result.KubernetesCSRPosture = csrPosture
	if err != nil {
		return result, err
	}
	result.KubernetesCSRsSigned = kubernetesCSRs
	result.KubernetesCSRComplete = true
	result.KubernetesCSRFailureCode = ""

	result.TrustBundleFailureCode = "reconcile_failed"
	bundles, bundlePosture, err := c.reconcileTrustBundles(ctx)
	result.TrustBundlesDistributed = bundles
	result.TrustBundlePosture = bundlePosture
	if err != nil {
		return result, err
	}
	result.TrustBundleComplete = true
	result.TrustBundleFailureCode = ""
	return result, nil
}

func (c *IssuerController) reconcileIssuerResources(ctx context.Context, collectionPath, kind string) (map[string]issuerConfig, error) {
	st, body, err := c.client.request(ctx, http.MethodGet, collectionPath, nil)
	if err != nil {
		return nil, err
	}
	if st/100 != 2 {
		return nil, fmt.Errorf("k8s: list trstctl %s resources: status %d: %s", kind, st, string(body))
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("k8s: decode trstctl %s list: %w", kind, err)
	}
	return c.syncIssuerResources(ctx, list.Items, collectionPath, kind)
}

// syncIssuerResources marks each issuer Ready or not with its reason (writing
// only when that changes) and returns the usable issuers' configuration by key.
func (c *IssuerController) syncIssuerResources(ctx context.Context, items []map[string]any, collectionPath, kind string) (map[string]issuerConfig, error) {
	out := make(map[string]issuerConfig, len(items))
	for _, obj := range items {
		name := objectName(obj)
		if name == "" {
			continue
		}
		statusCollectionPath := collectionPath
		key := name
		if kind == "Issuer" {
			namespace := objectNamespace(obj)
			if namespace == "" {
				continue
			}
			key = namespace + "/" + name
			statusCollectionPath = issuerCollectionPath(namespace)
		}
		config, reason := c.issuerConfig(obj)
		detail := ""
		if reason == "TTLTooShort" {
			detail = ttlTooShortDetail(int64(config.ttlCap / time.Second))
			config = issuerConfig{}
		}
		c.noteIssuerRefusal(kind+"/"+key, reason, detail)
		if reason == "" {
			// A refused token keeps the issuer in use: the next request that the
			// control plane answers shows that the token works again.
			out[key] = config
		}
		if message, refused := c.token.state(); reason == "" && refused {
			reason, detail = tokenRefusedReason, message
		}
		if (reason == "" && issuerSaysReady(obj, kind, config)) || (reason != "" && isIssuerNotReadyFor(obj, reason, detail)) {
			continue
		}
		if err := c.markIssuerStatus(ctx, statusCollectionPath, kind, obj, reason, detail, config); err != nil {
			return out, err
		}
	}
	return out, nil
}

func (c *IssuerController) markIssuerStatus(ctx context.Context, collectionPath, kind string, obj map[string]any, reason, detail string, config issuerConfig) error {
	name := objectName(obj)
	status, _ := obj["status"].(map[string]any)
	if status == nil {
		status = map[string]any{}
	}
	status["conditions"] = upsertIssuerCondition(status["conditions"], kind, reason, detail, config)
	obj["status"] = status

	_, err := c.writeStatus(ctx, "trstctl "+kind+" "+name, collectionPath+"/"+name, obj)
	return err
}

func (c *IssuerController) issuerConfig(obj map[string]any) (issuerConfig, string) {
	spec, _ := obj["spec"].(map[string]any)
	endpoint, _ := spec["signerURL"].(string)
	if endpoint != c.signerURL {
		return issuerConfig{}, "SignerURLMismatch"
	}
	var config issuerConfig
	if raw, exists := spec["profileName"]; exists {
		name, ok := raw.(string)
		if !ok || strings.TrimSpace(name) != name || len(name) > maxProfileNameLength {
			return issuerConfig{}, "InvalidProfileName"
		}
		config.profileName = name
	}
	if caID, _ := spec["caAuthorityID"].(string); caID != "" && caID != caAuthorityIDFromSignerURL(c.signerURL) {
		return issuerConfig{}, "CAAuthorityMismatch"
	}
	if raw, exists := spec["ttlSeconds"]; exists {
		seconds, ok := raw.(float64)
		if !ok || seconds < 1 || seconds != math.Trunc(seconds) || seconds > float64(math.MaxInt64/int64(time.Second)) {
			return issuerConfig{}, "InvalidTTLSeconds"
		}
		config.ttlCap = time.Duration(int64(seconds)) * time.Second
		if config.ttlCap < minIssuerTTL {
			return issuerConfig{ttlCap: config.ttlCap}, "TTLTooShort"
		}
	}
	return config, ""
}

func caAuthorityIDFromSignerURL(endpoint string) string {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(parts) == 6 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "ca" && parts[3] == "authorities" && parts[5] == "issue" {
		return parts[4]
	}
	return ""
}

func (c *IssuerController) reconcileCertificateRequests(ctx context.Context, issuers, clusterIssuers map[string]issuerConfig) (int, []PostureResource, error) {
	// ClusterIssuer is cluster-scoped: a CertificateRequest may live in any
	// namespace, including one other than the agent pod's namespace.
	st, body, err := c.client.request(ctx, http.MethodGet, "/apis/cert-manager.io/v1/certificaterequests", nil)
	if err != nil {
		return 0, nil, err
	}
	if st == http.StatusNotFound {
		// cert-manager is not installed, so there is nothing of its to sign;
		// native CSRs and trust bundles do not depend on it.
		return 0, nil, nil
	}
	if st/100 != 2 {
		return 0, nil, fmt.Errorf("k8s: list certificaterequests: status %d: %s", st, string(body))
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return 0, nil, fmt.Errorf("k8s: decode certificaterequest list: %w", err)
	}

	signed := 0
	posture := make([]PostureResource, 0, len(list.Items))
	for _, cr := range list.Items {
		didSign, current, err := c.syncCertificateRequest(ctx, cr, issuers, clusterIssuers)
		if current.Name != "" {
			posture = append(posture, current)
		}
		if err != nil {
			return signed, posture, err
		}
		if didSign {
			signed++
		}
	}
	return signed, posture, nil
}

// syncCertificateRequest signs one approved, unfinished cert-manager
// CertificateRequest whose issuerRef names a ready trstctl issuer. Its posture
// has no name when the request names another issuer group.
func (c *IssuerController) syncCertificateRequest(ctx context.Context, cr map[string]any, issuers, clusterIssuers map[string]issuerConfig) (bool, PostureResource, error) {
	requestNamespace := objectNamespace(cr)
	if requestNamespace == "" {
		return false, PostureResource{}, nil // refuse an object with no namespace instead of misrouting its status
	}
	config, backed := c.requestIssuerConfig(cr, issuers, clusterIssuers)
	current := certManagerRequestPosture(cr, backed, c.group)
	if isFinished(cr) || !isApproved(cr) || !backed {
		if backed && !isFinished(cr) && current.Name != "" {
			current.recheck = c.noteMissingApproval(ctx, requestNamespace, cr, time.Now())
		}
		return false, current, nil
	}
	bridge := &Bridge{client: c.client, signer: c.signer, issuerGroup: c.group}
	updated, err := bridge.fulfilWithCapResult(withIssuerProfile(ctx, config.profileName), requestNamespace, cr, config.ttlCap)
	if err != nil {
		if current.Name == "" {
			return false, current, err
		}
		if message := c.tokenRefusedFor(err); message != "" {
			c.markRequestWaiting(ctx, requestNamespace, cr, message)
		}
		return false, failedPostureBy(current, err), err
	}
	return true, certManagerRequestPosture(updated, true, c.group), nil
}

// markRequestWaiting writes a message into the Ready condition of a CertificateRequest that
// waits for the controller. It is not a failure: the reason is Pending, there is no
// failureTime, and the next pass that signs the request replaces the condition.
func (c *IssuerController) markRequestWaiting(ctx context.Context, namespace string, cr map[string]any, message string) {
	status := maps.Clone(mapField(cr, "status"))
	if status == nil {
		status = map[string]any{}
	}
	waiting := map[string]any{"type": "Ready", "status": "False", "reason": "Pending", "message": message}
	conds := slices.Clone(sliceField(status, "conditions"))
	replaced := false
	for i, raw := range conds {
		existing, _ := raw.(map[string]any)
		if existing["type"] != "Ready" {
			continue
		}
		if existing["status"] == "False" && existing["reason"] == "Pending" && existing["message"] == message {
			return
		}
		conds[i], replaced = waiting, true
	}
	if !replaced {
		conds = append(conds, waiting)
	}
	status["conditions"] = conds
	updated := maps.Clone(cr)
	updated["status"] = status
	name := objectName(cr)
	if _, err := c.writeStatus(ctx, "CertificateRequest "+namespace+"/"+name, certificateRequestsPath(namespace)+"/"+name, updated); err != nil && c.logf != nil {
		c.logf("CertificateRequest %s/%s: could not record why it waits: %v", namespace, name, err)
	}
}

func mapField(obj map[string]any, key string) map[string]any {
	value, _ := obj[key].(map[string]any)
	return value
}

func sliceField(obj map[string]any, key string) []any {
	value, _ := obj[key].([]any)
	return value
}

func (c *IssuerController) requestIssuerConfig(cr map[string]any, issuers, clusterIssuers map[string]issuerConfig) (issuerConfig, bool) {
	spec, _ := cr["spec"].(map[string]any)
	ref, _ := spec["issuerRef"].(map[string]any)
	if ref == nil {
		return issuerConfig{}, false
	}
	name, _ := ref["name"].(string)
	group, _ := ref["group"].(string)
	kind, _ := ref["kind"].(string)
	if name == "" || group != c.group {
		return issuerConfig{}, false
	}
	switch kind {
	case "", "Issuer":
		config, ok := issuers[objectNamespace(cr)+"/"+name]
		return config, ok
	case "ClusterIssuer":
		config, ok := clusterIssuers[name]
		return config, ok
	default:
		return issuerConfig{}, false
	}
}

func objectName(obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	return name
}

func objectNamespace(obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	namespace, _ := meta["namespace"].(string)
	return namespace
}

func isReady(obj map[string]any) bool {
	status, _ := obj["status"].(map[string]any)
	conds, _ := status["conditions"].([]any)
	for _, c := range conds {
		m, _ := c.(map[string]any)
		if m["type"] == "Ready" && m["status"] == "True" {
			return true
		}
	}
	return false
}

// isIssuerNotReadyFor reports whether the issuer already says Ready=False for reason. A
// non-empty detail must be in the message as well.
func isIssuerNotReadyFor(obj map[string]any, reason, detail string) bool {
	status, _ := obj["status"].(map[string]any)
	conds, _ := status["conditions"].([]any)
	for _, condition := range conds {
		item, _ := condition.(map[string]any)
		if item["type"] == "Ready" && item["status"] == "False" && item["reason"] == reason &&
			(detail == "" || strings.Contains(fmt.Sprint(item["message"]), detail)) {
			return true
		}
	}
	return false
}

// maxProfileNameLength bounds spec.profileName; a rule name is short.
const maxProfileNameLength = 128

// minIssuerTTL is the smallest ttlSeconds an issuer accepts. A certificate is renewed when a
// third of its life is left, and the kubelet needs one to two minutes to bring a renewed
// Secret into a running pod. At 600 seconds the pod has 200 seconds for that; at less, it
// would serve an expired certificate between two refreshes. The CA back-dates only the
// start of a certificate, so it adds nothing to the time left after issuance.
const minIssuerTTL = 600 * time.Second

// issuerReadyMessage is what a usable issuer says about itself.
func issuerReadyMessage(kind string, _ issuerConfig) string {
	return "trstctl " + kind + " is ready to sign"
}

// ttlTooShortDetail says what is wrong with ttlSeconds and what to use instead.
func ttlTooShortDetail(seconds int64) string {
	return fmt.Sprintf("ttlSeconds %d is too short: a certificate is renewed when a third of its life is left, and the kubelet needs up to two minutes to bring a renewed Secret into a pod. Use %d or more",
		seconds, int64(minIssuerTTL/time.Second))
}

func issuerSaysReady(obj map[string]any, kind string, config issuerConfig) bool {
	status, _ := obj["status"].(map[string]any)
	conds, _ := status["conditions"].([]any)
	for _, condition := range conds {
		item, _ := condition.(map[string]any)
		if item["type"] == "Ready" && item["status"] == "True" && item["message"] == issuerReadyMessage(kind, config) {
			return true
		}
	}
	return false
}

func upsertIssuerCondition(existing any, kind, reason, detail string, config issuerConfig) []any {
	ready := map[string]any{
		"type":    "Ready",
		"status":  "True",
		"reason":  "Ready",
		"message": issuerReadyMessage(kind, config),
	}
	if reason != "" {
		ready["status"] = "False"
		ready["reason"] = reason
		ready["message"] = "trstctl " + kind + " cannot sign: " + issuerRefusalMessages[reason]
		if detail != "" {
			ready["message"] = "trstctl " + kind + " cannot sign: " + detail
		}
	}
	conds, _ := existing.([]any)
	for i, c := range conds {
		if m, ok := c.(map[string]any); ok && m["type"] == "Ready" {
			conds[i] = ready
			return conds
		}
	}
	return append(conds, ready)
}

// issuerRefusalMessages are the Ready messages of an issuer that cannot sign, by reason.
var issuerRefusalMessages = map[string]string{
	"SignerURLMismatch":   "signerURL differs from the operator-configured issuance endpoint",
	"InvalidProfileName":  "profileName must be the name of a certificate rule, without spaces at either end",
	"CAAuthorityMismatch": "caAuthorityID differs from the authority in signerURL",
	"InvalidTTLSeconds":   "ttlSeconds must be a positive whole number within the supported lifetime range",
}

// noteIssuerRefusal remembers why the issuer at key cannot sign, or forgets it when it can.
func (c *IssuerController) noteIssuerRefusal(key, reason, detail string) {
	c.refusalsMu.Lock()
	defer c.refusalsMu.Unlock()
	if reason == "" {
		delete(c.refusals, key)
		return
	}
	if detail == "" {
		detail = issuerRefusalMessages[reason]
	}
	if c.refusals == nil {
		c.refusals = map[string]string{}
	}
	c.refusals[key] = reason + ": " + detail
}

// issuerRefusalFor says why the issuer that obj's issuerRef names cannot sign, or "" when
// no such issuer is known or it is usable.
func (c *IssuerController) issuerRefusalFor(obj map[string]any) string {
	spec, _ := obj["spec"].(map[string]any)
	ref, _ := spec["issuerRef"].(map[string]any)
	name, _ := ref["name"].(string)
	key := "Issuer/" + objectNamespace(obj) + "/" + name
	if kind, _ := ref["kind"].(string); kind == "ClusterIssuer" {
		key = "ClusterIssuer/" + name
	}
	c.refusalsMu.Lock()
	defer c.refusalsMu.Unlock()
	return c.refusals[key]
}
