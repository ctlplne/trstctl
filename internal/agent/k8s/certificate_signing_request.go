// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
)

const (
	kubernetesCSRAPIVersion = "certificates.k8s.io/v1"

	kubernetesCSRAnnotationIssuerName      = "trstctl.com/issuer-name"
	kubernetesCSRAnnotationIssuerKind      = "trstctl.com/issuer-kind"
	kubernetesCSRAnnotationIssuerGroup     = "trstctl.com/issuer-group"
	kubernetesCSRAnnotationIssuerNamespace = "trstctl.com/issuer-namespace"
)

func certificateSigningRequestsPath() string {
	return "/apis/" + kubernetesCSRAPIVersion + "/certificatesigningrequests"
}

func (c *IssuerController) reconcileKubernetesCSRs(ctx context.Context, issuers, clusterIssuers map[string]issuerConfig) (int, []PostureResource, error) {
	st, body, err := c.client.request(ctx, http.MethodGet, certificateSigningRequestsPath(), nil)
	if err != nil {
		return 0, nil, err
	}
	if st/100 != 2 {
		return 0, nil, fmt.Errorf("k8s: list certificatesigningrequests: status %d: %s", st, string(body))
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return 0, nil, fmt.Errorf("k8s: decode certificatesigningrequest list: %w", err)
	}

	signed := 0
	posture := make([]PostureResource, 0, len(list.Items))
	for _, csr := range list.Items {
		didSign, current, err := c.syncKubernetesCSR(ctx, csr, issuers, clusterIssuers)
		posture = append(posture, current)
		if err != nil {
			return signed, posture, err
		}
		if didSign {
			signed++
		}
	}
	return signed, posture, nil
}

// syncKubernetesCSR signs one approved, unfinished CSR whose signerName maps
// to a ready trstctl issuer, and returns its posture either way.
func (c *IssuerController) syncKubernetesCSR(ctx context.Context, csr map[string]any, issuers, clusterIssuers map[string]issuerConfig) (bool, PostureResource, error) {
	config, backed, bindingReason := c.csrIssuerConfig(csr, issuers, clusterIssuers)
	current := kubernetesCSRPosture(csr, backed, bindingReason)
	// A195: with the opt-in approver, the issuing CA decides a pending request
	// before anyone else has; an approved one is then signed in this pass.
	// C0048: the requester's annotations pick which namespace's Issuer backs
	// the request, so the approver decides only for cluster-level issuers; a
	// namespaced one waits for a Kubernetes approver.
	if c.approver != nil && backed && !csrNamesNamespacedIssuer(csr) && !isKubernetesCSRFinished(csr) && !isKubernetesCSRApproved(csr) {
		decided, err := c.decideKubernetesCSR(ctx, csr, config)
		if err != nil {
			return false, failedPostureBy(current, err), err
		}
		csr = decided
		current = kubernetesCSRPosture(csr, backed, bindingReason)
	}
	if isKubernetesCSRFinished(csr) || !isKubernetesCSRApproved(csr) || !backed {
		return false, current, nil
	}
	updated, err := c.signKubernetesCSR(ctx, csr, config)
	if err != nil {
		return false, failedPostureBy(current, err), err
	}
	// Use the API server's update response, not the pre-reconcile list
	// object. In particular, resourceVersion must describe the exact object
	// whose status.certificate was persisted.
	current = kubernetesCSRPosture(updated, true, "")
	current.State, current.Reason = "ready", "signed"
	return true, current, nil
}

// csrNamesNamespacedIssuer reports whether the CSR's own annotations ask for a
// namespaced Issuer.
func csrNamesNamespacedIssuer(csr map[string]any) bool {
	meta, _ := csr["metadata"].(map[string]any)
	annotations, _ := meta["annotations"].(map[string]any)
	kind, _ := annotations[kubernetesCSRAnnotationIssuerKind].(string)
	return kind != "" && kind != "ClusterIssuer"
}

func (c *IssuerController) csrIssuerConfig(csr map[string]any, issuers, clusterIssuers map[string]issuerConfig) (issuerConfig, bool, string) {
	spec, _ := csr["spec"].(map[string]any)
	signerName, _ := spec["signerName"].(string)
	issuerName := signerNameIssuer(signerName, c.group)
	if issuerName == "" {
		group := c.group
		if group == "" {
			group = DefaultIssuerGroup
		}
		if strings.HasPrefix(signerName, group+"/") {
			return issuerConfig{}, false, "invalid_signer_name"
		}
		return issuerConfig{}, false, ""
	}

	meta, _ := csr["metadata"].(map[string]any)
	annotations, _ := meta["annotations"].(map[string]any)
	if annotations != nil {
		annotatedGroup, _ := annotations[kubernetesCSRAnnotationIssuerGroup].(string)
		if annotatedGroup != "" && annotatedGroup != c.group {
			return issuerConfig{}, false, "issuer_binding_mismatch"
		}
		annotatedName, _ := annotations[kubernetesCSRAnnotationIssuerName].(string)
		if annotatedName != "" && annotatedName != issuerName {
			return issuerConfig{}, false, "issuer_binding_mismatch"
		}
		kind, _ := annotations[kubernetesCSRAnnotationIssuerKind].(string)
		switch kind {
		case "", "ClusterIssuer":
			config, ok := clusterIssuers[issuerName]
			return strictestTTLCap(config, issuerName, issuers, clusterIssuers), ok, ""
		case "Issuer":
			issuerNamespace, _ := annotations[kubernetesCSRAnnotationIssuerNamespace].(string)
			if issuerNamespace == "" {
				return issuerConfig{}, false, "issuer_binding_mismatch"
			}
			config, ok := issuers[issuerNamespace+"/"+issuerName]
			return strictestTTLCap(config, issuerName, issuers, clusterIssuers), ok, ""
		default:
			return issuerConfig{}, false, "issuer_binding_mismatch"
		}
	}

	// A Kubernetes CSR has no namespace of its own. Without an explicit
	// annotation, only a cluster-scoped issuer is unambiguous.
	config, ok := clusterIssuers[issuerName]
	return strictestTTLCap(config, issuerName, issuers, clusterIssuers), ok, ""
}

// strictestTTLCap returns config with the smallest ttlSeconds cap set by the
// ClusterIssuer or any Issuer of that name. A native CSR is cluster-scoped and
// its annotations are the requester's, so the requester must not choose which
// same-named issuer supplies the lifetime cap; none of them may be looser
// than the strictest.
func strictestTTLCap(config issuerConfig, name string, issuers, clusterIssuers map[string]issuerConfig) issuerConfig {
	// The rule of the ClusterIssuer wins over the one of a namespaced Issuer of the same name,
	// for the same reason: the requester chooses which of them backs the request.
	if rule := clusterIssuers[name].profileName; rule != "" {
		config.profileName = rule
	}
	tighten := func(c issuerConfig) {
		if c.ttlCap > 0 && (config.ttlCap == 0 || c.ttlCap < config.ttlCap) {
			config.ttlCap = c.ttlCap
		}
	}
	tighten(clusterIssuers[name])
	for key, c := range issuers {
		if strings.HasSuffix(key, "/"+name) {
			tighten(c)
		}
	}
	return config
}

func signerNameIssuer(signerName, group string) string {
	prefix := group + "/"
	if group == "" {
		prefix = DefaultIssuerGroup + "/"
	}
	if !strings.HasPrefix(signerName, prefix) {
		return ""
	}
	name := strings.TrimPrefix(signerName, prefix)
	if name == "" || strings.Contains(name, "/") {
		return ""
	}
	return name
}

func (c *IssuerController) signKubernetesCSR(ctx context.Context, csr map[string]any, config issuerConfig) (map[string]any, error) {
	spec, _ := csr["spec"].(map[string]any)
	reqB64, _ := spec["request"].(string)
	csrDER, err := decodeKubernetesCSRRequest(reqB64)
	if err != nil {
		return nil, err
	}
	ttl, named, err := kubernetesCSRRequestedTTL(spec)
	if err != nil {
		return nil, err
	}
	signCtx := withIssuerProfile(withCSRUsages(ctx, specUsages(spec)), config.profileName)
	if !named {
		signCtx = withDefaultLifetime(signCtx, config.ttlCap)
	}
	chainPEM, err := c.signer.Sign(signCtx, csrDER, config.limitTTL(ttl))
	if err != nil {
		return nil, permanentSignerRefusal(fmt.Errorf("k8s: sign CertificateSigningRequest: %w", err))
	}
	if strings.TrimSpace(string(chainPEM)) == "" {
		return nil, fmt.Errorf("k8s: sign CertificateSigningRequest: empty certificate chain")
	}

	meta, _ := csr["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	status, _ := csr["status"].(map[string]any)
	if status == nil {
		status = map[string]any{}
	}
	status["certificate"] = base64.StdEncoding.EncodeToString(chainPEM)
	// The certificates.k8s.io/v1 contract defines completion through
	// status.certificate. Its known conditions are Approved, Denied, and Failed;
	// Ready is a cert-manager/custom-resource convention and must not be written
	// to a native Kubernetes CSR.
	csr["status"] = status

	st, body, err := c.client.request(ctx, http.MethodPut, certificateSigningRequestsPath()+"/"+name+"/status", csr)
	if err != nil {
		return nil, err
	}
	if st/100 != 2 {
		return nil, fmt.Errorf("k8s: update CertificateSigningRequest %s status: %d: %s", name, st, string(body))
	}
	var updated map[string]any
	if err := json.Unmarshal(body, &updated); err != nil {
		return nil, fmt.Errorf("k8s: decode updated CertificateSigningRequest %s: %w", name, err)
	}
	return updated, nil
}

func decodeKubernetesCSRRequest(reqB64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(reqB64)
	if err != nil {
		return nil, fmt.Errorf("k8s: decode CertificateSigningRequest.spec.request: %w", err)
	}
	if block, _ := pem.Decode(raw); block != nil {
		if block.Type != "CERTIFICATE REQUEST" {
			return nil, fmt.Errorf("k8s: CertificateSigningRequest.spec.request is not a certificate request")
		}
		return block.Bytes, nil
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("k8s: CertificateSigningRequest.spec.request is empty")
	}
	return raw, nil
}

func isKubernetesCSRApproved(csr map[string]any) bool {
	return kubernetesCSRConditionStatus(csr, "Approved") == "True"
}

func isKubernetesCSRFinished(csr map[string]any) bool {
	status, _ := csr["status"].(map[string]any)
	if cert, _ := status["certificate"].(string); strings.TrimSpace(cert) != "" {
		return true
	}
	for _, conditionType := range []string{"Ready", "Denied", "Failed"} {
		if kubernetesCSRConditionStatus(csr, conditionType) == "True" {
			return true
		}
	}
	return false
}

func kubernetesCSRConditionStatus(csr map[string]any, conditionType string) string {
	status, _ := csr["status"].(map[string]any)
	conds, _ := status["conditions"].([]any)
	for _, raw := range conds {
		cond, _ := raw.(map[string]any)
		if cond["type"] == conditionType {
			out, _ := cond["status"].(string)
			return out
		}
	}
	return ""
}
