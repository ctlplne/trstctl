// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/destination"
	"trstctl.com/trstctl/internal/connector/native/fileaccess"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

func (c *IssuerController) reconcileNativeCertificates(ctx context.Context, issuers, clusterIssuers map[string]issuerConfig) (int, []PostureResource, error) {
	st, body, err := c.client.request(ctx, http.MethodGet, nativeCertificateCollectionPath(""), nil)
	if err != nil {
		return 0, nil, err
	}
	if st == http.StatusNotFound {
		return 0, nil, nil
	}
	if st/100 != 2 {
		return 0, nil, fmt.Errorf("k8s: list trstctl Certificate resources: status %d: %s", st, string(body))
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return 0, nil, fmt.Errorf("k8s: decode trstctl Certificate list: %w", err)
	}

	issued := 0
	posture := make([]PostureResource, 0, len(list.Items))
	for _, cert := range list.Items {
		didIssue, _, resource, err := c.syncNativeCertificate(ctx, cert, issuers, clusterIssuers, time.Now())
		if resource.Name != "" {
			posture = append(posture, resource)
		}
		if err != nil {
			return issued, posture, err
		}
		if didIssue {
			issued++
		}
	}
	return issued, posture, nil
}

// syncNativeCertificate issues one trstctl Certificate into its Secret when it
// has not been issued, its spec changed since it was, its Secret is gone, or
// its renewal time has come (two thirds of the way through the validity it had
// when issued). It returns whether it issued, when it next needs renewing, and what the
// control plane is told about it.
func (c *IssuerController) syncNativeCertificate(ctx context.Context, obj map[string]any, issuers, clusterIssuers map[string]issuerConfig, now time.Time) (bool, time.Time, PostureResource, error) {
	namespace := objectNamespace(obj)
	if namespace == "" {
		return false, time.Time{}, PostureResource{}, nil
	}
	posture := postureResource(obj)
	config, backed := c.requestIssuerConfig(obj, issuers, clusterIssuers)
	if !backed {
		posture.State, posture.Reason = "pending", "issuer_not_found"
		if _, current := nativeCertificateCurrent(obj, now); !current {
			c.reportIssuerUnavailable(ctx, namespace, obj)
		}
		return false, time.Time{}, posture, nil
	}
	spec, _ := obj["spec"].(map[string]any)
	if renewAt, current := nativeCertificateCurrent(obj, now); current {
		leaf, present, err := c.secretLeaf(ctx, namespace, nativeString(spec, "secretName"))
		if err != nil {
			c.reportNativeCertificateFailure(ctx, namespace, obj, err)
			return false, renewAt, failedPostureBy(posture, err), err
		}
		if present {
			posture.State, posture.Reason, posture.PublicHash = "ready", "already_ready", leaf
			return false, renewAt, posture, nil
		}
	}
	renewAt, leaf, err := c.issueNativeCertificate(ctx, namespace, obj, config)
	if err != nil {
		c.reportNativeCertificateFailure(ctx, namespace, obj, err)
		posture = failedPostureBy(posture, err)
		if errors.Is(err, ErrSecretAccessDenied) {
			posture.Reason = "secret_access_denied"
		}
		return false, renewAt, posture, err
	}
	posture.State, posture.Reason, posture.PublicHash = "ready", "signed", leaf
	return true, renewAt, posture, nil
}

// accessRetry is how soon a Certificate whose Secret the controller may not use is tried
// again. A grant takes effect at once, and one read of the Secret is the whole cost of a try.
var accessRetry = 15 * time.Second

// retryNote tells an operator whether the controller tries again, and when.
func retryNote(cause error) string {
	var invalid permanentError
	switch {
	case errors.Is(cause, ErrSecretAccessDenied):
		return "The controller tries again every 15 seconds."
	case errors.As(cause, &invalid):
		return "The controller tries again when you change this Certificate, and at its regular check of every object (each 10 minutes by default), so a corrected rule in the control plane takes effect by itself."
	default:
		return "The controller tries again with a growing delay of up to 5 minutes."
	}
}

// reportNativeCertificateFailure says why a Certificate was not issued, in its
// Ready condition (what kubectl describe shows), a Kubernetes event and the
// controller's log, so a failure is never silent (C-05). A Secret the controller's
// RBAC does not allow names the grant that fixes it, and a refused token names
// the Secret to replace.
func (c *IssuerController) reportNativeCertificateFailure(ctx context.Context, namespace string, obj map[string]any, cause error) {
	reason, message := "IssueFailed", cause.Error()
	switch {
	case errors.Is(cause, ErrSecretAccessDenied):
		reason = "SecretAccessDenied"
		message += ". Bind a Role in namespace " + namespace + " that lets the trstctl controller's service account get, create, update and patch secrets: " +
			"kubectl -n " + fileaccess.ShellWord(namespace) + " create role trstctl-certificates --verb=get,create,update,patch --resource=secrets, then " +
			"kubectl -n " + fileaccess.ShellWord(namespace) + " create rolebinding trstctl-certificates --role=trstctl-certificates --serviceaccount=" + fileaccess.ShellWord(c.client.Namespace()+":trstctl-issuer-controller") + "."
	case c.tokenRefusedFor(cause) != "":
		// The token state is logged once when it changes, not for each attempt.
		c.markNativeCertificateNotReady(ctx, namespace, obj, tokenRefusedReason, c.tokenRefusedFor(cause)+".")
		return
	}
	message += " " + retryNote(cause)
	if c.logf != nil {
		c.logf("trstctl Certificate %s/%s not issued (%s): %s", namespace, objectName(obj), reason, message)
	}
	c.markNativeCertificateNotReady(ctx, namespace, obj, reason, message)
}

// reportIssuerUnavailable says in the Ready condition that the Certificate's issuer does
// not exist or cannot sign.
func (c *IssuerController) reportIssuerUnavailable(ctx context.Context, namespace string, obj map[string]any) {
	reason, message := c.issuerUnavailability(obj)
	if c.markNativeCertificateNotReady(ctx, namespace, obj, reason, message) && c.logf != nil {
		c.logf("trstctl Certificate %s/%s waits (%s): %s", namespace, objectName(obj), reason, message)
	}
}

// issuerUnavailability names the issuer that a Certificate asks for and why it cannot be used.
func (c *IssuerController) issuerUnavailability(obj map[string]any) (reason, message string) {
	spec, _ := obj["spec"].(map[string]any)
	ref, _ := spec["issuerRef"].(map[string]any)
	name, group, kind := stringField(ref, "name"), stringField(ref, "group"), stringField(ref, "kind")
	if kind == "" {
		kind = "Issuer"
	}
	switch {
	case name == "":
		return "IssuerNotFound", "spec.issuerRef names no issuer. Set issuerRef to a trstctl Issuer or ClusterIssuer."
	case group != c.group:
		return "IssuerNotFound", fmt.Sprintf("spec.issuerRef asks for group %q, but this controller serves group %q. Set issuerRef.group to %q.", group, c.group, c.group)
	case kind != "Issuer" && kind != "ClusterIssuer":
		return "IssuerNotFound", fmt.Sprintf("spec.issuerRef.kind %q is not Issuer or ClusterIssuer.", kind)
	}
	where := kind + " " + name
	if kind == "Issuer" {
		where += " in namespace " + objectNamespace(obj)
	}
	if refusal := c.issuerRefusalFor(obj); refusal != "" {
		return "IssuerNotReady", fmt.Sprintf("%s cannot sign (%s).", where, refusal)
	}
	return "IssuerNotFound", fmt.Sprintf("%s, which spec.issuerRef asks for, does not exist. Create it, or correct spec.issuerRef.", where)
}

// markNativeCertificateNotReady writes Ready=False with reason and message, and
// a Kubernetes event, and writes nothing when the condition already says exactly
// that, so a failure that repeats triggers neither another update event nor another
// Kubernetes event. It reports whether it changed the condition.
func (c *IssuerController) markNativeCertificateNotReady(ctx context.Context, namespace string, obj map[string]any, reason, message string) bool {
	status, _ := obj["status"].(map[string]any)
	if status == nil {
		status = map[string]any{}
	}
	conds, _ := status["conditions"].([]any)
	notReady := map[string]any{"type": "Ready", "status": "False", "reason": reason, "message": message}
	replaced := false
	for i, existing := range conds {
		m, ok := existing.(map[string]any)
		if !ok || m["type"] != "Ready" {
			continue
		}
		if m["status"] == "False" && m["reason"] == reason && m["message"] == message {
			return false
		}
		conds[i], replaced = notReady, true
	}
	if !replaced {
		conds = append(conds, notReady)
	}
	status["conditions"] = conds
	obj["status"] = status
	name := objectName(obj)
	stored, err := c.writeStatus(ctx, "trstctl Certificate "+namespace+"/"+name, nativeCertificateCollectionPath(namespace)+"/"+name, obj)
	if err != nil {
		if c.logf != nil {
			c.logf("trstctl Certificate %s/%s: could not record its Ready condition: %v", namespace, name, err)
		}
		return false
	}
	if stored != nil {
		c.recordEvent(ctx, namespace, obj, "Warning", reason, message)
	}
	return true
}

// nativeCertificateCurrent reports whether the certificate was issued for its
// present spec and is not yet due for renewal, and when it will be.
func nativeCertificateCurrent(obj map[string]any, now time.Time) (time.Time, bool) {
	if !isReady(obj) {
		return time.Time{}, false
	}
	status, _ := obj["status"].(map[string]any)
	spec, _ := obj["spec"].(map[string]any)
	if stringField(status, "specHash") != nativeSpecHash(spec) {
		return time.Time{}, false
	}
	renewAt, err := time.Parse(time.RFC3339, stringField(status, "renewalTime"))
	if err != nil || !now.Before(renewAt) {
		return time.Time{}, false
	}
	return renewAt, true
}

// nativeSpecHash fingerprints the spec a certificate was issued for, so a
// changed name, key algorithm or Secret reissues it.
func nativeSpecHash(spec map[string]any) string {
	raw, err := json.Marshal(spec)
	if err != nil {
		return ""
	}
	return crypto.SHA256Hex(raw)
}

// secretLeaf says whether the Secret exists and names the certificate that it holds by its
// SHA-256 fingerprint, or by nothing when it holds none that can be read.
func (c *IssuerController) secretLeaf(ctx context.Context, namespace, name string) (fingerprint string, present bool, err error) {
	if name == "" {
		return "", false, nil
	}
	st, certPEM, err := NewSecretDestination(c.client, namespace, name).Certificate(ctx)
	if err != nil {
		return "", false, err
	}
	if st == http.StatusNotFound {
		return "", false, nil
	}
	if st/100 != 2 {
		return "", false, fmt.Errorf("k8s: read Secret %s/%s: status %d", namespace, name, st)
	}
	if leaf, err := certinfo.Inspect(certPEM); err == nil {
		fingerprint = leaf.SHA256Fingerprint
	}
	return fingerprint, true, nil
}

func (c *IssuerController) issueNativeCertificate(ctx context.Context, namespace string, obj map[string]any, config issuerConfig) (renewAt time.Time, fingerprint string, err error) {
	name := objectName(obj)
	if name == "" {
		return time.Time{}, "", permanent(fmt.Errorf("k8s: trstctl Certificate missing metadata.name"))
	}
	spec, _ := obj["spec"].(map[string]any)
	if spec == nil {
		return time.Time{}, "", permanent(fmt.Errorf("k8s: trstctl Certificate %s missing spec", name))
	}
	secretName := nativeString(spec, "secretName")
	if secretName == "" {
		return time.Time{}, "", permanent(fmt.Errorf("k8s: trstctl Certificate %s missing spec.secretName", name))
	}
	tmpl, err := nativeCertificateTemplate(spec)
	if err != nil {
		return time.Time{}, "", permanent(fmt.Errorf("k8s: trstctl Certificate %s: %w", name, err))
	}
	alg, err := nativeKeyAlgorithm(spec)
	if err != nil {
		return time.Time{}, "", permanent(fmt.Errorf("k8s: trstctl Certificate %s: %w", name, err))
	}

	// C0253/C0254: prove the Secret is ours and writable before any key is
	// generated or the CA is asked to sign.
	dest := c.nativeSecretDestination(namespace, obj, secretName)
	if err := dest.Preflight(ctx); err != nil {
		return time.Time{}, "", err
	}

	// C0253: a retry after a failed Secret write or status update reuses the
	// certificate already issued for this generation instead of asking the CA
	// for another one with a fresh key.
	pkey := nativePendingKey(namespace, obj)
	issuedPending, havePending := c.pending.get(pkey, time.Now())
	if !havePending {
		leafSigner, err := crypto.GenerateLockedKey(alg)
		if err != nil {
			return time.Time{}, "", fmt.Errorf("k8s: generate key for trstctl Certificate %s: %w", name, err)
		}
		csrDER, err := crypto.CreateCertificateRequest(tmpl, leafSigner)
		if err != nil {
			leafSigner.Destroy()
			return time.Time{}, "", fmt.Errorf("k8s: build CSR for trstctl Certificate %s: %w", name, err)
		}
		chainPEM, err := c.signer.Sign(withIssuerProfile(withDefaultLifetime(ctx, config.ttlCap), config.profileName), csrDER, config.limitTTL(defaultCertificateTTL))
		if err != nil {
			leafSigner.Destroy()
			return time.Time{}, "", permanentSignerRefusal(fmt.Errorf("k8s: sign trstctl Certificate %s: %w", name, err))
		}
		if len(bytes.TrimSpace(chainPEM)) == 0 {
			leafSigner.Destroy()
			return time.Time{}, "", fmt.Errorf("k8s: sign trstctl Certificate %s: empty certificate chain", name)
		}
		leaf, err := certinfo.Inspect(chainPEM)
		if err != nil {
			leafSigner.Destroy()
			return time.Time{}, "", fmt.Errorf("k8s: read issued trstctl Certificate %s: %w", name, err)
		}
		issuedPending = c.pending.put(pkey, &nativePendingIssue{key: leafSigner, chain: chainPEM, fingerprint: leaf.SHA256Fingerprint, notBefore: leaf.NotBefore, notAfter: leaf.NotAfter}, time.Now())
	}
	keyDER, err := issuedPending.key.PKCS8()
	if err != nil {
		c.pending.drop(pkey)
		return time.Time{}, "", fmt.Errorf("k8s: export generated key for trstctl Certificate %s: %w", name, err)
	}
	defer secret.Wipe(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer secret.Wipe(keyPEM)
	chainPEM := issuedPending.chain
	leaf := struct{ NotBefore, NotAfter time.Time }{issuedPending.notBefore, issuedPending.notAfter}

	// Renew two thirds of the way through the validity left at issuance. The
	// CA backdates NotBefore for clock skew, so measuring from NotBefore would
	// make a short-lived certificate due the moment it is issued.
	issuedAt := time.Now()
	remaining := leaf.NotAfter.Sub(issuedAt)
	if remaining <= 0 {
		c.pending.drop(pkey)
		return time.Time{}, "", fmt.Errorf("k8s: trstctl Certificate %s was issued already expired (notAfter %s)", name, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if err := dest.Install(ctx, destination.Credential{CertPEM: chainPEM, KeyPEM: keyPEM}); err != nil {
		return time.Time{}, "", fmt.Errorf("k8s: install trstctl Certificate %s into Secret %s/%s: %w", name, namespace, secretName, err)
	}
	renewAt = issuedAt.Add(remaining * 2 / 3)
	if err := c.markNativeCertificateReady(ctx, namespace, obj, secretName, leaf.NotBefore, leaf.NotAfter, renewAt); err != nil {
		return renewAt, "", err
	}
	c.pending.drop(pkey)
	return renewAt, issuedPending.fingerprint, nil
}

// nativeSecretDestination is the Secret a Certificate writes, owned by that
// Certificate. A Certificate whose status already names the Secret may adopt
// an unmarked Secret it created before ownership was stamped.
func (c *IssuerController) nativeSecretDestination(namespace string, obj map[string]any, secretName string) *SecretDestination {
	meta, _ := obj["metadata"].(map[string]any)
	status, _ := obj["status"].(map[string]any)
	owner := namespace + "/" + objectName(obj) + "/" + stringField(meta, "uid")
	adopt := stringField(status, "secretName") == secretName
	return NewSecretDestination(c.client, namespace, secretName).WithOwner(owner, adopt)
}

func nativeCertificateTemplate(spec map[string]any) (crypto.CertificateRequestTemplate, error) {
	tmpl := crypto.CertificateRequestTemplate{
		CommonName:     nativeString(spec, "commonName"),
		DNSNames:       nativeStringList(spec["dnsNames"]),
		EmailAddresses: nativeStringList(spec["emailAddresses"]),
		URIs:           nativeStringList(spec["uris"]),
	}
	for _, raw := range nativeStringList(spec["ipAddresses"]) {
		ip := net.ParseIP(raw)
		if ip == nil {
			return crypto.CertificateRequestTemplate{}, fmt.Errorf("invalid ipAddresses entry %q", raw)
		}
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}
	if tmpl.CommonName == "" && len(tmpl.DNSNames) > 0 {
		tmpl.CommonName = tmpl.DNSNames[0]
	}
	if tmpl.CommonName == "" && len(tmpl.DNSNames) == 0 && len(tmpl.IPAddresses) == 0 && len(tmpl.EmailAddresses) == 0 && len(tmpl.URIs) == 0 {
		return crypto.CertificateRequestTemplate{}, fmt.Errorf("spec must include commonName or at least one SAN")
	}
	return tmpl, nil
}

func nativeKeyAlgorithm(spec map[string]any) (crypto.Algorithm, error) {
	raw := nativeString(spec, "keyAlgorithm")
	if raw == "" {
		if pk, _ := spec["privateKey"].(map[string]any); pk != nil {
			raw = nativeString(pk, "algorithm")
		}
	}
	if raw == "" {
		return crypto.ECDSAP256, nil
	}
	alg := crypto.Algorithm(raw)
	switch alg {
	case crypto.RSA2048, crypto.RSA3072, crypto.RSA4096, crypto.ECDSAP256, crypto.ECDSAP384, crypto.ECDSAP521:
		return alg, nil
	default:
		return "", fmt.Errorf("unsupported key algorithm %q", raw)
	}
}

func (c *IssuerController) markNativeCertificateReady(ctx context.Context, namespace string, obj map[string]any, secretName string, notBefore, notAfter, renewAt time.Time) error {
	name := objectName(obj)
	status, _ := obj["status"].(map[string]any)
	if status == nil {
		status = map[string]any{}
	}
	spec, _ := obj["spec"].(map[string]any)
	status["secretName"] = secretName
	status["notBefore"] = notBefore.UTC().Format(time.RFC3339)
	status["notAfter"] = notAfter.UTC().Format(time.RFC3339)
	status["renewalTime"] = renewAt.UTC().Format(time.RFC3339)
	status["specHash"] = nativeSpecHash(spec)
	status["conditions"] = upsertNativeCertificateReady(status["conditions"], secretName)
	obj["status"] = status

	_, err := c.writeStatus(ctx, "trstctl Certificate "+namespace+"/"+name, nativeCertificateCollectionPath(namespace)+"/"+name, obj)
	return err
}

func upsertNativeCertificateReady(existing any, secretName string) []any {
	ready := map[string]any{
		"type":    "Ready",
		"status":  "True",
		"reason":  "Issued",
		"message": "trstctl Certificate issued into Secret " + secretName,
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

func nativeString(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func nativeStringList(v any) []string {
	switch values := v.(type) {
	case []string:
		out := make([]string, 0, len(values))
		for _, value := range values {
			if value = strings.TrimSpace(value); value != "" {
				out = append(out, value)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(values))
		for _, value := range values {
			if s, ok := value.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	default:
		return nil
	}
}
