// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Signer signs a CSR (DER) and returns the issued certificate chain (PEM). The
// cert-manager bridge uses it to fulfill CertificateRequests; in production it is
// backed by the control plane's issuance, and in tests by the crypto boundary's
// CA.
type Signer interface {
	Sign(ctx context.Context, csrDER []byte, ttl time.Duration) (chainPEM []byte, err error)
}

// SignerFunc adapts a function to the Signer interface.
type SignerFunc func(ctx context.Context, csrDER []byte, ttl time.Duration) ([]byte, error)

// Sign calls f.
func (f SignerFunc) Sign(ctx context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
	return f(ctx, csrDER, ttl)
}

// Bridge is a cert-manager external issuer: it signs CertificateRequests that
// name trstctl as their issuer and writes the issued certificate back to each
// request's status.
type Bridge struct {
	client      *Client
	signer      Signer
	issuerName  string
	issuerGroup string
}

// NewBridge returns a bridge that fulfills CertificateRequests whose issuerRef
// names issuerName in issuerGroup, signing them with signer.
func NewBridge(client *Client, signer Signer, issuerName, issuerGroup string) *Bridge {
	return &Bridge{client: client, signer: signer, issuerName: issuerName, issuerGroup: issuerGroup}
}

func certificateRequestsPath(namespace string) string {
	return fmt.Sprintf("/apis/cert-manager.io/v1/namespaces/%s/certificaterequests", namespace)
}

// Reconcile signs every pending CertificateRequest in namespace that names our
// issuer and is not already finished, returning how many it signed.
func (b *Bridge) Reconcile(ctx context.Context, namespace string) (int, error) {
	st, body, err := b.client.request(ctx, http.MethodGet, certificateRequestsPath(namespace), nil)
	if err != nil {
		return 0, err
	}
	if st/100 != 2 {
		return 0, fmt.Errorf("k8s: list certificaterequests: status %d: %s", st, string(body))
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return 0, fmt.Errorf("k8s: decode certificaterequest list: %w", err)
	}

	// One request that can never be signed (an undecodable CSR, a refused
	// profile) must not starve the requests listed after it: keep going and
	// report every failure together (CWE-400).
	signed := 0
	var failures []error
	for _, cr := range list.Items {
		if !b.isOurs(cr) || isFinished(cr) || !isApproved(cr) {
			continue
		}
		if ctx.Err() != nil {
			failures = append(failures, ctx.Err())
			break
		}
		if err := b.fulfil(ctx, namespace, cr); err != nil {
			meta, _ := cr["metadata"].(map[string]any)
			name, _ := meta["name"].(string)
			if isPermanentFulfilError(err) {
				// Mark it terminal so later passes stop retrying it (C0198).
				if ferr := b.markFailed(ctx, namespace, cr, err); ferr != nil {
					err = errors.Join(err, ferr)
				}
			}
			failures = append(failures, fmt.Errorf("CertificateRequest %s/%s: %w", namespace, name, err))
			continue
		}
		signed++
	}
	return signed, errors.Join(failures...)
}

// permanentRequestError is a request defect no retry can fix.
type permanentRequestError struct{ err error }

func (e *permanentRequestError) Error() string { return e.err.Error() }
func (e *permanentRequestError) Unwrap() error { return e.err }

func isPermanentFulfilError(err error) bool {
	var p *permanentRequestError
	if errors.As(err, &p) {
		return true
	}
	var s *SignerStatusError
	return errors.As(err, &s) && s.Permanent()
}

// markFailed writes Ready=False, reason Failed and status.failureTime so the
// request is finished and later passes skip it.
func (b *Bridge) markFailed(ctx context.Context, namespace string, cr map[string]any, cause error) error {
	meta, _ := cr["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	now := time.Now().UTC().Format(time.RFC3339)
	status, _ := cr["status"].(map[string]any)
	if status == nil {
		status = map[string]any{}
	}
	failed := map[string]any{
		"type": "Ready", "status": "False", "reason": "Failed",
		"message": "trstctl cannot sign this request: " + cause.Error(), "lastTransitionTime": now,
	}
	conds, _ := status["conditions"].([]any)
	replaced := false
	for i, c := range conds {
		if m, ok := c.(map[string]any); ok && m["type"] == "Ready" {
			conds[i], replaced = failed, true
		}
	}
	if !replaced {
		conds = append(conds, failed)
	}
	status["conditions"] = conds
	status["failureTime"] = now
	cr["status"] = status
	st, rb, err := b.client.request(ctx, http.MethodPut, certificateRequestsPath(namespace)+"/"+name+"/status", cr)
	if err != nil {
		return err
	}
	if st/100 != 2 {
		return fmt.Errorf("k8s: mark CertificateRequest %s/%s failed: %d: %s", namespace, name, st, string(rb))
	}
	return nil
}

func (b *Bridge) isOurs(cr map[string]any) bool {
	spec, _ := cr["spec"].(map[string]any)
	ref, _ := spec["issuerRef"].(map[string]any)
	if ref == nil {
		return false
	}
	name, _ := ref["name"].(string)
	group, _ := ref["group"].(string)
	if b.issuerGroup != "" && group != b.issuerGroup {
		return false
	}
	return name == b.issuerName
}

// isFinished reports whether a request already carries a true Ready or Denied
// condition, so the bridge does not sign it twice.
func isFinished(cr map[string]any) bool {
	status, _ := cr["status"].(map[string]any)
	conds, _ := status["conditions"].([]any)
	for _, c := range conds {
		m, _ := c.(map[string]any)
		t, _ := m["type"].(string)
		s, _ := m["status"].(string)
		if (t == "Ready" || t == "Denied") && s == "True" {
			return true
		}
		// A request marked permanently failed (C0198) is terminal too.
		if t == "Ready" && s == "False" && m["reason"] == "Failed" {
			return true
		}
	}
	return false
}

// cert-manager's approval is a separate trust decision. A matching issuerRef
// is never enough authority to mint a certificate.
func isApproved(cr map[string]any) bool {
	status, _ := cr["status"].(map[string]any)
	conditions, _ := status["conditions"].([]any)
	for _, condition := range conditions {
		item, _ := condition.(map[string]any)
		if item["type"] == "Approved" && item["status"] == "True" {
			return true
		}
	}
	return false
}

func (b *Bridge) fulfil(ctx context.Context, namespace string, cr map[string]any) error {
	return b.fulfilWithCap(ctx, namespace, cr, 0)
}

func (b *Bridge) fulfilWithCap(ctx context.Context, namespace string, cr map[string]any, ttlCap time.Duration) error {
	_, err := b.fulfilWithCapResult(ctx, namespace, cr, ttlCap)
	return err
}

func (b *Bridge) fulfilWithCapResult(ctx context.Context, namespace string, cr map[string]any, ttlCap time.Duration) (map[string]any, error) {
	if !isApproved(cr) || isFinished(cr) {
		return nil, fmt.Errorf("k8s: CertificateRequest is not approved and pending")
	}
	spec, _ := cr["spec"].(map[string]any)
	reqB64, _ := spec["request"].(string)
	pemCSR, err := base64.StdEncoding.DecodeString(reqB64)
	if err != nil {
		return nil, &permanentRequestError{fmt.Errorf("k8s: decode CertificateRequest.spec.request: %w", err)}
	}
	block, _ := pem.Decode(pemCSR)
	if block == nil {
		return nil, &permanentRequestError{fmt.Errorf("k8s: CertificateRequest.spec.request is not a PEM CSR")}
	}
	ttl, named, err := certificateRequestTTL(spec)
	if err != nil {
		return nil, &permanentRequestError{err}
	}
	if ttlCap > 0 && ttl > ttlCap {
		ttl = ttlCap
	}
	signCtx := withCSRUsages(ctx, specUsages(spec))
	if !named {
		signCtx = withDefaultLifetime(signCtx, ttlCap)
	}
	chainPEM, err := b.signer.Sign(signCtx, block.Bytes, ttl)
	if err != nil {
		return nil, fmt.Errorf("k8s: sign CertificateRequest: %w", err)
	}
	if len(bytes.TrimSpace(chainPEM)) == 0 {
		return nil, fmt.Errorf("k8s: sign CertificateRequest: empty certificate chain")
	}

	meta, _ := cr["metadata"].(map[string]any)
	name, _ := meta["name"].(string)

	// Merge into the existing status: set the issued certificate and upsert the
	// Ready condition, preserving any other conditions (for example the
	// Approved condition cert-manager requires before issuance). Replacing the
	// status wholesale would drop those and the API server would reject it.
	status, _ := cr["status"].(map[string]any)
	if status == nil {
		status = map[string]any{}
	}
	// status.certificate is a Kubernetes []byte field, so it must be
	// base64-encoded in JSON (as spec.request is); the raw PEM is rejected.
	status["certificate"] = base64.StdEncoding.EncodeToString(chainPEM)
	// cert-manager writes status.ca into the Secret as ca.crt.
	if top := topCertificatePEM(chainPEM); len(top) > 0 {
		status["ca"] = base64.StdEncoding.EncodeToString(top)
	}
	status["conditions"] = upsertReady(status["conditions"])
	cr["status"] = status

	st, rb, err := b.client.request(ctx, http.MethodPut, certificateRequestsPath(namespace)+"/"+name+"/status", cr)
	if err != nil {
		return nil, err
	}
	if st/100 != 2 {
		return nil, fmt.Errorf("k8s: update CertificateRequest %s/%s status: %d: %s", namespace, name, st, string(rb))
	}
	var updated map[string]any
	if err := json.Unmarshal(rb, &updated); err != nil || updated == nil {
		return nil, fmt.Errorf("k8s: decode updated CertificateRequest %s/%s: %v", namespace, name, err)
	}
	return updated, nil
}

// upsertReady returns the condition list with a true Ready condition, replacing
// an existing Ready condition in place and preserving every other condition.
func upsertReady(existing any) []any {
	ready := map[string]any{
		"type":    "Ready",
		"status":  "True",
		"reason":  "Issued",
		"message": "trstctl signed the request",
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

// topCertificatePEM returns the last certificate of a chain, the one that a relying party
// would hold as its trust anchor for it: the root, or the intermediate when the control plane
// returns the chain only as far as the authority that signed. A chain of one certificate has
// no authority in it, and nothing comes back.
func topCertificatePEM(chainPEM []byte) []byte {
	var last *pem.Block
	count := 0
	for rest := chainPEM; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			last = block
			count++
		}
	}
	if count < 2 {
		return nil
	}
	return pem.EncodeToMemory(last)
}
