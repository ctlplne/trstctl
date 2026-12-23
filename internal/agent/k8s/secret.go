// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"trstctl.com/trstctl/internal/agent/destination"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/kubetrust"
)

// SecretDestination installs a credential into a Kubernetes Secret of type
// kubernetes.io/tls (data keys tls.crt and tls.key), creating the Secret or
// updating it in place. It satisfies destination.Destination.
type SecretDestination struct {
	client    *Client
	namespace string
	name      string
	// owner, when set, stamps the Secret with the Certificate that wrote it and
	// refuses to write a Secret another owner (or no owner) holds (C0254).
	owner string
	adopt bool
}

// secretOwnerAnnotation names the trstctl Certificate (namespace/name/uid)
// that wrote a Secret.
const secretOwnerAnnotation = "trstctl.com/certificate-owner" // #nosec G101 -- an annotation name, not a credential (CWE-798)

// ErrSecretNotOwned reports a Secret the requesting Certificate does not own.
var ErrSecretNotOwned = errors.New("k8s: Secret is not owned by this Certificate (SecretNotOwned)")

// WithOwner makes the destination stamp and enforce ownership. adopt lets it
// take over an existing Secret that carries no owner marker, for a Certificate
// whose own status already names that Secret.
func (d *SecretDestination) WithOwner(owner string, adopt bool) *SecretDestination {
	d.owner, d.adopt = owner, adopt
	return d
}

// existingOwner is the owner annotation of the Secret a GET read.
func existingOwner(body []byte) string {
	var obj struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		return ""
	}
	return obj.Metadata.Annotations[secretOwnerAnnotation]
}

// checkOwnership refuses a Secret this destination's owner may not write.
func (d *SecretDestination) checkOwnership(body []byte) error {
	if d.owner == "" {
		return nil
	}
	switch existing := existingOwner(body); {
	case existing == d.owner:
		return nil
	case existing == "" && d.adopt:
		return nil
	default:
		return fmt.Errorf("%w: %s/%s", ErrSecretNotOwned, d.namespace, d.name)
	}
}

// Preflight proves the Secret can be written by this owner before any key is
// generated or any certificate is requested (C0253, C0254): an existing Secret
// must belong to the owner, a Secret the agent cannot read is refused, and a
// missing one needs create permission.
func (d *SecretDestination) Preflight(ctx context.Context) error {
	if err := d.validateCoordinates(); err != nil {
		return err
	}
	status, body, err := d.client.request(ctx, http.MethodGet, d.itemPath(), nil)
	if err != nil {
		return err
	}
	defer secret.Wipe(body)
	switch status {
	case http.StatusOK:
		return d.checkOwnership(body)
	case http.StatusForbidden, http.StatusUnauthorized:
		return permanent(secretAccessDenied("k8s: the agent may not read Secret %s/%s (status %d); grant it Secret rights in this namespace", d.namespace, d.name, status))
	case http.StatusNotFound:
		allowed, known := d.canCreate(ctx)
		if known && !allowed {
			return permanent(secretAccessDenied("k8s: the agent may not create Secrets in namespace %s", d.namespace))
		}
		return nil
	default:
		return fmt.Errorf("k8s: read Secret %s/%s: status %d", d.namespace, d.name, status)
	}
}

// canCreate asks the API server whether the agent may create Secrets in the
// namespace. known is false when the review itself could not be made.
func (d *SecretDestination) canCreate(ctx context.Context) (allowed, known bool) {
	review := map[string]any{
		"apiVersion": "authorization.k8s.io/v1",
		"kind":       "SelfSubjectAccessReview",
		"spec": map[string]any{"resourceAttributes": map[string]any{
			"namespace": d.namespace, "verb": "create", "resource": "secrets",
		}},
	}
	st, body, err := d.client.request(ctx, http.MethodPost, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", review)
	if err != nil || st/100 != 2 {
		return false, false
	}
	var out struct {
		Status struct {
			Allowed bool `json:"allowed"`
		} `json:"status"`
	}
	if json.Unmarshal(body, &out) != nil {
		return false, false
	}
	return out.Status.Allowed, true
}

var _ destination.Destination = (*SecretDestination)(nil)

// NewSecretDestination returns a destination writing to the Secret name in
// namespace.
func NewSecretDestination(client *Client, namespace, name string) *SecretDestination {
	return &SecretDestination{client: client, namespace: namespace, name: name}
}

func secretCollectionPath(namespace string) string {
	return fmt.Sprintf("/api/v1/namespaces/%s/secrets", url.PathEscape(namespace))
}

func (d *SecretDestination) collectionPath() string {
	return secretCollectionPath(d.namespace)
}

func (d *SecretDestination) itemPath() string {
	return d.collectionPath() + "/" + url.PathEscape(d.name)
}

// SecretReadback is what the cluster holds after a write: the Secret's
// identity and the certificate in its tls.crt. It carries no key bytes.
type SecretReadback struct {
	Namespace       string
	Name            string
	UID             string
	ResourceVersion string
	CertPEM         []byte
}

// Install writes the credential into the Secret. It is idempotent: if the
// Secret exists its certificate and key are patched in place (conditional on
// the resourceVersion read with it, and keeping everything else other
// controllers set on it), otherwise it is created.
func (d *SecretDestination) Install(ctx context.Context, cred destination.Credential) error {
	return d.write(ctx, cred)
}

// InstallAndRead writes the credential as Install does and then reads the
// Secret back, so the caller can compare what the cluster stores with what it
// wrote instead of trusting that an accepted write took effect.
func (d *SecretDestination) InstallAndRead(ctx context.Context, cred destination.Credential) (SecretReadback, error) {
	if err := d.write(ctx, cred); err != nil {
		return SecretReadback{}, err
	}
	status, body, err := d.client.request(ctx, http.MethodGet, d.itemPath(), nil)
	if err != nil {
		return SecretReadback{}, err
	}
	defer secret.Wipe(body)
	if status != http.StatusOK {
		return SecretReadback{}, fmt.Errorf("k8s: read back secret %s/%s: status %d", d.namespace, d.name, status)
	}
	var obj struct {
		Metadata struct {
			UID             string `json:"uid"`
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		return SecretReadback{}, fmt.Errorf("k8s: decode secret %s/%s: %w", d.namespace, d.name, err)
	}
	certPEM, err := base64.StdEncoding.DecodeString(obj.Data["tls.crt"])
	if err != nil {
		return SecretReadback{}, fmt.Errorf("k8s: secret %s/%s tls.crt is not base64", d.namespace, d.name)
	}
	return SecretReadback{Namespace: d.namespace, Name: d.name, UID: obj.Metadata.UID,
		ResourceVersion: obj.Metadata.ResourceVersion, CertPEM: certPEM}, nil
}

func (d *SecretDestination) write(ctx context.Context, cred destination.Credential) error {
	if err := d.validateCoordinates(); err != nil {
		return err
	}
	if len(cred.CertPEM) == 0 {
		return errors.New("k8s: nothing to install (empty certificate)")
	}
	data := map[string]string{"tls.crt": base64.StdEncoding.EncodeToString(cred.CertPEM)}
	if cred.HasKey() {
		data["tls.key"] = base64.StdEncoding.EncodeToString(cred.KeyPEM)
	}

	status, body, err := d.client.request(ctx, http.MethodGet, d.itemPath(), nil)
	if err != nil {
		return err
	}
	defer secret.Wipe(body)
	if status == http.StatusOK {
		if err := d.checkOwnership(body); err != nil {
			return permanent(err)
		}
		return d.patch(ctx, existingResourceVersion(body), data)
	}
	if status != http.StatusNotFound {
		return fmt.Errorf("k8s: read secret %s/%s before writing: status %d", d.namespace, d.name, status)
	}
	meta := map[string]any{"name": d.name, "namespace": d.namespace}
	if d.owner != "" {
		meta["annotations"] = map[string]any{secretOwnerAnnotation: d.owner}
	}
	st, rb, err := d.client.request(ctx, http.MethodPost, d.collectionPath(), secretObject(meta, data))
	if err != nil {
		return err
	}
	defer secret.Wipe(rb)
	if st == http.StatusConflict {
		return fmt.Errorf("k8s: Secret %s/%s appeared during creation; retry to read its owner and version", d.namespace, d.name)
	}
	if st/100 != 2 {
		return fmt.Errorf("k8s: create secret %s/%s: status %d", d.namespace, d.name, st)
	}
	return nil
}

// patch writes the certificate, and the key when the credential carries one,
// into the existing Secret with a JSON merge patch (K8S-O2). A Secret an
// Ingress or Gateway names is often owned and guarded by other controllers: a
// full-object replace dropped the ownerReferences that tie it to its owner's
// garbage collection, the finalizers that hold its deletion for a cleanup
// hook, and data keys such as ca.crt. The patch names only the type and the
// data keys it writes, so the API server keeps every other field as it holds
// it, and a credential without a key leaves the key the Secret already holds.
// The resourceVersion read with the Secret makes the patch conditional: a
// concurrent writer's change fails it with a conflict instead of being
// overwritten. The type is sent as written so a Secret of another type still
// refuses the write, as the replace did.
func (d *SecretDestination) patch(ctx context.Context, resourceVersion string, data map[string]string) error {
	obj := map[string]any{"type": "kubernetes.io/tls", "data": data}
	meta := map[string]any{}
	if resourceVersion != "" {
		meta["resourceVersion"] = resourceVersion
	}
	if d.owner != "" {
		meta["annotations"] = map[string]any{secretOwnerAnnotation: d.owner}
	}
	if len(meta) > 0 {
		obj["metadata"] = meta
	}
	st, rb, err := d.client.requestAs(ctx, http.MethodPatch, d.itemPath(), mergePatchContentType, obj)
	if err != nil {
		return err
	}
	defer secret.Wipe(rb)
	if st/100 != 2 {
		return fmt.Errorf("k8s: update secret %s/%s: status %d", d.namespace, d.name, st)
	}
	return nil
}

// Describe returns a short identifier for the destination.
func (d *SecretDestination) Describe() string {
	return fmt.Sprintf("k8s-secret(%s/%s)", d.namespace, d.name)
}

func secretObject(meta map[string]any, data map[string]string) map[string]any {
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"type":       "kubernetes.io/tls",
		"metadata":   meta,
		"data":       data,
	}
}

// existingResourceVersion is the resourceVersion of the Secret a GET read.
func existingResourceVersion(body []byte) string {
	var obj struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		return ""
	}
	return obj.Metadata.ResourceVersion
}

// Status reads the Secret without changing it and returns the API server's
// HTTP status: 200 when it exists, 404 when a write would create it.
func (d *SecretDestination) Status(ctx context.Context) (int, error) {
	if err := d.validateCoordinates(); err != nil {
		return 0, err
	}
	status, body, err := d.client.request(ctx, http.MethodGet, d.itemPath(), nil)
	secret.Wipe(body)
	return status, err
}

// Certificate reads the certificate that the Secret holds, with the API server's HTTP
// status. The private key beside it is neither decoded nor kept.
func (d *SecretDestination) Certificate(ctx context.Context) (status int, certPEM []byte, err error) {
	if err := d.validateCoordinates(); err != nil {
		return 0, nil, err
	}
	status, body, err := d.client.request(ctx, http.MethodGet, d.itemPath(), nil)
	defer secret.Wipe(body)
	if err != nil || status/100 != 2 {
		return status, nil, err
	}
	var object struct {
		Data struct {
			Certificate []byte `json:"tls.crt"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &object); err != nil {
		return status, nil, fmt.Errorf("k8s: read Secret %s/%s: not a Secret", d.namespace, d.name)
	}
	return status, object.Data.Certificate, nil
}

func (d *SecretDestination) validateCoordinates() error {
	if !kubetrust.ValidNamespace(d.namespace) || !kubetrust.ValidObjectName(d.name) {
		return fmt.Errorf("k8s: invalid Secret namespace or name %q/%q", d.namespace, d.name)
	}
	return nil
}

// ErrSecretAccessDenied marks a Secret the controller's RBAC does not let it
// read or create (C-05).
var ErrSecretAccessDenied = errors.New("k8s: the controller may not use this Secret")

type secretAccessError struct{ msg string }

func (e *secretAccessError) Error() string        { return e.msg }
func (e *secretAccessError) Is(target error) bool { return target == ErrSecretAccessDenied }

func secretAccessDenied(format string, args ...any) error {
	return &secretAccessError{msg: fmt.Sprintf(format, args...)}
}
