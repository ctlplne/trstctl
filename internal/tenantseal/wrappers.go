// SPDX-License-Identifier: BUSL-1.1

package tenantseal

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/tenantwrap"
)

const (
	WrapperKindLocalFile = "local_file"
	// WrapperKindPKCS11 is a tenant domain KEK the isolated signer holds,
	// wrapped by an operator HSM key it reaches over PKCS#11 (A123). The
	// control plane persists only the wrapped form and never sees the KEK.
	WrapperKindPKCS11 = "pkcs11"
	// WrapperKindKMS names a wrapper key the isolated signer keeps wrapped by
	// a cloud KMS key through its KMS wrap adapter (OD-10, A200-L4). Like
	// pkcs11, the domain KEK never reaches this process.
	WrapperKindKMS = "kms"
)

var (
	// ErrWrapperNotConfigured means the persisted wrapper kind and ID did not
	// exactly match an operator-provisioned registry entry. The registry never
	// chooses a default or tries another wrapper.
	ErrWrapperNotConfigured = errors.New("tenantseal: wrapper is not configured")
	// ErrHeldKeyNotLicensed refuses a new tenant or deployment KEK under an
	// HSM or cloud KMS key without an active Enterprise license.
	ErrHeldKeyNotLicensed = errors.New("tenantseal: a new HSM or KMS key needs an Enterprise license")
	// ErrInvalidWrapperConfig means the operator registry itself is ambiguous or
	// incomplete. It is returned at construction, before any tenant access.
	ErrInvalidWrapperConfig = errors.New("tenantseal: invalid local wrapper configuration")
)

// WrapperRef is the complete, non-secret routing identity persisted beside a
// tenant's wrapped domain KEK. Both fields must match; neither is inferred from
// ciphertext or AAD.
type WrapperRef struct {
	Kind string
	ID   string
}

// TransientDomainKEK is a callback-scoped, destroyable tenant key-encryption
// key. LocalWrapperRegistry returns a *seal.LocalKEK in locked memory.
type TransientDomainKEK interface {
	seal.KeyWrapper
	Destroy()
}

// DomainKEKRegistry opens a transient tenant-domain KEK through one exact
// operator-configured wrapper. Implementations return key memory owned by the
// caller, which must Destroy it, or (for the pkcs11 and kms kinds) a handle
// whose wraps and unwraps run in the deployment's own isolated signer, the
// process issuance already signs through on the request path. A cloud KMS is
// reached only by the signer's KMS wrap adapter (kind kms, OD-10), bounded by
// the adapter's per-call deadline; the operator's cache time limit, off by
// default, bounds how often (owner decision on A200-L4). No other remote
// custody integration may use this request-path seam; it belongs in the
// bounded outbox workflow.
type DomainKEKRegistry interface {
	OpenDomainKEK(
		ctx context.Context,
		ref WrapperRef,
		wrapped, binding []byte,
	) (TransientDomainKEK, error)
}

// DomainKEKCreator creates a fresh tenant-domain KEK through one exact local
// wrapper reference. The returned key is callback-scoped secret material owned
// by the caller; wrapped contains only the authenticated persisted container.
type DomainKEKCreator interface {
	CreateDomainKEK(
		ctx context.Context,
		ref WrapperRef,
		binding []byte,
	) (TransientDomainKEK, []byte, error)
}

// WrapperTenants lists, per wrapper, the tenants allowed to place their key
// domain under it (C0302). A wrapper with no entry is open to every tenant, so
// an unconfigured deployment keeps its behavior. A wrapper with an entry is
// refused for any other tenant with the same error an unknown wrapper gets, so
// a caller cannot tell the two apart.
type WrapperTenants map[WrapperRef][]string

// Permits reports whether tenantID may use ref.
func (w WrapperTenants) Permits(tenantID string, ref WrapperRef) bool {
	allowed, restricted := w[ref]
	if !restricted {
		return true
	}
	for _, id := range allowed {
		if id == tenantID {
			return true
		}
	}
	return false
}

func (w WrapperTenants) clone() WrapperTenants {
	if w == nil {
		return nil
	}
	out := make(WrapperTenants, len(w))
	for ref, tenants := range w {
		out[ref] = append([]string{}, tenants...)
	}
	return out
}

// LocalWrapper names one existing operator-provisioned local wrapper file. Path
// is configuration metadata, never key material; tenant rows persist only ID.
type LocalWrapper struct {
	ID   string
	Path string
}

// LocalWrapperRegistry resolves only explicit local_file kind/ID pairs. It is
// immutable after construction and safe for concurrent reads.
type LocalWrapperRegistry struct {
	pathsByID map[string]string
}

func (r *LocalWrapperRegistry) ConfiguredWrapper(ref WrapperRef) bool {
	if r == nil || ref.Kind != WrapperKindLocalFile {
		return false
	}
	_, ok := r.pathsByID[ref.ID]
	return ok
}

// NewLocalWrapperRegistry builds an exact local wrapper registry. It does not
// read or create wrapper files; availability and custody checks happen inside
// tenantwrap when a fenced operation needs the key.
func NewLocalWrapperRegistry(wrappers []LocalWrapper) (*LocalWrapperRegistry, error) {
	paths := make(map[string]string, len(wrappers))
	for _, wrapper := range wrappers {
		if wrapper.ID == "" ||
			strings.TrimSpace(wrapper.ID) != wrapper.ID ||
			wrapper.Path == "" {
			return nil, ErrInvalidWrapperConfig
		}
		if _, exists := paths[wrapper.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate wrapper id", ErrInvalidWrapperConfig)
		}
		paths[wrapper.ID] = wrapper.Path
	}
	return &LocalWrapperRegistry{pathsByID: paths}, nil
}

// OpenDomainKEK requires an exact local_file kind and configured ID. It never
// falls back to the only entry, a deployment wrapper, or a trial-decrypt path.
func (r *LocalWrapperRegistry) OpenDomainKEK(
	ctx context.Context,
	ref WrapperRef,
	wrapped, binding []byte,
) (TransientDomainKEK, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil || ref.Kind != WrapperKindLocalFile {
		return nil, fmt.Errorf("%w: wrapper kind/id has no exact match", ErrWrapperNotConfigured)
	}
	path, ok := r.pathsByID[ref.ID]
	if !ok {
		return nil, fmt.Errorf("%w: wrapper kind/id has no exact match", ErrWrapperNotConfigured)
	}
	return tenantwrap.OpenDomainKEK(path, wrapped, binding)
}

// CreateDomainKEK creates a domain only through an exact configured
// local_file kind/ID pair. It never creates the operator wrapper file and never
// falls back to the deployment KEK.
func (r *LocalWrapperRegistry) CreateDomainKEK(
	ctx context.Context,
	ref WrapperRef,
	binding []byte,
) (TransientDomainKEK, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if r == nil || ref.Kind != WrapperKindLocalFile {
		return nil, nil, fmt.Errorf("%w: wrapper kind/id has no exact match", ErrWrapperNotConfigured)
	}
	path, ok := r.pathsByID[ref.ID]
	if !ok {
		return nil, nil, fmt.Errorf("%w: wrapper kind/id has no exact match", ErrWrapperNotConfigured)
	}
	key, wrapped, err := tenantwrap.CreateDomainKEK(path, binding)
	if err != nil {
		return nil, nil, err
	}
	return key, wrapped, nil
}
