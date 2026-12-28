// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
)

// B-4: code signing served the two mutations (sign with a managed key, sign
// keylessly) and nothing that answered afterward: which identities signed,
// and did the transparency-log entry actually land. Rekor publication rides
// the outbox, and the Rekor handler refuses to acknowledge an entry whose
// signed receipt does not verify — so a delivered transparency row IS a
// verified entry. This view reports that state rather than inventing a
// parallel flag that could disagree with the outbox.
//
// It reads no sealed command bytes: the plaintext identity assertion and the
// artifact digest never leave the signer boundary, and nothing here changes
// that.

// CodeSigningIdentity is one signing operation and its transparency state.
type CodeSigningIdentity struct {
	OperationID string `json:"operation_id"`
	// Mode is the signing identity kind: "managed" for a signer-held key,
	// "keyless" for an ephemeral Sigstore/Fulcio identity.
	Mode        string `json:"mode"`
	Status      string `json:"status"`
	RequestHash string `json:"request_hash"`
	// Transparency is "verified", "pending", "failed", "not_logged" (signed with
	// logging off) or "not-published".
	Transparency      string `json:"transparency"`
	TransparencyError string `json:"transparency_error,omitempty"`
	// TransparencyHint says in plain words what to do about the error, when the
	// error is one trstctl knows.
	TransparencyHint string `json:"transparency_hint,omitempty"`
	LastError        string `json:"last_error,omitempty"`
	// KeyID, ArtifactType and Algorithm describe the signature once the operation
	// completed.
	KeyID        string `json:"key_id,omitempty"`
	ArtifactType string `json:"artifact_type,omitempty"`
	Algorithm    string `json:"algorithm,omitempty"`
	// Digest is the hex digest that was signed.
	Digest string `json:"digest,omitempty"`
	// ArtifactName is what the caller called the artifact, and CertificateSerial the serial
	// number of the key's certificate when it signed.
	ArtifactName      string `json:"artifact_name,omitempty"`
	CertificateSerial string `json:"certificate_serial,omitempty"`
	// RequestedBy, ApprovedBy and ApprovedAt come from the approval the command
	// consumed; they are empty when it needed none.
	RequestedBy string     `json:"requested_by,omitempty"`
	ApprovedBy  []string   `json:"approved_by,omitempty"`
	ApprovedAt  *time.Time `json:"approved_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// TransparencyHint turns a stored transparency-log failure class into the
// words an operator needs. The classes hold no text from the log's answer.
func TransparencyHint(class string) string {
	switch class {
	case "rekor_address_private":
		return "The transparency log has a private address, so trstctl will not connect to it. Allow its address range with code_signing.rekor.allow_private_cidrs (TRSTCTL_CODE_SIGNING_REKOR_ALLOW_PRIVATE_CIDRS), restart trstctl, and trstctl will try again."
	case "rekor_connection_failed":
		return "trstctl could not connect to the transparency log. Check that the log is running and that its address in the code-signing settings is right. trstctl will try again."
	case "rekor_answer_refused":
		return "The transparency log refused the entry. Check the log's own output, and that it accepts hashed entries."
	case "rekor_receipt_not_matched":
		return "The transparency log answered with a receipt that does not match this signature or the pinned log key. Check that the pinned log public key is the key of this log."
	}
	return ""
}

// CodeSigningIdentityList is the served answer plus the counts a reviewer asks
// for first: how many signatures exist, and how many are publicly verifiable.
type CodeSigningIdentityList struct {
	// Enabled is false while code signing is off in the settings: nothing can be signed then.
	Enabled           bool                  `json:"enabled"`
	Items             []CodeSigningIdentity `json:"items"`
	Total             int                   `json:"total"`
	VerifiedCount     int                   `json:"verified_count"`
	NotPublishedCount int                   `json:"not_published_count"`
	FailedCount       int                   `json:"failed_count"`
}

// CodeSigningCounts counts every signing operation of a tenant. The list holds
// only the newest rows, so its own length is not a total.
type CodeSigningCounts struct {
	Total, Verified, NotPublished, Failed int
}

// CodeSigningCountsProvider is the server-side seam over the store count.
type CodeSigningCountsProvider func(ctx context.Context, tenantID, keyID string) (CodeSigningCounts, error)

// CodeSigningIdentityProvider is the server-side seam over the store join.
type CodeSigningIdentityProvider func(ctx context.Context, tenantID, keyID string) ([]CodeSigningIdentity, error)

// ownSigningRecord says whether the caller may read a signing record. A token bound to
// keys reads the signatures it asked for with them, and no others.
func ownSigningRecord(principal authz.Principal, item CodeSigningIdentity) bool {
	return principal.SigningKeys == nil || item.RequestedBy == principal.Subject && principal.MaySignWith(item.KeyID)
}

func (a *API) listCodeSigningIdentities(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.codeSigningIdentities == nil {
		a.writeJSON(w, http.StatusOK, CodeSigningIdentityList{Enabled: a.CodeSigningServed(), Items: []CodeSigningIdentity{}})
		return
	}
	keyID := strings.TrimSpace(r.URL.Query().Get("key_id"))
	items, err := a.codeSigningIdentities(r.Context(), tenantID, keyID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	list := CodeSigningIdentityList{Enabled: a.CodeSigningServed(), Items: []CodeSigningIdentity{}}
	// The route guard authenticated the caller; only a token bound to keys sees less.
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	for _, item := range items {
		if !ownSigningRecord(principal, item) {
			continue
		}
		item.TransparencyHint = TransparencyHint(item.TransparencyError)
		item.CreatedAt, item.UpdatedAt = item.CreatedAt.UTC(), item.UpdatedAt.UTC()
		list.Items = append(list.Items, item)
		switch item.Transparency {
		case "verified":
			list.VerifiedCount++
		case "not-published":
			list.NotPublishedCount++
		}
	}
	list.Total = len(list.Items)
	for _, item := range list.Items {
		if item.Status == "failed" || item.Transparency == "failed" {
			list.FailedCount++
		}
	}
	if a.codeSigningCounts != nil && principal.SigningKeys == nil {
		counts, err := a.codeSigningCounts(r.Context(), tenantID, keyID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		list.Total, list.VerifiedCount, list.NotPublishedCount, list.FailedCount = counts.Total, counts.Verified, counts.NotPublished, counts.Failed
	}
	a.writeJSON(w, http.StatusOK, list)
}
