// SPDX-License-Identifier: BUSL-1.1

package auth

import (
	"encoding/json"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secretjson"
)

// The ways a source of a sign-in can be asked again.
const (
	WayRefresh       = "refresh"
	WayUserinfo      = "userinfo"
	WayIntrospection = "introspection"
	WayDirectory     = "directory"
	WayNone          = "none"
)

// ProviderHold is what a sign-in keeps so that its source can be asked again. It
// holds secrets: it is stored only sealed, and wiped after use.
type ProviderHold struct {
	Way           string                 `json:"way"`
	Refresh       secretjson.Base64Bytes `json:"refresh_token,omitempty"`
	Access        secretjson.Base64Bytes `json:"access_token,omitempty"`
	AccessExpires time.Time              `json:"access_expires,omitzero"`
	// Subject is the person as the source names them, and as trstctl signed them in.
	Subject string `json:"subject"`
	// Account is how a directory finds the person, when it is not the subject.
	Account string `json:"account,omitempty"`
	// Organization is set when the tenant's own sign-in was used.
	Organization bool `json:"organization,omitempty"`
	// Provider is a digest of the issuer and client the tokens belong to.
	Provider string `json:"provider,omitempty"`
}

// Wipe clears the tokens.
func (h *ProviderHold) Wipe() {
	if h == nil {
		return
	}
	secret.Wipe(h.Refresh)
	secret.Wipe(h.Access)
}

// Marshal writes the hold for sealing. The caller wipes the result.
func (h *ProviderHold) Marshal() ([]byte, error) { return json.Marshal(h) } // #nosec G117 -- the hold is marshaled only to be sealed; the caller wipes the bytes (CWE-499)

// The outcomes of asking a source.
const (
	// AnswerYes: the person may still come in.
	AnswerYes = "yes"
	// AnswerNo: deleted, disabled, their session ended, or no group gives access.
	AnswerNo = "refused"
	// AnswerSilent: no answer that says anything about the person.
	AnswerSilent = "silent"
	// AnswerUnable: the source can no longer be asked about this session.
	AnswerUnable = "not_possible"
)

// ProviderAnswer is what a source said.
type ProviderAnswer struct {
	Outcome string
	// Detail says in a sentence why there is no yes. It never carries a token.
	Detail string
	// Claims are the fresh facts of a yes; Groups count when GroupsKnown.
	Claims      Claims
	GroupsKnown bool
	// Expires is when the source said the token stops, or zero.
	Expires time.Time
}
