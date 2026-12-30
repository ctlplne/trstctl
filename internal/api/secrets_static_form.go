// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"regexp"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/store"
)

// A static rotation replaces the secret's value with the credential the
// provider mints. For a database that is a complete connection string, so a
// secret that held a bare password changes shape at the first rotation and an
// application that read a password breaks. The preview and the first request
// compare the two forms and ask for the change to be accepted.

const (
	valueFormBare     = "bare_value"
	valueFormURL      = "connection_url"
	valueFormKeywords = "connection_keywords"
	valueFormMySQL    = "mysql_dsn"
	valueFormJSON     = "json"
)

var (
	valueFormURLPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*://`)
	// As in dbdsn.parseMySQL, only the last @ before the final slash
	// separates the password from the network. Match the whole suffix so
	// an @tcp( fragment inside a bare secret cannot imply a DSN.
	valueFormMySQLPattern   = regexp.MustCompile(`(?s)^[^\s:@/]+:.*@[a-z]+[46]?\([^@()\x00\r\n]*\)/[^/\x00]*$`)
	valueFormKeywordPattern = regexp.MustCompile(`(^|\s)(host|hostaddr|dbname|user|password)=`)
)

// classifyStaticValueForm names the shape of a stored value without keeping or
// returning any of it.
func classifyStaticValueForm(v []byte) string {
	t := bytes.TrimSpace(v)
	switch {
	case len(t) > 0 && t[0] == '{':
		return valueFormJSON
	case valueFormURLPattern.Match(t):
		return valueFormURL
	case valueFormMySQLPattern.Match(t):
		return valueFormMySQL
	case valueFormKeywordPattern.Match(t):
		return valueFormKeywords
	}
	return valueFormBare
}

func staticValueFormDescription(form string) string {
	switch form {
	case valueFormURL:
		return "a complete connection URL (scheme://user:password@host/database), with the account name, the password and the address in one value"
	case valueFormMySQL:
		return "a complete connection string (user:password@tcp(host)/database), with the account name, the password and the address in one value"
	case valueFormKeywords:
		return "a complete connection string of key=value words (host, user, password and database in one value)"
	case valueFormJSON:
		return "a JSON document with the credential's fields"
	}
	return "a bare value (a password or token on its own)"
}

type staticValueFormCheck struct {
	Current string
	New     string
	Blocker string
}

// Changed reports whether the rotation changes the shape of the value.
func (c staticValueFormCheck) Changed() bool { return c.Blocker != "" }

const staticValueFormAcceptHint = "set accept_value_form_change to true in the request body to accept it"

// checkStaticValueForm compares the stored value's form with the form the
// provider writes. It returns an empty check when the provider's form is not
// known or the secret cannot be read, so other checks speak first.
func (a *API) checkStaticValueForm(ctx context.Context, tenantID string, provider dynsecret.Provider, key string) (staticValueFormCheck, error) {
	former, ok := provider.(dynsecret.StaticRotationValueFormer)
	if !ok {
		return staticValueFormCheck{}, nil
	}
	want := former.StaticRotationValueForm(key)
	if want == "" {
		return staticValueFormCheck{}, nil
	}
	current, err := a.secrets.be.Store.GetSecret(ctx, tenantID, key)
	if errors.Is(err, store.ErrSecretNotFound) {
		return staticValueFormCheck{}, nil
	}
	if err != nil {
		return staticValueFormCheck{}, err
	}
	value, err := a.secrets.open(ctx, tenantID, current.Sealed, sealAAD(tenantID, key))
	if err != nil {
		return staticValueFormCheck{}, err
	}
	defer secret.Wipe(value)
	have := classifyStaticValueForm(value)
	out := staticValueFormCheck{Current: have, New: want}
	if have != want {
		out.Blocker = "the secret holds " + staticValueFormDescription(have) + ", and this rotation writes " +
			staticValueFormDescription(want) + "; an application that reads the current form fails after the first rotation; " +
			staticValueFormAcceptHint
	}
	return out, nil
}

// refuseStaticValueFormChange answers 409 when the form changes and the
// request did not accept it.
func (a *API) refuseStaticValueFormChange(ctx context.Context, tenantID string, req secretRotationRequest, accepted bool) error {
	if accepted {
		return nil
	}
	provider, _, err := a.staticRotationProvider(tenantID, req.Provider, req.Key)
	if err != nil {
		return nil
	}
	check, err := a.checkStaticValueForm(ctx, tenantID, provider, req.Key)
	if err != nil {
		return err
	}
	if check.Changed() {
		return &apiError{status: http.StatusConflict, detail: check.Blocker,
			ext: map[string]any{"code": "value_form_change", "current_value_form": check.Current, "new_value_form": check.New}}
	}
	return nil
}
