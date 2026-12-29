// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto/samlsp"
)

// SAMLVerifier turns a cryptographically verified SAML assertion into the same
// auth.Claims shape the OIDC verifier returns, so tenant mapping and session issuance
// stay one path.
type SAMLVerifier struct {
	Provider *samlsp.ServiceProvider

	SubjectAttribute string
	EmailAttribute   string
	TenantClaim      string
	GroupsClaim      string
}

// LoginRedirect starts an SP-initiated login and returns the IdP redirect plus
// the generated SAML request ID.
func (v SAMLVerifier) LoginRedirect(relayState string) (samlsp.Redirect, error) {
	if v.Provider == nil {
		return samlsp.Redirect{}, errors.New("auth: SAML provider is not configured")
	}
	return v.Provider.LoginRedirect(relayState)
}

// FreshLoginRedirect starts an SP-initiated login that asks the IdP to
// authenticate the person again (ForceAuthn), for a fresh sign-in (A277-O1).
func (v SAMLVerifier) FreshLoginRedirect(relayState string) (samlsp.Redirect, error) {
	if v.Provider == nil {
		return samlsp.Redirect{}, errors.New("auth: SAML provider is not configured")
	}
	return v.Provider.LoginRedirectFresh(relayState)
}

// MetadataXML returns this service provider's metadata document.
func (v SAMLVerifier) MetadataXML() ([]byte, error) {
	if v.Provider == nil {
		return nil, errors.New("auth: SAML provider is not configured")
	}
	return v.Provider.MetadataXML()
}

// Verify validates the ACS request's SAMLResponse and extracts login claims.
func (v SAMLVerifier) Verify(r *http.Request, possibleRequestIDs []string) (auth.Claims, error) {
	if v.Provider == nil {
		return auth.Claims{}, errors.New("auth: SAML provider is not configured")
	}
	assertion, err := v.Provider.VerifyResponse(r, possibleRequestIDs)
	if err != nil {
		return auth.Claims{}, err
	}
	subject := assertion.Subject
	if v.SubjectAttribute != "" {
		subject = firstAttribute(assertion.Attributes, v.SubjectAttribute)
	}
	if subject == "" {
		return auth.Claims{}, errors.New("auth: SAML assertion has no subject")
	}
	if auth.ReservedSubject(subject) || auth.ReservedSubject(assertion.Subject) {
		return auth.Claims{}, auth.ErrReservedSubject
	}
	email := firstAttribute(assertion.Attributes, v.EmailAttribute, "email", "mail", "urn:oid:0.9.2342.19200300.100.1.3")
	name := firstAttribute(assertion.Attributes, "displayName", "name", "urn:oid:2.16.840.1.113730.3.1.241")
	// A277-O1: the sign-in is as fresh as the IdP's authentication of the
	// person, which a reused IdP session does not renew.
	var authTime int64
	if !assertion.AuthnInstant.IsZero() {
		authTime = assertion.AuthnInstant.Unix()
	}
	return auth.Claims{
		AuthTime:         authTime,
		Subject:          subject,
		Email:            email,
		Name:             name,
		Issuer:           assertion.Issuer,
		Method:           "saml",
		Tenant:           firstAttribute(assertion.Attributes, v.TenantClaim),
		Groups:           attributeValues(assertion.Attributes, v.GroupsClaim),
		SAMLNameID:       assertion.Subject,
		SAMLSessionIndex: assertion.SessionIndex,
		SAMLAssertionID:  assertion.ID,
	}, nil
}

// LogoutRedirect starts SP-initiated single logout (A78).
func (v SAMLVerifier) LogoutRedirect(nameID, sessionIndex, relayState string) (string, string, error) {
	if v.Provider == nil {
		return "", "", errors.New("auth: SAML provider is not configured")
	}
	redirect, err := v.Provider.LogoutRedirect(nameID, sessionIndex, relayState)
	if err != nil {
		return "", "", err
	}
	return redirect.URL, redirect.RequestID, nil
}

// VerifyLogoutResponse checks the IdP's answer to the SP's LogoutRequest.
func (v SAMLVerifier) VerifyLogoutResponse(r *http.Request, requestID string) error {
	if v.Provider == nil {
		return errors.New("auth: SAML provider is not configured")
	}
	return v.Provider.VerifyLogoutResponse(r, requestID)
}

// VerifyLogoutRequest validates an IdP-initiated LogoutRequest.
func (v SAMLVerifier) VerifyLogoutRequest(r *http.Request) (auth.SAMLLogoutRequest, error) {
	if v.Provider == nil {
		return auth.SAMLLogoutRequest{}, errors.New("auth: SAML provider is not configured")
	}
	req, err := v.Provider.VerifyLogoutRequest(r)
	if err != nil {
		return auth.SAMLLogoutRequest{}, err
	}
	return auth.SAMLLogoutRequest{ID: req.ID, Issuer: req.Issuer, NameID: req.NameID, SessionIndex: req.SessionIndex, IssueInstant: req.IssueInstant}, nil
}

// LogoutResponseRedirect answers an IdP-initiated LogoutRequest.
func (v SAMLVerifier) LogoutResponseRedirect(requestID, relayState string) (string, error) {
	if v.Provider == nil {
		return "", errors.New("auth: SAML provider is not configured")
	}
	return v.Provider.LogoutResponseRedirect(requestID, relayState)
}

func firstAttribute(attrs map[string][]string, names ...string) string {
	for _, name := range names {
		if name == "" {
			continue
		}
		values := attrs[name]
		if len(values) > 0 && values[0] != "" {
			return values[0]
		}
	}
	return ""
}

func attributeValues(attrs map[string][]string, name string) []string {
	if name == "" {
		return nil
	}
	values := attrs[name]
	if len(values) == 0 {
		return nil
	}
	return append([]string(nil), values...)
}
