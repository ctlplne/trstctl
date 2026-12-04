// SPDX-License-Identifier: BUSL-1.1

package samlsp

import (
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/crewjam/saml"

	"trstctl.com/trstctl/internal/crypto/samltest"
)

func TestAUD58RequiredRequestCorrelationDisablesIDPInitiatedAssertions(t *testing.T) {
	sp := aud58SAMLServiceProvider(t, true)
	if sp.sp.AllowIDPInitiated {
		t.Fatal("request-correlated Provider SAML unexpectedly allows IdP-initiated assertions")
	}
	if err := sp.sp.ValidateRequestID(saml.Response{}, []string{"request-1"}); err == nil {
		t.Fatal("empty InResponseTo passed the required request-ID check")
	}
	if err := sp.sp.ValidateRequestID(saml.Response{InResponseTo: "request-1"}, []string{"request-1"}); err != nil {
		t.Fatalf("matching InResponseTo failed: %v", err)
	}
}

func FuzzAUD58SAMLResponseParserNeverPanics(f *testing.F) {
	sp := aud58SAMLServiceProvider(f, true)
	f.Add([]byte(`<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="bad" InResponseTo="request-1"></Response>`))
	f.Add([]byte(`<!DOCTYPE x [<!ENTITY x SYSTEM "file:///etc/passwd">]><Response>&x;</Response>`))
	f.Fuzz(func(t *testing.T, rawXML []byte) {
		if len(rawXML) > 128<<10 {
			t.Skip()
		}
		form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(rawXML)}}
		req, err := http.NewRequest(http.MethodPost, "https://provider.example.test/provider/v1/auth/saml/acs", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_, _ = sp.VerifyResponse(req, []string{"request-1"})
	})
}

type samlTestingT interface {
	Helper()
	Fatalf(string, ...any)
}

func aud58SAMLServiceProvider(t samlTestingT, requireCorrelation bool) *ServiceProvider {
	t.Helper()
	key, cert, err := samltest.NewIdentityProviderMaterial("aud58-provider-idp")
	if err != nil {
		t.Fatalf("generate IdP material: %v", err)
	}
	metadataURL := mustAUD58URL(t, "https://idp.example.test/metadata")
	ssoURL := mustAUD58URL(t, "https://idp.example.test/sso")
	idp := saml.IdentityProvider{Certificate: cert, Key: key, MetadataURL: metadataURL, SSOURL: ssoURL}
	metadata, err := xml.Marshal(idp.Metadata())
	if err != nil {
		t.Fatalf("marshal IdP metadata: %v", err)
	}
	sp, err := NewServiceProvider(Config{
		EntityID:       "https://provider.example.test/provider/v1/auth/saml/metadata",
		MetadataURL:    "https://provider.example.test/provider/v1/auth/saml/metadata",
		ACSURL:         "https://provider.example.test/provider/v1/auth/saml/acs",
		IDPMetadataXML: string(metadata), RequireRequestCorrelation: requireCorrelation,
	})
	if err != nil {
		t.Fatalf("build SAML SP: %v", err)
	}
	return sp
}

func mustAUD58URL(t samlTestingT, raw string) url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse URL: %v", err)
	}
	return *u
}

// C0292: a response that answers an AuthnRequest is not accepted as unsolicited
// when this browser holds no request ID; a response with no InResponseTo
// (IdP-initiated) still is.
func TestC0292InResponseToNeedsARequestIDFromThisBrowser(t *testing.T) {
	if err := validateRequestIDWhenPresent(saml.Response{InResponseTo: "request-1"}, nil); err == nil {
		t.Fatal("an SP-initiated response with no request ID from this browser was accepted")
	}
	if err := validateRequestIDWhenPresent(saml.Response{}, nil); err != nil {
		t.Fatalf("an IdP-initiated response was refused: %v", err)
	}
	if err := validateRequestIDWhenPresent(saml.Response{InResponseTo: "request-1"}, []string{"request-1"}); err != nil {
		t.Fatalf("a matching request ID was refused: %v", err)
	}
}

// C0292: a response that names an AuthnRequest is never accepted as
// unsolicited. With no request ID from this browser (the POST dropped
// RelayState, so the request-ID cookie was never consulted) it is refused;
// only a response with no InResponseTo passes as IdP-initiated, and only when
// correlation is not required.
func TestC0292InResponseToWithoutThisBrowsersRequestIsRefused(t *testing.T) {
	open := aud58SAMLServiceProvider(t, false)
	if !open.sp.AllowIDPInitiated {
		t.Fatal("a tenant SP without required correlation refused IdP-initiated sign-in")
	}
	if err := open.sp.ValidateRequestID(saml.Response{InResponseTo: "id-sp-initiated"}, nil); err == nil {
		t.Fatal("a response to an SP-initiated request passed as unsolicited without this browser's request ID")
	}
	if err := open.sp.ValidateRequestID(saml.Response{InResponseTo: "id-sp-initiated"}, []string{"id-other"}); err == nil {
		t.Fatal("a response to another browser's request passed")
	}
	if err := open.sp.ValidateRequestID(saml.Response{}, nil); err != nil {
		t.Fatalf("an IdP-initiated response was refused without required correlation: %v", err)
	}
	strict := aud58SAMLServiceProvider(t, true)
	if err := strict.sp.ValidateRequestID(saml.Response{}, nil); err == nil {
		t.Fatal("an IdP-initiated response passed with correlation required")
	}
}
