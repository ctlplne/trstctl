// SPDX-License-Identifier: BUSL-1.1

package samlsp

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
)

func TestSAMLResponseRequiresOneAssertionBeforeKeyUse(t *testing.T) {
	sp, idp, cert := cr651EncryptedSP(t)
	request := cr651EncryptedRequest(t, idp, cert, xmlenc.AES256CBC,
		[]byte(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>`), nil)
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(request.PostForm.Get("SAMLResponse"))
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	encrypted := doc.Root().FindElement("./saml:EncryptedAssertion")
	if encrypted == nil {
		t.Fatal("fixture has no encrypted assertion")
	}
	doc.Root().AddChild(encrypted.Copy())
	raw, err = doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(raw)}}
	request, err = http.NewRequest(http.MethodPost, cr651ACS, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, err = sp.VerifyResponse(request, nil)
	if err == nil || !strings.Contains(err.Error(), "exactly one Assertion or EncryptedAssertion") {
		t.Fatalf("assertion count error = %v, want one-assertion requirement", err)
	}
}

func TestSAMLKeyTransportUsesAdvertisedAlgorithm(t *testing.T) {
	encrypted := etree.NewElement("EncryptedKey")
	encrypted.CreateElement("EncryptionMethod").CreateAttr("Algorithm", "http://www.w3.org/2001/04/xmlenc#rsa-1_5")
	_, err := xmlenc.Decrypt(nil, encrypted)
	var unsupported xmlenc.ErrAlgorithmNotImplemented
	if !errors.As(err, &unsupported) {
		t.Fatalf("key transport error = %v, want algorithm refusal", err)
	}
}
