// SPDX-License-Identifier: BUSL-1.1

package samlsp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
	"trstctl.com/trstctl/internal/crypto/samltest"
)

// c0132GCM produces real AES-128-GCM EncryptedData (nonce-prefixed ciphertext);
// the vendored GCM encrypter is a stub, so only decryption comes from it.
type c0132GCM struct{ xmlenc.BlockCipher }

func (g c0132GCM) Encrypt(key interface{}, plaintext, _ []byte) (*etree.Element, error) {
	block, err := aes.NewCipher(key.([]byte))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nonce, nonce, plaintext, nil)
	el := etree.NewElement("xenc:EncryptedData")
	el.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")
	el.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", "http://www.w3.org/2009/xmlenc11#aes128-gcm")
	cd := el.CreateElement("xenc:CipherData")
	cd.CreateElement("xenc:CipherValue").SetText(base64.StdEncoding.EncodeToString(sealed))
	return el, nil
}

// c0132Request builds an ACS POST whose Response carries one RSA-OAEP
// EncryptedAssertion using cipher. signResponse signs the Response; signInner
// signs the assertion before it is encrypted; garbageKey replaces the wrapped
// content key so any private-key use would fail with a key error.
func c0132Request(t *testing.T, idp sloIdP, cert *x509.Certificate, cipher xmlenc.BlockCipher, signResponse, signInner, garbageKey bool) *http.Request {
	t.Helper()
	now := time.Now()
	nameID := `<saml:NameID Format="` + cr651EmailFmt + `">alice@example.test</saml:NameID>`
	assertion := cr651Assertion(idp.entityID, cr651Subject(now, nameID), cr651Conditions(now), now)
	assertion = strings.Replace(assertion, "<saml:Assertion ", "<saml:Assertion "+cr651SAMLNS+" ", 1)
	plain := []byte(assertion)
	if signInner {
		signed, err := samltest.SignEnvelopedXML(idp.key, idp.cert, plain)
		if err != nil {
			t.Fatal(err)
		}
		plain = signed
	}
	transport := xmlenc.OAEP()
	transport.BlockCipher = cipher
	encrypted, err := transport.Encrypt(cert, plain, make([]byte, 12))
	if err != nil {
		t.Fatal(err)
	}
	if garbageKey {
		value := encrypted.FindElement(".//EncryptedKey/CipherData/CipherValue")
		if value == nil {
			t.Fatal("fixture has no wrapped key")
		}
		value.SetText(base64.StdEncoding.EncodeToString(make([]byte, 256)))
	}
	response := `<samlp:Response ` + cr651SAMLPNS + ` ` + cr651SAMLNS +
		` ID="id-c0132-response" Version="2.0" IssueInstant="` + cr651Time(now) +
		`" Destination="` + cr651ACS + `"><saml:Issuer>` + idp.entityID + `</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>` +
		`</samlp:Status><saml:EncryptedAssertion/></samlp:Response>`
	raw := []byte(response)
	raw = c0132Embed(t, raw, encrypted)
	if signResponse {
		raw, err = samltest.SignEnvelopedXML(idp.key, idp.cert, raw)
		if err != nil {
			t.Fatal(err)
		}
	}
	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(raw)}}
	r, err := http.NewRequest(http.MethodPost, cr651ACS, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func c0132Embed(t *testing.T, response []byte, encrypted *etree.Element) []byte {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(response); err != nil {
		t.Fatal(err)
	}
	holder := doc.Root().FindElement("./saml:EncryptedAssertion")
	holder.AddChild(encrypted)
	out, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestC0132UnsignedResponseWithCBCAssertionIsRefusedBeforeKeyUse(t *testing.T) {
	sp, idp, cert := cr651EncryptedSP(t)
	for _, cipher := range []xmlenc.BlockCipher{xmlenc.AES128CBC, xmlenc.AES192CBC, xmlenc.AES256CBC} {
		// The wrapped key is garbage: if the private key were used first the
		// error would be a key-transport failure, not the CBC refusal.
		r := c0132Request(t, idp, cert, cipher, false, true, true)
		_, panicValue, err := cr651Verify(sp, r)
		if panicValue != nil || err == nil {
			t.Fatalf("unsigned CBC response = err %v, panic %v; want refusal", err, panicValue)
		}
		if !strings.Contains(err.Error(), "CBC content encryption requires a verified Response signature") || strings.Contains(err.Error(), "decrypt key") {
			t.Fatalf("unsigned CBC response err = %v; want the CBC refusal before any key operation", err)
		}
	}
}

func TestC0132BadResponseSignatureIsRefusedBeforeDecryption(t *testing.T) {
	sp, idp, cert := cr651EncryptedSP(t)
	r := c0132Request(t, idp, cert, c0132GCM{xmlenc.AES128GCM}, true, false, true)
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(r.PostForm.Get("SAMLResponse"))
	// Tamper with the signed Response so its signature no longer verifies.
	tampered := strings.Replace(string(raw), `Version="2.0" IssueInstant`, `Version="2.0" Foo="x" IssueInstant`, 1)
	if tampered == string(raw) {
		t.Fatal("tamper did not apply")
	}
	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(tampered))}}
	r, err := http.NewRequest(http.MethodPost, cr651ACS, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, panicValue, err := cr651Verify(sp, r)
	if panicValue != nil || err == nil {
		t.Fatalf("bad-signature response = err %v, panic %v; want refusal", err, panicValue)
	}
	if strings.Contains(err.Error(), "decrypt") {
		t.Fatalf("bad-signature response reached decryption: %v", err)
	}
}

func TestC0132SignedResponseWithCBCAssertionStillWorks(t *testing.T) {
	sp, idp, cert := cr651EncryptedSP(t)
	for _, cipher := range []xmlenc.BlockCipher{xmlenc.AES128CBC, xmlenc.AES256CBC} {
		a, panicValue, err := cr651Verify(sp, c0132Request(t, idp, cert, cipher, true, false, false))
		if panicValue != nil || err != nil || a.Subject != "alice@example.test" {
			t.Fatalf("signed response + CBC = %+v, err %v, panic %v", a, err, panicValue)
		}
	}
}

func TestC0132UnsignedResponseWithGCMAndSignedInnerAssertionStillWorks(t *testing.T) {
	sp, idp, cert := cr651EncryptedSP(t)
	for _, cipher := range []xmlenc.BlockCipher{c0132GCM{xmlenc.AES128GCM}} {
		a, panicValue, err := cr651Verify(sp, c0132Request(t, idp, cert, cipher, false, true, false))
		if panicValue != nil || err != nil || a.Subject != "alice@example.test" {
			t.Fatalf("unsigned response + GCM + signed inner = %+v, err %v, panic %v", a, err, panicValue)
		}
	}
	// An unsigned inner assertion in an unsigned Response is still refused.
	if _, _, err := cr651Verify(sp, c0132Request(t, idp, cert, c0132GCM{xmlenc.AES128GCM}, false, false, false)); err == nil {
		t.Fatal("unsigned response + unsigned assertion was accepted")
	}
}
