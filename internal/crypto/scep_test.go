// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	"trstctl.com/trstctl/internal/crypto/secret"
)

func TestSCEPRenewalCommonNameEncoding(t *testing.T) {
	// An independent client sends a UTF8String even when the built-in
	// issuer encodes the same ASCII name as a PrintableString.
	const name = "router.devices.example.test"
	cn := func(tag int, value string) pkix.AttributeTypeAndValue {
		return pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: asn1.RawValue{Tag: tag, Bytes: []byte(value)}}
	}
	encode := func(seq pkix.RDNSequence) []byte {
		t.Helper()
		b, err := asn1.Marshal(seq)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	signer := &x509.Certificate{Subject: pkix.Name{CommonName: name}, Raw: []byte("verified signer")}
	signer.RawSubject = encode(signer.Subject.ToRDNSequence())
	utf := cn(asn1.TagUTF8String, name)
	request := &SCEPRequest{MessageType: SCEPMessageRenewalReq, signerCert: signer}
	for _, tc := range []struct {
		label    string
		subject  pkix.RDNSequence
		extraDNS bool
		permit   bool
	}{
		{"same bytes", signer.Subject.ToRDNSequence(), false, true},
		{"different encoding", pkix.RDNSequence{{utf}}, false, true},
		{"other case", pkix.RDNSequence{{cn(asn1.TagUTF8String, "Router.devices.example.test")}}, false, false},
		{"other tag", pkix.RDNSequence{{cn(asn1.TagIA5String, name)}}, false, false},
		{"another attribute", pkix.RDNSequence{{utf}, {{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: "Tenant"}}}, false, false},
		{"duplicate CN", pkix.RDNSequence{{utf, utf}}, false, false},
		{"extra name", pkix.RDNSequence{{utf}}, true, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			info := CSRInfo{CommonName: name, identity: enrollmentIdentity{subject: encode(tc.subject)}}
			if tc.extraDNS {
				var err error
				info.identity.san, err = asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("other.devices.example.test")}})
				if err != nil {
					t.Fatal(err)
				}
			}
			got, err := request.RenewalSignerDER(func([]byte) (CSRInfo, error) { return info, nil })
			if tc.permit {
				if err != nil || !bytes.Equal(got, signer.Raw) {
					t.Fatalf("same name refused: %v", err)
				}
			} else if err == nil || got != nil {
				t.Fatal("unrelated identity admitted")
			}
		})
	}
}

func TestSCEPBoundsSignerSetBeforeVerification(t *testing.T) {
	signer, err := GenerateLockedKey(RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	certDER, err := SelfSignedCACert(signer, "SCEP request signer", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := newX509Signer(signer)
	if err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{2, 9} {
		sd, err := pkcs7.NewSignedData([]byte("request payload"))
		if err != nil {
			t.Fatal(err)
		}
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
		if count == 2 {
			for range count {
				if err := sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{}); err != nil {
					t.Fatal(err)
				}
			}
		} else {
			if err := sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{}); err != nil {
				t.Fatal(err)
			}
			for range count {
				sd.AddCertificate(cert)
			}
		}
		wire, err := sd.Finish()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseSCEPRequest(wire, nil, nil); err == nil || !strings.Contains(err.Error(), "bounded signer set") {
			t.Fatalf("signer set of size %d = %v, want bounded-set refusal", count, err)
		}
	}
}

// A device whose signing key is too short hears which key it is: the refusal comes before the
// signature is checked, so it needs no secret of the server.
func TestSCEPRequestSignedWithAShortKeyNamesTheKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- deliberately weak, to prove that it is refused by name
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "old device"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := pkcs7.NewSignedData([]byte("request payload"))
	if err != nil {
		t.Fatal(err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	wire, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseSCEPRequest(wire, nil, nil)
	if !errors.Is(err, ErrUnsupportedSubjectKey) || !strings.Contains(SubjectKeyRefusalDetail(err), "RSA-1024, below the 2048 bits") {
		t.Fatalf("refusal = %v, want one that names RSA-1024 and the smallest size", err)
	}
}

func TestSCEPVerifierFailureReturnsError(t *testing.T) {
	ra, err := GenerateLockedKey(RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ra.Destroy)
	raCert, err := SelfSignedCACert(ra, "SCEP RA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raKey, err := ra.PKCS8()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secret.Wipe(raKey) })
	client, err := GenerateLockedKey(RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Destroy)
	clientCert, err := SelfSignedCACert(client, "SCEP client", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := client.PKCS8()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secret.Wipe(clientKey) })
	csr, err := CreateCertificateRequest(CertificateRequestTemplate{CommonName: "device"}, client)
	if err != nil {
		t.Fatal(err)
	}
	request, err := BuildSCEPRequest(csr, clientCert, clientKey, raCert, "request-validation")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSCEPRequestWithVerifier(request, raCert, raKey, func([]byte) error {
		panic("fixture verifier failure")
	}); err == nil || !strings.Contains(err.Error(), "processing failed") {
		t.Fatalf("SCEP verifier failure = %v, want bounded parser error", err)
	}
}

func TestSCEPEnvelopesUseAES256CBC(t *testing.T) {
	caSigner, err := GenerateLockedKey(RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caSigner.Destroy)
	caCertDER, err := SelfSignedCACert(caSigner, "SCEP AES CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caKeyPKCS8, err := caSigner.PKCS8()
	if err != nil {
		t.Fatal(err)
	}

	clientSigner, err := GenerateLockedKey(RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(clientSigner.Destroy)
	clientCertDER, err := SelfSignedCACert(clientSigner, "SCEP AES client", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	clientKeyPKCS8, err := clientSigner.PKCS8()
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := CreateCertificateRequest(CertificateRequestTemplate{CommonName: "device-aes"}, clientSigner)
	if err != nil {
		t.Fatal(err)
	}

	requestDER, err := BuildSCEPRequest(csrDER, clientCertDER, clientKeyPKCS8, caCertDER, "txn-aes")
	if err != nil {
		t.Fatalf("BuildSCEPRequest: %v", err)
	}
	requestP7, err := safeParsePKCS7(requestDER)
	if err != nil {
		t.Fatalf("parse request SignedData: %v", err)
	}
	assertSCEPEnvelopeAlgorithm(t, "request", requestP7.Content, pkcs7.OIDEncryptionAlgorithmAES256CBC)

	req, err := ParseSCEPRequest(requestDER, caCertDER, caKeyPKCS8)
	if err != nil {
		t.Fatalf("ParseSCEPRequest: %v", err)
	}
	issuedCertDER, err := SignLeafFromCSR(caCertDER, caSigner, csrDER, time.Hour)
	if err != nil {
		t.Fatalf("SignLeafFromCSR: %v", err)
	}
	replyDER, err := BuildSCEPSuccess(issuedCertDER, caCertDER, caKeyPKCS8, req)
	if err != nil {
		t.Fatalf("BuildSCEPSuccess: %v", err)
	}
	replyP7, err := safeParsePKCS7(replyDER)
	if err != nil {
		t.Fatalf("parse reply SignedData: %v", err)
	}
	assertSCEPEnvelopeAlgorithm(t, "reply", replyP7.Content, pkcs7.OIDEncryptionAlgorithmAES256CBC)

	if _, err := ParseSCEPResponse(replyDER, clientCertDER, clientKeyPKCS8); err != nil {
		t.Fatalf("ParseSCEPResponse: %v", err)
	}
}

func assertSCEPEnvelopeAlgorithm(t *testing.T, name string, envelopeDER []byte, want asn1.ObjectIdentifier) {
	t.Helper()
	got := scepEnvelopeAlgorithmOID(t, envelopeDER)
	if !got.Equal(want) {
		t.Fatalf("%s envelope algorithm = %s, want %s", name, got.String(), want.String())
	}
}

func scepEnvelopeAlgorithmOID(t *testing.T, envelopeDER []byte) asn1.ObjectIdentifier {
	t.Helper()
	var content scepTestContentInfo
	rest, err := asn1.Unmarshal(envelopeDER, &content)
	if err != nil {
		t.Fatalf("parse envelope ContentInfo: %v", err)
	}
	if len(rest) != 0 {
		t.Fatalf("parse envelope ContentInfo: %d trailing bytes", len(rest))
	}
	if !content.ContentType.Equal(pkcs7.OIDEnvelopedData) {
		t.Fatalf("envelope content type = %s, want %s", content.ContentType.String(), pkcs7.OIDEnvelopedData.String())
	}

	var envelope scepTestEnvelopedData
	rest, err = asn1.Unmarshal(content.Content.Bytes, &envelope)
	if err != nil {
		t.Fatalf("parse EnvelopedData: %v", err)
	}
	if len(rest) != 0 {
		t.Fatalf("parse EnvelopedData: %d trailing bytes", len(rest))
	}
	return envelope.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm
}

type scepTestContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type scepTestEnvelopedData struct {
	Version              int
	RecipientInfos       asn1.RawValue
	EncryptedContentInfo scepTestEncryptedContentInfo
}

type scepTestEncryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           asn1.RawValue `asn1:"tag:0,optional"`
}
