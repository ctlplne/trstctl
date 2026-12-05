// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// TenantSignPolicy is what a tenant's approver agrees to have its CA sign. It
// lives in a file on the tenant's side. The control plane asks; this policy,
// read by a process the control plane cannot reach into, decides.
type TenantSignPolicy struct {
	// TenantID is the only tenant this approver answers for.
	TenantID string
	// KeyHandles, when not empty, are the only signer key handles approved.
	KeyHandles []string
	// Names are the names a leaf certificate may carry. The root pin is not
	// used here: the approver judges a certificate before it exists.
	AllowedDNSNames    []string
	AllowedIPRanges    []string
	AllowedURIPrefixes []string
	// MaxValidity is the longest life a certificate may be given.
	MaxValidity time.Duration
	// AllowCACertificates lets the CA sign another CA certificate. Off by
	// default: a new intermediate could sign anything the tenant's hosts trust.
	AllowCACertificates bool
	// AllowOCSPResponders lets the CA sign a certificate that can do nothing
	// but sign OCSP responses, which the control plane needs to answer
	// revocation queries.
	AllowOCSPResponders bool
	// AllowCRLs lets the CA sign revocation lists.
	AllowCRLs bool
}

// Validate reports a policy that could not be enforced as written.
func (p TenantSignPolicy) Validate() error {
	if p.TenantID == "" {
		return errors.New("crypto: the approval policy names no tenant")
	}
	if p.MaxValidity <= 0 {
		return errors.New("crypto: the approval policy needs a max_validity greater than zero")
	}
	names := DeliveredLeafPolicy{AllowedDNSNames: p.AllowedDNSNames, AllowedIPRanges: p.AllowedIPRanges, AllowedURIPrefixes: p.AllowedURIPrefixes}
	return names.validateNames()
}

// CheckTenantSignRequest decides whether the tenant's approver approves one
// signature. The intent must carry the content the digest was taken over; an
// approver that signed from the digest alone would approve whatever its caller
// chose to hash. The content must be a to-be-signed certificate or revocation
// list the policy allows.
func CheckTenantSignRequest(tenantID string, intent SignIntent, policy TenantSignPolicy, now time.Time) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	if tenantID != policy.TenantID {
		return errors.New("crypto: the request is for a tenant this approver does not answer for")
	}
	if len(policy.KeyHandles) != 0 {
		known := false
		for _, handle := range policy.KeyHandles {
			known = known || handle == intent.KeyHandle
		}
		if !known {
			return fmt.Errorf("crypto: key handle %q is not in the approval policy", intent.KeyHandle)
		}
	}
	if len(intent.Message) == 0 {
		return errors.New("crypto: the request does not show the content to be signed")
	}
	digest, err := Digest(intent.Hash, intent.Message)
	if err != nil || !bytes.Equal(digest, intent.Digest) {
		return errors.New("crypto: the content shown is not what the digest covers")
	}
	cert, certErr := parseToBeSignedCertificate(intent.Message)
	if certErr != nil {
		if isToBeSignedRevocationList(intent.Message) {
			if !policy.AllowCRLs {
				return errors.New("crypto: the approval policy does not allow signing revocation lists")
			}
			return nil
		}
		return fmt.Errorf("crypto: the content to be signed is not a certificate or a revocation list: %w", certErr)
	}
	if cert.NotAfter.Before(cert.NotBefore) || cert.NotAfter.Sub(cert.NotBefore) > policy.MaxValidity {
		return fmt.Errorf("crypto: the requested certificate would be valid for %s, longer than the policy's %s",
			cert.NotAfter.Sub(cert.NotBefore), policy.MaxValidity)
	}
	// A certificate dated to start well in the past or the future is a way
	// around the validity bound and around revocation by expiry.
	if cert.NotBefore.After(now.Add(time.Hour)) || cert.NotBefore.Before(now.Add(-24*time.Hour)) {
		return errors.New("crypto: the requested certificate does not start now")
	}
	if cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign != 0 {
		if !policy.AllowCACertificates {
			return errors.New("crypto: the approval policy does not allow signing a CA certificate")
		}
		return nil
	}
	if onlyOCSPSigning(cert) {
		if !policy.AllowOCSPResponders {
			return errors.New("crypto: the approval policy does not allow signing an OCSP responder certificate")
		}
		return nil
	}
	return checkLeafNames(cert, DeliveredLeafPolicy{
		AllowedDNSNames: policy.AllowedDNSNames, AllowedIPRanges: policy.AllowedIPRanges, AllowedURIPrefixes: policy.AllowedURIPrefixes,
	}, "requested")
}

// onlyOCSPSigning reports a certificate that names no host and can only sign
// OCSP responses.
func onlyOCSPSigning(cert *x509.Certificate) bool {
	return len(cert.ExtKeyUsage) == 1 && cert.ExtKeyUsage[0] == x509.ExtKeyUsageOCSPSigning && len(cert.UnknownExtKeyUsage) == 0 &&
		len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.URIs)+len(cert.EmailAddresses) == 0
}

// toBeSignedParts reads the first fields of a to-be-signed certificate or
// revocation list far enough to find its signature algorithm, and reports
// whether the fourth field is a time (a revocation list) or not.
func toBeSignedParts(tbs []byte) (algorithm asn1.RawValue, fourthIsTime bool, err error) {
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(tbs, &outer)
	if err != nil || len(rest) != 0 || outer.Class != asn1.ClassUniversal || outer.Tag != asn1.TagSequence {
		return algorithm, false, errors.New("crypto: the content is not one ASN.1 sequence")
	}
	var fields []asn1.RawValue
	for body := outer.Bytes; len(body) != 0 && len(fields) < 5; {
		var field asn1.RawValue
		if body, err = asn1.Unmarshal(body, &field); err != nil {
			return algorithm, false, errors.New("crypto: the content holds a malformed field")
		}
		fields = append(fields, field)
	}
	// Both forms may begin with a version: [0] in a certificate, a bare
	// INTEGER in a revocation list. A certificate then has its serial number.
	index := 0
	if len(fields) > 0 && fields[0].Class == asn1.ClassContextSpecific {
		index = 1
	}
	if len(fields) > index && fields[index].Class == asn1.ClassUniversal && fields[index].Tag == asn1.TagInteger {
		index++
	}
	if len(fields) <= index || fields[index].Class != asn1.ClassUniversal || fields[index].Tag != asn1.TagSequence {
		return algorithm, false, errors.New("crypto: the content names no signature algorithm")
	}
	algorithm = fields[index]
	if len(fields) > index+2 {
		tag := fields[index+2]
		fourthIsTime = tag.Class == asn1.ClassUniversal && (tag.Tag == asn1.TagUTCTime || tag.Tag == asn1.TagGeneralizedTime)
	}
	return algorithm, fourthIsTime, nil
}

// signedWrapper puts a to-be-signed body into the outer signed structure with
// an empty signature, so the standard parser can read it. Nothing verifies
// that signature: the body is being judged before it is signed.
func signedWrapper(tbs []byte, algorithm asn1.RawValue) ([]byte, error) {
	return asn1.Marshal(struct {
		Body      asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, asn1.RawValue{FullBytes: algorithm.FullBytes}, asn1.BitString{Bytes: []byte{0}, BitLength: 8}})
}

func parseToBeSignedCertificate(tbs []byte) (*x509.Certificate, error) {
	algorithm, isList, err := toBeSignedParts(tbs)
	if err != nil {
		return nil, err
	}
	if isList {
		return nil, errors.New("crypto: the content is a revocation list")
	}
	der, err := signedWrapper(tbs, algorithm)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func isToBeSignedRevocationList(tbs []byte) bool {
	algorithm, isList, err := toBeSignedParts(tbs)
	if err != nil || !isList {
		return false
	}
	der, err := signedWrapper(tbs, algorithm)
	if err != nil {
		return false
	}
	_, err = x509.ParseRevocationList(der)
	return err == nil
}

// tenantSignRequestWire is the request a control plane hands to a tenant's
// approver: the exact signing tuple and the content the digest covers.
type tenantSignRequestWire struct {
	TenantID   string `json:"tenant_id"`
	KeyHandle  string `json:"key_handle"`
	Purpose    int32  `json:"purpose"`
	Hash       string `json:"hash"`
	Padding    string `json:"padding"`
	DigestB64  string `json:"digest_b64"`
	MessageB64 string `json:"message_b64,omitempty"`
	// Principal and OperationID are the control plane's own account of who
	// asked and for which recorded operation. They are shown for the
	// approver's log; the approval does not depend on them.
	Principal   string `json:"principal,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
}

// TenantSignRequestMessageLimit bounds the content sent to an approver.
const TenantSignRequestMessageLimit = 4 << 20

// MarshalTenantSignRequest encodes the request for a tenant's approver.
func MarshalTenantSignRequest(tenantID string, intent SignIntent) ([]byte, error) {
	if len(intent.Message) > TenantSignRequestMessageLimit {
		return nil, errors.New("crypto: the content to be signed is too large to show a tenant approver")
	}
	return json.Marshal(tenantSignRequestWire{
		TenantID: tenantID, KeyHandle: intent.KeyHandle, Purpose: intent.Purpose,
		Hash: string(intent.Hash), Padding: string(intent.Padding),
		DigestB64:  base64.StdEncoding.EncodeToString(intent.Digest),
		MessageB64: base64.StdEncoding.EncodeToString(intent.Message),
		Principal:  intent.Approval.Principal, OperationID: intent.Approval.OperationID,
	})
}

// ParseTenantSignRequest decodes a request made by MarshalTenantSignRequest.
// The control plane wrote it, so every field is untrusted until
// CheckTenantSignRequest has judged it.
func ParseTenantSignRequest(request []byte) (tenantID string, intent SignIntent, err error) {
	if len(request) > 2*TenantSignRequestMessageLimit {
		return "", SignIntent{}, errors.New("crypto: the approval request is too large")
	}
	var wire tenantSignRequestWire
	decoder := json.NewDecoder(bytes.NewReader(request))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return "", SignIntent{}, fmt.Errorf("crypto: the approval request does not parse: %w", err)
	}
	digest, err := base64.StdEncoding.DecodeString(wire.DigestB64)
	if err != nil || len(digest) == 0 {
		return "", SignIntent{}, errors.New("crypto: the approval request carries no digest")
	}
	message, err := base64.StdEncoding.DecodeString(wire.MessageB64)
	if err != nil {
		return "", SignIntent{}, errors.New("crypto: the approval request's content is not base64")
	}
	return wire.TenantID, SignIntent{
		KeyHandle: wire.KeyHandle, Purpose: wire.Purpose, Hash: Hash(wire.Hash), Padding: RSAPadding(wire.Padding),
		Digest: digest, Message: message,
		Approval: SignApproval{TenantID: wire.TenantID, Principal: wire.Principal, OperationID: wire.OperationID},
	}, nil
}

// ApproveTenantSignRequest is the whole of a tenant approver's work for one
// request: parse it, hold it to the tenant's policy, and sign an approval
// that is good for lifetime. It returns the approval and the parsed intent,
// so the caller can log what it approved.
func ApproveTenantSignRequest(request []byte, policy TenantSignPolicy, approver DigestSigner, lifetime time.Duration, now time.Time) ([]byte, SignIntent, error) {
	tenantID, intent, err := ParseTenantSignRequest(request)
	if err != nil {
		return nil, SignIntent{}, err
	}
	if err := CheckTenantSignRequest(tenantID, intent, policy, now); err != nil {
		return nil, intent, err
	}
	if lifetime <= 0 || lifetime > TenantSignApprovalMaxLifetime {
		lifetime = time.Minute
	}
	approval, err := SignTenantSignApproval(approver, tenantID, intent, now.Add(lifetime))
	return approval, intent, err
}
