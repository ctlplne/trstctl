// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

// This file reads the content behind a signature so an approval authority can
// decide on what is being signed. The kind of content comes from the bytes, never
// from the caller's description of them, and anything that does not read
// completely is an error: a field nobody can read is a field nobody approved.

// SignedKind names what a signature would be over.
type SignedKind string

const (
	SignedCertificate       SignedKind = "certificate"
	SignedCACertificate     SignedKind = "ca_certificate"
	SignedStatusResponder   SignedKind = "status_responder"
	SignedRevocationList    SignedKind = "revocation_list"
	SignedStatusAnswer      SignedKind = "status_answer"
	SignedSSHCertificate    SignedKind = "ssh_certificate"
	SignedSSHRevocationList SignedKind = "ssh_revocation_list"
	SignedIdentityToken     SignedKind = "identity_token"
	SignedCodeSignature     SignedKind = "code_signature"
	SignedKeyDestruction    SignedKind = "key_destruction"
)

// The purpose values of the signer protocol that change how content is read.
// They are part of the signed tuple, and the signer holds a key to the purposes
// it was made for.
const (
	signPurposeCodeSign           int32 = 4
	signPurposeGatedDestroy       int32 = -12
	signPurposeKeyLifecycle       int32 = 0x4c43_0001
	managedKeySignHandlePrefix          = "managed-key-sign-v1:"
	managedKeyLifecycleHandlePart       = "managed-key\x00"
)

// SignContent is what an approval authority reads out of a signing request.
type SignContent struct {
	Kind SignedKind
	// Key is the signer handle, or "managed:<provider>/<key id>".
	Key string
	// Subject is how the thing calls itself, for people and logs.
	Subject string

	CommonNames []string
	// Organizations are the subject's organization and unit names, which some
	// systems read as group membership.
	Organizations []string
	// Attributes are the subject's other attributes by object identifier, such as
	// an email address or a user ID, which some systems take for a login. The
	// place names (country, state, city, street, postal code) are left out.
	Attributes []string
	DNSNames   []string
	IPs        []string
	URIs       []string
	Emails     []string
	// Usages are "server", "client", "email", "code_signing", "timestamping",
	// "ocsp_signing", "any", or the object identifier of another one.
	Usages []string
	// Extensions are the certificate extensions this reader gives no meaning to.
	Extensions []string
	// Lifetime is how long the signed thing is good for.
	Lifetime time.Duration

	// SSHType is "user" or "host"; Principals are the SSH certificate's names.
	SSHType    string
	Principals []string
	// TokenSubject and Audiences are an identity token's claims. Claims are the
	// names of its others, without the issuer, the token's ID and its times.
	TokenSubject string
	Audiences    []string
	Claims       []string

	// SelfSigned reports a certificate whose issuer is its subject.
	SelfSigned bool
	// Facts are what a person's approval is bound to: what the request says,
	// without serial numbers and clock readings that change on a second try.
	Facts []string
}

// ReadSignContent reads the content of one signing request. now is used to
// refuse content dated to start well in the past or the future.
func ReadSignContent(intent SignIntent, now time.Time) (SignContent, error) {
	content := SignContent{Key: intent.KeyHandle}
	managed, err := managedSignKey(intent.KeyHandle)
	if err != nil {
		return content, err
	}
	if managed != "" {
		content.Key = managed
	}
	// A code signature covers the hash of an artifact the signer never holds.
	if intent.Purpose == signPurposeCodeSign {
		content.Kind = SignedCodeSignature
		content.Subject = "artifact digest " + base64.StdEncoding.EncodeToString(intent.Digest)
		return content, nil
	}
	message, err := signedMessage(intent)
	if err != nil {
		return content, err
	}
	switch intent.Purpose {
	case signPurposeGatedDestroy:
		return readGatedDestruction(content, message)
	case signPurposeKeyLifecycle:
		return readKeyLifecycle(content, message)
	}
	switch {
	case bytes.HasPrefix(message, []byte(sshKRLMagic)):
		content.Kind, content.Subject = SignedSSHRevocationList, "SSH revocation list"
		return content, nil
	case isSSHCertificateBody(message):
		return readSSHCertificateBody(content, message, now)
	case len(message) > 0 && message[0] == 'e':
		return readIdentityToken(content, message, now)
	case len(message) > 0 && message[0] == 0x30:
		return readSignedASN1(content, message, now)
	}
	return content, errors.New("crypto: the content is not of a kind that can be read")
}

// signedMessage returns the content the digest was taken over.
func signedMessage(intent SignIntent) ([]byte, error) {
	if intent.Hash == HashNone {
		// A pure signature scheme signs the content itself.
		if len(intent.Digest) == 0 {
			return nil, errors.New("crypto: the request does not show the content to be signed")
		}
		return intent.Digest, nil
	}
	if len(intent.Message) == 0 {
		return nil, errors.New("crypto: the request does not show the content to be signed")
	}
	digest, err := Digest(intent.Hash, intent.Message)
	if err != nil || !bytes.Equal(digest, intent.Digest) {
		return nil, errors.New("crypto: the content shown is not what the digest covers")
	}
	return intent.Message, nil
}

func managedSignKey(handle string) (string, error) {
	encoded, ok := strings.CutPrefix(handle, managedKeySignHandlePrefix)
	if !ok {
		return "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	var metadata struct {
		Provider string `json:"provider"`
		KeyID    string `json:"key_id"`
	}
	if err != nil || json.Unmarshal(raw, &metadata) != nil || metadata.Provider == "" || metadata.KeyID == "" {
		return "", errors.New("crypto: the managed key's description does not read")
	}
	return "managed:" + metadata.Provider + "/" + metadata.KeyID, nil
}

func readGatedDestruction(content SignContent, message []byte) (SignContent, error) {
	var request struct {
		TenantID   string `json:"tenant_id"`
		Handle     string `json:"handle"`
		SubjectRef string `json:"subject_ref"`
	}
	if err := json.Unmarshal(message, &request); err != nil || request.Handle == "" || request.Handle != content.Key {
		return content, errors.New("crypto: the key destruction request does not read, or names another key")
	}
	content.Kind = SignedKeyDestruction
	content.Subject = "destroy the key of " + request.SubjectRef
	// The key is last, next to the question the person answers.
	content.Facts = shownFacts("destroy", "tenant "+request.TenantID, "subject "+request.SubjectRef, "key "+request.Handle)
	return content, nil
}

func readKeyLifecycle(content SignContent, message []byte) (SignContent, error) {
	parts := strings.Split(string(message), "\n")
	if len(parts) != 4 || parts[0] != "trstctl-key-lifecycle-v1" || parts[2] != content.Key {
		return content, errors.New("crypto: the key lifecycle request does not read, or names another key")
	}
	operation, handle := parts[1], parts[2]
	if rest, ok := strings.CutPrefix(handle, managedKeyLifecycleHandlePart); ok {
		if fields := strings.Split(rest, "\x00"); len(fields) == 3 {
			handle = "managed:" + fields[1] + "/" + fields[2]
			content.Key = handle
		}
	}
	content.Kind = SignedKeyDestruction
	content.Subject = operation + " key " + handle
	content.Facts = shownFacts(operation, "key "+handle)
	return content, nil
}

func isSSHCertificateBody(message []byte) bool {
	if len(message) < 4 {
		return false
	}
	length := binary.BigEndian.Uint32(message)
	if length > 128 || int(length) > len(message)-4 {
		return false
	}
	return strings.HasSuffix(string(message[4:4+length]), "-cert-v01@openssh.com")
}

func readSSHCertificateBody(content SignContent, message []byte, now time.Time) (SignContent, error) {
	// The body is a certificate without its signature; an empty one lets the
	// library parse it. Nothing verifies it: the body is judged before signing.
	signature := ssh.Marshal(&ssh.Signature{Format: "none", Blob: []byte{0}})
	body := appendSSHString(slices.Clone(message), signature)
	key, err := ssh.ParsePublicKey(body)
	certificate, ok := key.(*ssh.Certificate)
	if err != nil || !ok {
		return content, errors.New("crypto: the SSH certificate to be signed does not read")
	}
	switch certificate.CertType {
	case ssh.UserCert:
		content.SSHType = "user"
	case ssh.HostCert:
		content.SSHType = "host"
	default:
		return content, errors.New("crypto: the SSH certificate is neither for a user nor for a host")
	}
	after, before := certificate.ValidAfter, certificate.ValidBefore
	if before <= after || before-after > maxCountedSeconds || after > maxClock {
		return content, errors.New("crypto: the SSH certificate has no end of validity")
	}
	if err := startsNow(time.Unix(int64(after), 0), now); err != nil { // #nosec G115 -- below before, which is bounded above (CWE-190)
		return content, err
	}
	content.Kind = SignedSSHCertificate
	content.Subject = "SSH " + content.SSHType + " certificate " + certificate.KeyId
	content.Principals = slices.Clone(certificate.ValidPrincipals)
	content.Lifetime = time.Duration(before-after) * time.Second // #nosec G115 -- bounded validity window (CWE-190)
	return content, nil
}

// Lifetimes and clock readings beyond these are refused: longer ones do not fit
// a time.Duration, and what overflows would read as a short life.
const (
	maxCountedSeconds = 200 * 365 * 24 * 3600
	maxClock          = 1 << 36
)

var errUnreadableToken = errors.New("crypto: the token to be signed does not read")

// readIdentityToken reads the signing input of a JWT: header and claims.
func readIdentityToken(content SignContent, message []byte, now time.Time) (SignContent, error) {
	head, body, ok := strings.Cut(string(message), ".")
	if !ok || strings.Contains(body, ".") {
		return content, errUnreadableToken
	}
	header, err := exactMembers(head)
	if err != nil {
		return content, err
	}
	var algorithm string
	if json.Unmarshal(header["alg"], &algorithm) != nil || algorithm == "" {
		return content, errUnreadableToken
	}
	claims, err := exactMembers(body)
	if err != nil {
		return content, err
	}
	if json.Unmarshal(claims["sub"], &content.TokenSubject) != nil || content.TokenSubject == "" {
		return content, errors.New("crypto: the token to be signed names no subject")
	}
	if audience, found := claims["aud"]; found {
		var one string
		if json.Unmarshal(audience, &one) == nil {
			content.Audiences = []string{one}
		} else if json.Unmarshal(audience, &content.Audiences) != nil {
			return content, errUnreadableToken
		}
	}
	start := now
	for _, name := range []string{"nbf", "iat"} {
		if _, found := claims[name]; !found {
			continue
		}
		if start, err = tokenTime(claims[name]); err != nil {
			return content, errUnreadableToken
		}
		if err := startsNow(start, now); err != nil {
			return content, err
		}
	}
	end, err := tokenTime(claims["exp"])
	if err != nil || !end.After(start) {
		return content, errors.New("crypto: the token to be signed names no expiry, or one that cannot be used")
	}
	for name := range claims {
		if !slices.Contains([]string{"sub", "aud", "iss", "iat", "nbf", "exp", "jti"}, name) {
			content.Claims = append(content.Claims, name)
		}
	}
	slices.Sort(content.Claims)
	content.Kind = SignedIdentityToken
	content.Subject = "token for " + content.TokenSubject
	content.Lifetime = end.Sub(start)
	return content, nil
}

// exactMembers reads a base64url JSON object by the exact names of its members.
// encoding/json alone takes "SUB" for "sub" and the last of two equal names, so
// it could read another subject than whoever verifies the token.
func exactMembers(encoded string) (map[string]json.RawMessage, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errUnreadableToken
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return nil, errUnreadableToken
	}
	members := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return nil, errUnreadableToken
		}
		if _, found := members[name]; found {
			return nil, fmt.Errorf("crypto: the token to be signed holds %q twice", name)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, errUnreadableToken
		}
		members[name] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, errUnreadableToken
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errUnreadableToken
	}
	return members, nil
}

// tokenTime reads a claim that holds seconds since 1970.
func tokenTime(value json.RawMessage) (time.Time, error) {
	var number json.Number
	if err := json.Unmarshal(value, &number); err != nil {
		return time.Time{}, err
	}
	seconds, err := strconv.ParseInt(number.String(), 10, 64)
	if err != nil || seconds < 0 {
		return time.Time{}, errUnreadableToken
	}
	return time.Unix(min(seconds, maxClock), 0), nil
}

func startsNow(notBefore, now time.Time) error {
	if notBefore.After(now.Add(time.Hour)) || notBefore.Before(now.Add(-24*time.Hour)) {
		return errors.New("crypto: what is to be signed does not start now")
	}
	return nil
}

func readSignedASN1(content SignContent, message []byte, now time.Time) (SignContent, error) {
	if certificate, err := parseToBeSignedCertificate(message); err == nil {
		return readCertificateBody(content, certificate, now)
	}
	if isToBeSignedRevocationList(message) {
		return readRevocationListBody(content, message, now)
	}
	return readStatusAnswerBody(content, message, now)
}

func readRevocationListBody(content SignContent, message []byte, now time.Time) (SignContent, error) {
	algorithm, _, err := toBeSignedParts(message)
	if err != nil {
		return content, err
	}
	der, err := signedWrapper(message, algorithm)
	if err != nil {
		return content, err
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return content, errors.New("crypto: the revocation list does not read")
	}
	if err := startsNow(list.ThisUpdate, now); err != nil {
		return content, err
	}
	if list.NextUpdate.Before(list.ThisUpdate) {
		return content, errors.New("crypto: the revocation list ends before it starts")
	}
	content.Kind = SignedRevocationList
	content.Subject = fmt.Sprintf("revocation list of %s with %d entries", list.Issuer.String(), len(list.RevokedCertificateEntries))
	content.Lifetime = list.NextUpdate.Sub(list.ThisUpdate)
	return content, nil
}

// statusResponseData is the ResponseData of RFC 6960 section 4.2.1.
type statusResponseData struct {
	Version     int `asn1:"optional,default:0,explicit,tag:0"`
	ResponderID asn1.RawValue
	ProducedAt  time.Time `asn1:"generalized"`
	Responses   []struct {
		CertID     asn1.RawValue
		Status     asn1.RawValue
		ThisUpdate time.Time        `asn1:"generalized"`
		NextUpdate time.Time        `asn1:"generalized,explicit,tag:0,optional"`
		Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
	}
	Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

func readStatusAnswerBody(content SignContent, message []byte, now time.Time) (SignContent, error) {
	var data statusResponseData
	rest, err := asn1.Unmarshal(message, &data)
	if err != nil || len(rest) != 0 || len(data.Responses) == 0 || data.ResponderID.Class != asn1.ClassContextSpecific {
		return content, errors.New("crypto: the content is not a certificate, a revocation list or a status answer")
	}
	for _, response := range data.Responses {
		if err := startsNow(response.ThisUpdate, now); err != nil {
			return content, err
		}
		if response.NextUpdate.IsZero() {
			return content, errors.New("crypto: the status answer has no end of validity")
		}
		content.Lifetime = max(content.Lifetime, response.NextUpdate.Sub(response.ThisUpdate))
	}
	content.Kind = SignedStatusAnswer
	content.Subject = fmt.Sprintf("status answer for %d certificates", len(data.Responses))
	return content, nil
}

// readableExtensions are the certificate extensions whose meaning this reader
// covers, either as a field it judges or as one that widens nothing.
var readableExtensions = []string{
	"2.5.29.14",               // subject key identifier
	"2.5.29.15",               // key usage
	"2.5.29.17",               // subject alternative name, read name by name below
	"2.5.29.19",               // basic constraints
	"2.5.29.30",               // name constraints
	"2.5.29.31",               // CRL distribution points
	"2.5.29.32",               // certificate policies
	"2.5.29.35",               // authority key identifier
	"2.5.29.37",               // extended key usage
	"2.5.29.54",               // inhibit anyPolicy
	"2.5.29.36",               // policy constraints
	"1.3.6.1.5.5.7.1.1",       // authority information access
	"1.3.6.1.5.5.7.1.24",      // TLS feature
	"1.3.6.1.5.5.7.48.1.5",    // OCSP no check
	"1.3.6.1.4.1.11129.2.4.3", // certificate transparency precertificate poison
	"1.3.6.1.4.1.11129.2.4.2", // certificate transparency timestamps
}

var usageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny: "any", x509.ExtKeyUsageServerAuth: "server", x509.ExtKeyUsageClientAuth: "client",
	x509.ExtKeyUsageCodeSigning: "code_signing", x509.ExtKeyUsageEmailProtection: "email",
	x509.ExtKeyUsageTimeStamping: "timestamping", x509.ExtKeyUsageOCSPSigning: "ocsp_signing",
}

func certificateUsages(certificate *x509.Certificate) []string {
	var usages []string
	for _, usage := range certificate.ExtKeyUsage {
		name, ok := usageNames[usage]
		if !ok {
			name = fmt.Sprintf("usage-%d", usage)
		}
		usages = append(usages, name)
	}
	for _, oid := range certificate.UnknownExtKeyUsage {
		usages = append(usages, oid.String())
	}
	// A certificate that names no usage is good for every one.
	if len(usages) == 0 {
		usages = []string{"any"}
	}
	return usages
}

// checkAlternativeNames refuses a subject alternative name of a form that the
// standard parser drops, such as a user principal name: it names somebody and
// no rule about names would see it.
func checkAlternativeNames(value []byte) error {
	var names []asn1.RawValue
	if rest, err := asn1.Unmarshal(value, &names); err != nil || len(rest) != 0 {
		return errors.New("crypto: the subject alternative names do not read")
	}
	for _, name := range names {
		// rfc822Name [1], dNSName [2], uniformResourceIdentifier [6], iPAddress [7].
		if name.Class != asn1.ClassContextSpecific || !slices.Contains([]int{1, 2, 6, 7}, name.Tag) {
			return fmt.Errorf("crypto: the certificate carries a kind of alternative name (tag %d) that cannot be read", name.Tag)
		}
	}
	return nil
}

var oidCommonName = asn1.ObjectIdentifier{2, 5, 4, 3}

// judgedAttributes are the organization and unit names, which have a field of
// their own, and the place names, which name nobody.
var judgedAttributes = []string{"2.5.4.10", "2.5.4.11", "2.5.4.6", "2.5.4.7", "2.5.4.8", "2.5.4.9", "2.5.4.17"}

func notInHostName(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-_.*", r)
}

func readCertificateBody(content SignContent, certificate *x509.Certificate, now time.Time) (SignContent, error) {
	if certificate.NotAfter.Before(certificate.NotBefore) {
		return content, errors.New("crypto: the certificate ends before it starts")
	}
	if err := startsNow(certificate.NotBefore, now); err != nil {
		return content, err
	}
	for _, extension := range certificate.Extensions {
		if extension.Id.String() == "2.5.29.17" {
			if err := checkAlternativeNames(extension.Value); err != nil {
				return content, err
			}
		}
		if !slices.Contains(readableExtensions, extension.Id.String()) {
			content.Extensions = append(content.Extensions, extension.Id.String())
		}
	}
	for _, attribute := range certificate.Subject.Names {
		text := fmt.Sprint(attribute.Value)
		if strings.ContainsFunc(text, unicode.IsControl) {
			return content, errors.New("crypto: the certificate's subject holds a character that cannot be shown")
		}
		switch oid := attribute.Type.String(); {
		case attribute.Type.Equal(oidCommonName):
			content.CommonNames = append(content.CommonNames, text)
		case !slices.Contains(judgedAttributes, oid) && !slices.Contains(content.Attributes, oid):
			content.Attributes = append(content.Attributes, oid)
		}
	}
	for _, name := range certificate.DNSNames {
		if strings.ContainsFunc(name, notInHostName) {
			return content, fmt.Errorf("crypto: the DNS name %q holds a character that cannot stand in a host name", name)
		}
	}
	for _, name := range append(slices.Clone(certificate.EmailAddresses), uriStrings(certificate.URIs)...) {
		if strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return content, fmt.Errorf("crypto: the name %q holds a character that cannot be shown", name)
		}
	}
	content.Subject = certificate.Subject.String()
	content.Organizations = append(slices.Clone(certificate.Subject.Organization), certificate.Subject.OrganizationalUnit...)
	content.DNSNames = slices.Clone(certificate.DNSNames)
	content.Emails = slices.Clone(certificate.EmailAddresses)
	for _, ip := range certificate.IPAddresses {
		content.IPs = append(content.IPs, ip.String())
	}
	content.URIs = uriStrings(certificate.URIs)
	content.Usages = certificateUsages(certificate)
	content.Lifetime = certificate.NotAfter.Sub(certificate.NotBefore)
	content.SelfSigned = bytes.Equal(certificate.RawIssuer, certificate.RawSubject)

	switch {
	case certificate.IsCA || certificate.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0:
		content.Kind = SignedCACertificate
		content.Facts = shownFacts(authorityFacts(certificate, content)...)
	case onlyOCSPSigning(certificate):
		content.Kind = SignedStatusResponder
	default:
		content.Kind = SignedCertificate
	}
	return content, nil
}

// authorityFacts are what a person reads before approving a CA certificate.
func authorityFacts(certificate *x509.Certificate, content SignContent) []string {
	depth := "any number of CAs below"
	if certificate.MaxPathLen > 0 || certificate.MaxPathLenZero {
		depth = fmt.Sprintf("%d CAs below", max(certificate.MaxPathLen, 0))
	}
	// Whole hours: a second attempt differs by the seconds of backdating.
	facts := []string{
		"CA certificate for " + content.Subject,
		"signed with key " + content.Key,
		"public key SHA-256 " + SHA256Hex(certificate.RawSubjectPublicKeyInfo),
		"issued by " + certificate.Issuer.String(),
		"valid for " + content.Lifetime.Round(time.Hour).String(),
		depth,
		"usages " + strings.Join(content.Usages, " "),
	}
	constraints := [][]string{
		certificate.PermittedDNSDomains, certificate.ExcludedDNSDomains,
		certificate.PermittedEmailAddresses, certificate.ExcludedEmailAddresses,
		certificate.PermittedURIDomains, certificate.ExcludedURIDomains,
		ipRangeStrings(certificate.PermittedIPRanges), ipRangeStrings(certificate.ExcludedIPRanges),
	}
	labels := []string{"permitted DNS", "excluded DNS", "permitted email", "excluded email",
		"permitted URI", "excluded URI", "permitted IP", "excluded IP"}
	for i, values := range constraints {
		if len(values) != 0 {
			facts = append(facts, labels[i]+" "+strings.Join(values, " "))
		}
	}
	policies := make([]string, len(certificate.Policies))
	for i, policy := range certificate.Policies {
		policies[i] = policy.String()
	}
	for _, listed := range []struct {
		label  string
		values []string
	}{
		{"policies", policies},
		{"revocation lists at", certificate.CRLDistributionPoints},
		{"status answers at", certificate.OCSPServer},
		{"issuer certificate at", certificate.IssuingCertificateURL},
	} {
		if len(listed.values) != 0 {
			facts = append(facts, listed.label+" "+strings.Join(listed.values, " "))
		}
	}
	if names := append(append(append([]string{}, content.DNSNames...), content.URIs...), content.IPs...); len(names) != 0 {
		facts = append(facts, "names "+strings.Join(names, " "))
	}
	if len(content.Extensions) != 0 {
		facts = append(facts, "other extensions "+strings.Join(content.Extensions, " "))
	}
	if len(content.Attributes) != 0 {
		facts = append(facts, "other subject attributes "+strings.Join(content.Attributes, " "))
	}
	return facts
}

// shownFacts quotes a fact that would not read on a terminal as it is written.
// Much of it is text that the requester chose, and a person approves what they
// see: nothing in it may move the cursor, erase a line or reverse the reading
// order. A quoted fact starts with a quote mark, which no other one does.
func shownFacts(facts ...string) []string {
	for i, fact := range facts {
		if strings.ContainsFunc(fact, func(r rune) bool { return !unicode.IsPrint(r) }) {
			facts[i] = strconv.Quote(fact)
		}
	}
	return facts
}

func ipRangeStrings(ranges []*net.IPNet) []string {
	var out []string
	for _, r := range ranges {
		out = append(out, r.String())
	}
	return out
}
