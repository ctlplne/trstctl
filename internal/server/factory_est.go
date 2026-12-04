// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/est"
	"trstctl.com/trstctl/internal/store"
)

// First boot and renewal for factory-provisioned devices (P12). A device
// enrolls at /.well-known/est/factory/simpleenroll with a proof signed by its
// birth key, and renews at .../simplereenroll with one signed by its current
// operational key. The proof rides in the Authorization header, so it crosses
// the relay enrollment proxy unchanged where the device has no route: a TLS
// client certificate would not. It is a JWT whose kid is the SHA-256 of the
// certificate that signs it and whose claims name the device, the purpose and
// the SHA-256 of the exact CSR, within five minutes of now.

const (
	factoryPurposeFirstBoot = "trstctl-factory-first-boot"
	factoryPurposeRenewal   = "trstctl-factory-renewal"
	factoryProofWindow      = 5 * time.Minute
	factoryMaxCSRBody       = 64 << 10
)

// FactoryProofClaims is what a device signs.
type FactoryProofClaims struct {
	Subject   string `json:"sub"`
	Purpose   string `json:"purpose"`
	CSRSHA256 string `json:"csr_sha256"`
	IssuedAt  int64  `json:"iat"`
}

type factoryProofKey struct{}

// factoryProof is a verified proof on one factory EST request.
type factoryProof struct {
	birth     store.FactoryBirth
	batch     store.FactoryBatch
	renewal   bool
	csrSHA256 string
}

// factoryESTGate verifies the proof on a factory enrollment before the EST
// server sees it and hands the verified birth to its authenticator and
// enroller. Every other EST request passes through untouched.
func (s *Server) factoryESTGate(tenantID string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, factory := strings.CutPrefix(r.URL.Path, factoryESTPath+"/")
		if !factory || r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		if op != "simpleenroll" && op != "simplereenroll" {
			http.Error(w, "est: the factory profile serves first boot and renewal only", http.StatusNotFound)
			return
		}
		proof, status, err := s.verifyFactoryProof(r, tenantID, op == "simplereenroll")
		if err != nil {
			http.Error(w, "est: "+err.Error(), status)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), factoryProofKey{}, proof)))
	})
}

// factoryProofKeyID reads the kid from a compact JWT's header without trusting
// anything else in it; the signature is checked against the certificate the
// kid names.
func factoryProofKeyID(token string) string {
	header, _, ok := strings.Cut(token, ".")
	if !ok {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return ""
	}
	var h struct {
		Kid string `json:"kid"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(h.Kid))
}

func (s *Server) verifyFactoryProof(r *http.Request, tenantID string, renewal bool) (factoryProof, int, error) {
	ctx := r.Context()
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	kid := factoryProofKeyID(token)
	if !ok || kid == "" {
		return factoryProof{}, http.StatusUnauthorized, errors.New("a factory enrollment needs the device's signed proof")
	}
	birth, found, err := s.store.FactoryBirthByFingerprint(ctx, tenantID, kid, renewal)
	if err != nil {
		return factoryProof{}, http.StatusInternalServerError, errors.New("the device's birth record could not be read")
	}
	if !found {
		if renewal {
			return factoryProof{}, http.StatusUnauthorized, errors.New("the proof names no operational certificate of a factory device")
		}
		return factoryProof{}, http.StatusUnauthorized, errors.New("the proof names no birth certificate a station's journal reconciled")
	}
	signingCert := birth.CertificateDER
	purpose := factoryPurposeFirstBoot
	if renewal {
		signingCert, purpose = birth.OperationalDER, factoryPurposeRenewal
	}
	publicDER, err := crypto.PublicKeyDERFromCert(signingCert)
	if err != nil {
		return factoryProof{}, http.StatusUnauthorized, errors.New("the proof's certificate has no usable key")
	}
	jwk, err := crypto.PublicJWK(crypto.PublicKey{DER: publicDER}, kid)
	if err != nil {
		return factoryProof{}, http.StatusUnauthorized, errors.New("the proof's certificate has no usable key")
	}
	claimsJSON, err := crypto.VerifyJWT(token, crypto.JWKS{Keys: []crypto.JWK{jwk}})
	if err != nil {
		return factoryProof{}, http.StatusUnauthorized, errors.New("the proof is not signed by that certificate's key")
	}
	var claims FactoryProofClaims
	if json.Unmarshal(claimsJSON, &claims) != nil || claims.Purpose != purpose || !strings.EqualFold(claims.Subject, birth.DeviceName) {
		return factoryProof{}, http.StatusUnauthorized, errors.New("the proof is for another device or purpose")
	}
	if age := time.Since(time.Unix(claims.IssuedAt, 0)); age > factoryProofWindow || age < -factoryProofWindow {
		return factoryProof{}, http.StatusUnauthorized, errors.New("the proof is not from the last five minutes")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, factoryMaxCSRBody+1))
	if err != nil || len(raw) > factoryMaxCSRBody {
		return factoryProof{}, http.StatusRequestEntityTooLarge, errors.New("request body too large")
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	csrDER, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		return factoryProof{}, http.StatusBadRequest, errors.New("the body is not a base64 PKCS#10 request")
	}
	digest := crypto.SHA256Hex(csrDER)
	if !strings.EqualFold(digest, claims.CSRSHA256) {
		return factoryProof{}, http.StatusUnauthorized, errors.New("the proof is for another request")
	}
	csr, err := crypto.InspectCSR(csrDER)
	if err != nil || !strings.EqualFold(csr.CommonName, birth.DeviceName) || len(csr.IPAddresses) > 0 || len(csr.URIs) > 0 ||
		len(csr.EmailAddresses) > 0 || (len(csr.DNSNames) > 0 && (len(csr.DNSNames) != 1 || !strings.EqualFold(csr.DNSNames[0], birth.DeviceName))) {
		return factoryProof{}, http.StatusForbidden, errors.New("the request must name exactly the device its birth certificate names")
	}
	batch, err := s.store.GetFactoryBatch(ctx, tenantID, birth.BatchID)
	if err != nil {
		return factoryProof{}, http.StatusInternalServerError, errors.New("the device's batch could not be read")
	}
	now := time.Now()
	if !renewal {
		if status, err := s.factoryFirstBootAllowed(ctx, tenantID, birth, batch, digest, now); err != nil {
			return factoryProof{}, status, err
		}
	} else {
		if !birth.Enrolled {
			return factoryProof{}, http.StatusForbidden, errors.New("the device has not enrolled")
		}
		current, err := certinfo.Inspect(birth.OperationalDER)
		if err != nil || !current.NotAfter.After(now) {
			return factoryProof{}, http.StatusForbidden, errors.New("the operational certificate has expired")
		}
		if status, err := s.factoryOperationalCertificateAllowed(ctx, tenantID, birth, current); err != nil {
			return factoryProof{}, status, err
		}
	}
	return factoryProof{birth: birth, batch: batch, renewal: renewal, csrSHA256: digest}, 0, nil
}

// factoryOperationalCertificateAllowed binds renewal authority to the exact
// current certificate, its tenant's issuance record, and its revocation state.
// A valid signature from a compromised operational key is insufficient.
func (s *Server) factoryOperationalCertificateAllowed(ctx context.Context, tenantID string, birth store.FactoryBirth, current certinfo.Info) (int, error) {
	if birth.OperationalFingerprint == "" || birth.OperationalSerial == "" ||
		!strings.EqualFold(birth.OperationalFingerprint, current.SHA256Fingerprint) ||
		!strings.EqualFold(birth.OperationalSerial, current.SerialNumber) {
		return http.StatusForbidden, errors.New("the operational certificate is not the device's current issued certificate")
	}
	recorded, err := s.store.GetCertificateByFingerprint(ctx, tenantID, current.SHA256Fingerprint)
	if store.IsNotFound(err) {
		return http.StatusForbidden, errors.New("the operational certificate has no platform issuance record")
	}
	if err != nil {
		return http.StatusInternalServerError, errors.New("the operational certificate status could not be read")
	}
	if recorded.Status != "active" || recorded.RevokedAt != nil ||
		!strings.EqualFold(recorded.Serial, current.SerialNumber) || recorded.Issuer != current.Issuer {
		return http.StatusForbidden, errors.New("the operational certificate is revoked or no longer current")
	}
	pending, err := s.store.PendingCertificateRevocationFingerprints(ctx, tenantID, []string{current.SHA256Fingerprint})
	if err != nil {
		return http.StatusInternalServerError, errors.New("the operational certificate revocation status could not be read")
	}
	if pending[current.SHA256Fingerprint] {
		return http.StatusForbidden, errors.New("the operational certificate has a pending revocation")
	}
	if recorded.IssuingExternalCAID == "" {
		issued, found, err := s.store.LookupIssuedCert(ctx, tenantID, IssuingCAID(), current.SerialNumber)
		if err != nil {
			return http.StatusInternalServerError, errors.New("the operational certificate issuer status could not be read")
		}
		if !found || issued.Revoked() {
			return http.StatusForbidden, errors.New("the operational certificate is revoked or unknown to its issuing CA")
		}
	}
	return 0, nil
}

// factoryProofAuth admits exactly the requests the gate verified.
type factoryProofAuth struct{}

func (factoryProofAuth) Authenticate(r *http.Request) est.AuthenticationResult {
	if _, ok := r.Context().Value(factoryProofKey{}).(factoryProof); ok {
		return est.AuthenticationResult{Allowed: true}
	}
	return est.AuthenticationResult{StatusCode: http.StatusUnauthorized}
}

// factoryEnroller issues the operational certificate through the tenant's EST
// issuance and records it on the device's birth record.
type factoryEnroller struct {
	tenantID string
	inner    enrollerAdapter
	server   *Server
}

func (e factoryEnroller) Enroll(ctx context.Context, csrDER []byte, profileName, protocol, idempotencyKey string) ([]byte, error) {
	proof, ok := ctx.Value(factoryProofKey{}).(factoryProof)
	if !ok || e.server == nil || e.server.orch == nil {
		return nil, errors.New("server: a factory enrollment needs a verified proof")
	}
	// C0455: one enrollment per device at a time, across replicas. The device's
	// row is read again under the lock, so a first boot or renewal that finished
	// while this one waited is seen, not raced.
	var leaf []byte
	err := e.server.store.WithFactoryDeviceLock(ctx, e.tenantID, proof.birth.BatchID, proof.birth.Serial, func(ctx context.Context) error {
		fresh, found, err := e.server.store.FactoryBirthBySerial(ctx, e.tenantID, proof.birth.BatchID, proof.birth.Serial)
		if err != nil {
			return err
		}
		if !found {
			return errors.New("server: the device's birth record is gone")
		}
		if proof.renewal && !strings.EqualFold(fresh.OperationalFingerprint, proof.birth.OperationalFingerprint) {
			return errors.New("the device's operational certificate was replaced while this renewal waited")
		}
		proof.birth = fresh
		var enrollErr error
		leaf, enrollErr = e.enrollLocked(ctx, proof, csrDER, profileName, protocol, idempotencyKey)
		return enrollErr
	})
	if err != nil {
		return nil, err
	}
	return leaf, nil
}

func (e factoryEnroller) enrollLocked(ctx context.Context, proof factoryProof, csrDER []byte, profileName, protocol, idempotencyKey string) ([]byte, error) {
	profile := profileName
	if proof.batch.OperationalProfile != "" {
		profile = proof.batch.OperationalProfile
	}
	issuanceKey := "factory:" + proof.birth.Serial + ":" + idempotencyKey
	if !proof.renewal {
		// C0171: first boot is single-use. An enrolled device's retry of the
		// same request gets the certificate that request produced, while it is
		// still the device's current, unrevoked one; nothing new is minted.
		if proof.birth.Enrolled && !strings.EqualFold(proof.birth.CSRSHA256, proof.csrSHA256) {
			return nil, errors.New("this device already enrolled on first boot; renew with its operational certificate")
		}
		if proof.birth.Enrolled {
			return e.server.factoryFirstBootCertificate(ctx, e.tenantID, proof.birth, csrDER)
		}
		// One birth and request is one issuance, whatever Idempotency-Key the
		// client sends, so concurrent first boots cannot mint twice.
		issuanceKey = "factory:" + proof.birth.Serial + ":first-boot:" + proof.csrSHA256
	}
	leaf, err := e.inner.Enroll(ctx, csrDER, profile, protocol, issuanceKey)
	if err != nil {
		return nil, err
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil {
		return nil, err
	}
	enrolled := projections.FactoryDeviceEnrolled{BatchID: proof.birth.BatchID, Serial: proof.birth.Serial,
		OperationalSerial: strings.ToLower(info.SerialNumber), OperationalFingerprint: strings.ToLower(info.SHA256Fingerprint),
		OperationalDER: leaf, Renewal: proof.renewal}
	if !proof.renewal {
		enrolled.CSRSHA256 = proof.csrSHA256
	} else {
		enrolled.PreviousFingerprint = strings.ToLower(proof.birth.OperationalFingerprint)
	}
	if err := e.server.orch.RecordFactoryDeviceEnrolled(ctx, e.tenantID, enrolled); err != nil {
		return nil, err
	}
	return leaf, nil
}

// buildFactoryEST is the factory EST profile's server.
func (s *Server) buildFactoryEST(tenantID string, issuer *protocolIssuer, pool *bulkhead.Pool) *est.Server {
	return est.New(est.Config{
		Enroller:     factoryEnroller{tenantID: tenantID, inner: enrollerAdapter{tenantID: tenantID, issuer: issuer}, server: s},
		Auth:         factoryProofAuth{},
		CAChainDER:   [][]byte{s.caCertDER},
		Pool:         pool,
		Log:          s.log,
		CSRVerifier:  issuer.verifyCSR,
		CSRInspector: issuer.inspectCSRInfo,
	})
}

// factoryFirstBootAllowed checks a birth certificate may enroll its device on
// first boot, over EST or ACME (P12, P12-L1, P12-L2): within its batch's
// quota and unexpired, attested when its batch pins device attestation roots,
// its station's delegation active and the certificate chaining to it, and not
// already enrolled with another request.
func (s *Server) factoryFirstBootAllowed(ctx context.Context, tenantID string, birth store.FactoryBirth, batch store.FactoryBatch, csrSHA256 string, now time.Time) (int, error) {
	if birth.OverQuota {
		return http.StatusForbidden, errors.New("over-production: this birth certificate is past its batch's quota")
	}
	if !birth.NotAfter.After(now) {
		return http.StatusForbidden, errors.New("the birth certificate has expired")
	}
	// P12-L1: a batch with device attestation roots enrolls only births
	// whose device attestation the reconcile verified.
	if len(batch.DeviceAttestationRootsPEM) > 0 && birth.Attestation != store.FactoryAttestationVerified {
		return http.StatusForbidden, errors.New("the batch requires a verified device attestation of the birth key, and this birth has none")
	}
	d, found, err := s.store.GetEdgeDelegation(ctx, tenantID, batch.DelegationID)
	if err != nil || !found || d.RevokedAt != nil || d.Status == "revoked" {
		return http.StatusForbidden, errors.New("the batch's station delegation is revoked")
	}
	delegationDER, err := firstCertDER(d.CertificatePEM)
	if err != nil {
		return http.StatusInternalServerError, errors.New("the batch's station delegation could not be read")
	}
	if _, err := crypto.InspectEdgeReportedLeaf(delegationDER, birth.CertificateDER); err != nil {
		return http.StatusForbidden, errors.New("the birth certificate does not chain to its batch's station")
	}
	if birth.Enrolled {
		if !strings.EqualFold(birth.CSRSHA256, csrSHA256) {
			return http.StatusConflict, errors.New("this device already enrolled on first boot; renew with its operational certificate")
		}
		// C0171: the birth key is not a way back in. Once the operational
		// certificate is revoked, pending revocation or replaced, a replay of
		// the first-boot request is refused like a renewal would be.
		current, err := certinfo.Inspect(birth.OperationalDER)
		if err != nil {
			return http.StatusForbidden, errors.New("the device's operational certificate could not be read")
		}
		if status, err := s.factoryOperationalCertificateAllowed(ctx, tenantID, birth, current); err != nil {
			return status, err
		}
	}
	return 0, nil
}

// factoryFirstBootCertificate returns an enrolled device's first-boot
// certificate for a retry of that same request: the recorded operational
// certificate, when it is still current and unrevoked and carries the
// request's key. A device that renewed onto another key renews again.
func (s *Server) factoryFirstBootCertificate(ctx context.Context, tenantID string, birth store.FactoryBirth, csrDER []byte) ([]byte, error) {
	conflict := errors.New("this device already enrolled on first boot; renew with its operational certificate")
	current, err := certinfo.Inspect(birth.OperationalDER)
	if err != nil {
		return nil, conflict
	}
	if _, err := s.factoryOperationalCertificateAllowed(ctx, tenantID, birth, current); err != nil {
		return nil, err
	}
	request, err := crypto.InspectCSR(csrDER)
	if err != nil || request.SPKISHA256 == "" || !strings.EqualFold(request.SPKISHA256, current.SPKISHA256) {
		return nil, conflict
	}
	return birth.OperationalDER, nil
}
