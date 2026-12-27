// SPDX-License-Identifier: BUSL-1.1

// Package acmefake is a minimal in-process ACME (RFC 8555) certificate authority
// for exercising ACME clients in tests and local development. It is the test
// counterpart to a real Let's Encrypt: it speaks enough of the protocol for
// golang.org/x/crypto/acme to drive an order to completion, pre-authorizing the
// order (no real challenge validation) and signing the submitted CSR with an
// internal/crypto/ca authority. It performs no signature checks and must never be
// used as a real CA.
package acmefake

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"

	trstcrypto "trstctl.com/trstctl/internal/crypto"
	cryptoca "trstctl.com/trstctl/internal/crypto/ca"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// Server is a running fake ACME CA.
// dnsChallengeToken is the fixed token this authority issues. Fixed so a test
// can compute the expected TXT value without scraping it back out.
const dnsChallengeToken = "b7-dns01-token" // #nosec G101 -- fabricated fixture challenge token in a test double; no value is real (CWE-798)

type Server struct {
	orderLimit    time.Duration
	limitedOrders int
	finalizes     int
	finalizeGate  func(w http.ResponseWriter, r *http.Request) bool
	ts            *httptest.Server
	authority     *cryptoca.Authority

	mu                sync.Mutex
	nonce             int
	orders            int
	accountRegistered bool
	certs             map[string][]byte // path -> PEM chain
	// revocations records revoke-cert requests that actually arrived (epic R2).
	revocations       []string
	revocationProblem string
	// B7: domain-validation mode. Off by default so existing tests keep
	// exercising what they were written for.
	requireDV  bool
	identifier string
	wildcard   bool
	accepted   map[string]bool
	// orderNames is the first DNS identifier each order asked for, so a
	// pre-authorized order's authorization names it as a real authority does.
	orderNames       map[string]string
	challengeAccepts int
	asyncFinalize    bool
	// A177: external account binding. When set, newAccount must carry an
	// RFC 8555 §7.3.4 binding under this kid whose HMAC verifies; otherwise the
	// authority answers externalAccountRequired or unauthorized.
	eabKeyID   string
	eabHMACKey []byte
	eabSeen    int
	// A56: draft-ietf-acme-profiles. profiles is what the directory
	// advertises; orderProfiles records what each newOrder asked for.
	profiles      map[string]string
	orderProfiles []string
	// lastAccountProblem is the RFC 8555 problem type the last newAccount
	// refusal carried, so a test can tell why the client was turned away even
	// though the client sanitizes upstream errors.
	lastAccountProblem string
	// N10: RFC 8555 §7.6 mode. Accounts are told apart by their JWK and
	// requests by their kid; an order records which account it authorizes for
	// which names; a certificate records the account that finalized it. A
	// revocation is accepted only from that account or from an account holding
	// valid authorizations for every name in the certificate. Signatures are
	// still not verified: the mode models the authorization rule, not JWS.
	revocationAuthority bool
	accountsByKey       map[string]string          // JWK JSON -> account URL
	orderAccount        map[string]string          // order number -> account URL
	authorized          map[string]map[string]bool // account URL -> DNS name -> valid
	certOwner           map[string]string          // serial hex -> account URL
	revokedBy           map[string]string          // serial hex -> account URL
}

// EnforceRevocationAuthority switches on RFC 8555 §7.6's revocation rule
// (N10): the issuing account, or an account holding valid authorizations for
// every name in the certificate, may revoke it; anyone else is refused.
func (s *Server) EnforceRevocationAuthority() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revocationAuthority = true
	s.accountsByKey = map[string]string{}
	s.orderAccount = map[string]string{}
	s.authorized = map[string]map[string]bool{}
	s.certOwner = map[string]string{}
	s.revokedBy = map[string]string{}
}

// RevokedBy names the account that revoked the certificate with this serial
// (hex), or "" while it is not revoked. §7.6 mode only.
func (s *Server) RevokedBy(serialHex string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokedBy[normalSerial(serialHex)]
}

// OwnerOf names the account that finalized the certificate with this serial.
func (s *Server) OwnerOf(serialHex string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.certOwner[normalSerial(serialHex)]
}

func normalSerial(v string) string {
	return strings.TrimLeft(strings.ToLower(strings.ReplaceAll(v, ":", "")), "0")
}

// jwsParts decodes a flattened JWS's protected header (its kid or jwk) and
// payload. The signature is not checked.
func jwsParts(body []byte) (kid, jwk string, payload []byte, err error) {
	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		return "", "", nil, fmt.Errorf("acmefake: decode jws: %w", err)
	}
	header, err := base64.RawURLEncoding.DecodeString(jws.Protected)
	if err != nil {
		return "", "", nil, fmt.Errorf("acmefake: decode protected header: %w", err)
	}
	var h struct {
		KID string          `json:"kid"`
		JWK json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(header, &h); err != nil {
		return "", "", nil, fmt.Errorf("acmefake: decode protected header: %w", err)
	}
	payload, err = base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return "", "", nil, fmt.Errorf("acmefake: decode payload: %w", err)
	}
	return h.KID, string(h.JWK), payload, nil
}

// problem writes an RFC 8555 problem document.
func problem(w http.ResponseWriter, status int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	writeJSON(w, map[string]string{"type": typ, "detail": detail})
}

// LastAccountProblem reports the problem type of the most recent newAccount
// refusal ("" when the last registration was accepted).
func (s *Server) LastAccountProblem() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAccountProblem
}

// AdvertiseProfiles publishes the given profiles in the directory's
// meta.profiles (draft-ietf-acme-profiles). A newOrder naming a profile that
// is not advertised is refused with invalidProfile.
func (s *Server) AdvertiseProfiles(profiles map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles = map[string]string{}
	for name, description := range profiles {
		s.profiles[name] = description
	}
}

// OrderProfiles reports the profile each accepted newOrder requested, in
// order ("" for none).
func (s *Server) OrderProfiles() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.orderProfiles...)
}

// requestedProfile reads the profile member of a newOrder JWS payload.
func requestedProfile(body []byte) string {
	var outer struct {
		Payload string `json:"payload"`
	}
	if json.Unmarshal(body, &outer) != nil {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(outer.Payload)
	if err != nil {
		return ""
	}
	var order struct {
		Profile string `json:"profile"`
	}
	_ = json.Unmarshal(payload, &order)
	return order.Profile
}

// RequireEAB makes account registration require an external account binding
// under keyID signed with hmacKey (RFC 8555 §7.3.4). The double checks the
// MAC and the kid; it does not re-derive the inner JWK payload.
func (s *Server) RequireEAB(keyID string, hmacKey []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eabKeyID = keyID
	s.eabHMACKey = append([]byte(nil), hmacKey...)
}

// EABRegistrations reports how many registrations carried a verified binding.
func (s *Server) EABRegistrations() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.eabSeen
}

// checkEAB inspects the newAccount JWS body for the external account binding
// and answers the RFC 8555 problem the authority would send.
func (s *Server) checkEAB(body []byte) (problemType, detail string) {
	s.mu.Lock()
	keyID, hmacKey := s.eabKeyID, s.eabHMACKey
	s.mu.Unlock()
	if keyID == "" {
		return "", ""
	}
	var outer struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(body, &outer); err != nil {
		return "urn:ietf:params:acme:error:malformed", "newAccount body is not a JWS"
	}
	payload, err := base64.RawURLEncoding.DecodeString(outer.Payload)
	if err != nil {
		return "urn:ietf:params:acme:error:malformed", "newAccount payload is not base64url"
	}
	var account struct {
		EAB *struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		} `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(payload, &account); err != nil || account.EAB == nil {
		return "urn:ietf:params:acme:error:externalAccountRequired", "this authority requires an external account binding"
	}
	protected, err := base64.RawURLEncoding.DecodeString(account.EAB.Protected)
	if err != nil {
		return "urn:ietf:params:acme:error:malformed", "external account binding header is not base64url"
	}
	var header struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(protected, &header); err != nil || header.Alg != "HS256" || header.KID != keyID {
		return "urn:ietf:params:acme:error:unauthorized", "external account binding names an unknown key id or algorithm"
	}
	want := base64.RawURLEncoding.EncodeToString(trstcrypto.HMACSHA256(hmacKey, []byte(account.EAB.Protected+"."+account.EAB.Payload)))
	if want != account.EAB.Signature {
		return "urn:ietf:params:acme:error:unauthorized", "external account binding MAC does not verify"
	}
	s.mu.Lock()
	s.eabSeen++
	s.mu.Unlock()
	return "", ""
}

// NewServer starts a fake ACME CA backed by a fresh internal CA.
func NewServer() (*Server, error) {
	authority, err := cryptoca.NewAuthority("acmefake Test CA")
	if err != nil {
		return nil, err
	}
	s := &Server{authority: authority, certs: map[string][]byte{}, accepted: map[string]bool{}}
	s.ts = httptest.NewServer(http.HandlerFunc(s.route))
	return s, nil
}

// DirectoryURL is the ACME directory endpoint to configure a client with.
func (s *Server) DirectoryURL() string { return s.ts.URL + "/directory" }

// SetRevocationProblem configures a typed ACME refusal for client retry tests.
func (s *Server) SetRevocationProblem(problem string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revocationProblem = problem
}

// CACertificatePEM is the fake CA's certificate (the trust anchor for issued
// chains).
func (s *Server) CACertificatePEM() []byte { return s.authority.CertificatePEM() }

// Close shuts the server down.
func (s *Server) Close() { s.ts.Close() }

func (s *Server) u(path string) string { return s.ts.URL + path }

// Revocations returns the raw revoke-cert requests this authority received.
// A test asserts on the COUNT: the point is whether the authority was actually
// contacted, not what the JWS decoded to.
func (s *Server) Revocations() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.revocations...)
}

// RequireDomainValidation makes this authority issue PENDING orders with a
// dns-01 challenge, so a client must actually solve one.
//
// An empty identifier asks for each order's own first name.
//
// Opt-in rather than the default: the six existing call sites test issuance
// mechanics, not validation, and forcing DV on them would test the fixture.
func (s *Server) RequireDomainValidation(identifier string, wildcard bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requireDV = true
	s.identifier = identifier
	s.wildcard = wildcard
}

// LimitNewOrders answers every newOrder with 429 and Retry-After until it is
// lifted with zero.
func (s *Server) LimitNewOrders(retryAfter time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.orderLimit = retryAfter
}

// LimitedNewOrders counts the newOrder requests that were answered with 429.
func (s *Server) LimitedNewOrders() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limitedOrders
}

// OnFinalize runs gate for every finalize request; a gate that returns true has
// answered it.
func (s *Server) OnFinalize(gate func(w http.ResponseWriter, r *http.Request) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finalizeGate = gate
}

// Finalizes counts the finalize requests received.
func (s *Server) Finalizes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.finalizes
}

// EmulateAsyncFinalizeWithoutLocation models authorities such as Pebble that
// may answer finalize with a processing order but no Location header. The
// original order URL remains the only safe reconciliation handle in that case.
func (s *Server) EmulateAsyncFinalizeWithoutLocation() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asyncFinalize = true
}

// ChallengeAccepts counts challenges the client accepted. A DV test asserts
// this moved: an order that finalized without it did not validate anything.
func (s *Server) ChallengeAccepts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.challengeAccepts
}

func (s *Server) nextNonce() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonce++
	return fmt.Sprintf("nonce-%d", s.nonce)
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.URL.Path == "/directory" {
		// revokeCert is advertised because the client only attempts revocation
		// when the directory offers it (RFC 8555 §7.1.1). A double that omitted
		// it would make the revoke test pass for the wrong reason — by never
		// reaching the endpoint at all.
		s.mu.Lock()
		profiles := s.profiles
		s.mu.Unlock()
		meta := map[string]any{"termsOfService": s.u("/terms")}
		if len(profiles) > 0 {
			meta["profiles"] = profiles
		}
		writeJSON(w, map[string]any{
			"newNonce": s.u("/new-nonce"), "newAccount": s.u("/new-account"), "newOrder": s.u("/new-order"),
			"revokeCert": s.u("/revoke-cert"), "meta": meta,
		})
		return
	}

	// Every non-directory response carries a fresh nonce (RFC 8555).
	w.Header().Set("Replay-Nonce", s.nextNonce())

	switch {
	case r.URL.Path == "/new-nonce":
		return
	case r.URL.Path == "/new-account":
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		problem, detail := s.checkEAB(body)
		s.mu.Lock()
		s.lastAccountProblem = problem
		s.mu.Unlock()
		if problem != "" {
			w.Header().Set("Content-Type", "application/problem+json")
			status := http.StatusBadRequest
			if strings.HasSuffix(problem, ":unauthorized") {
				status = http.StatusUnauthorized
			}
			w.WriteHeader(status)
			_, _ = fmt.Fprintf(w, `{"type":%q,"detail":%q}`, problem, detail)
			return
		}
		account, alreadyRegistered := s.u("/account/1"), false
		s.mu.Lock()
		if s.revocationAuthority {
			_, jwk, _, _ := jwsParts(body)
			if existing, ok := s.accountsByKey[jwk]; ok {
				account, alreadyRegistered = existing, true
			} else {
				account = s.u(fmt.Sprintf("/account/%d", len(s.accountsByKey)+1))
				s.accountsByKey[jwk] = account
			}
		} else {
			alreadyRegistered = s.accountRegistered
			s.accountRegistered = true
		}
		s.mu.Unlock()
		w.Header().Set("Location", account)
		if alreadyRegistered {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusCreated)
		}
		_, _ = fmt.Fprintf(w, `{"status":"valid","orders":%q}`, account+"/orders") // #nosec G705 -- test-support package compiled only into test binaries (CWE-79)
	case r.URL.Path == "/new-order":
		orderBody, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		s.mu.Lock()
		limit := s.orderLimit
		if limit > 0 {
			s.limitedOrders++
		}
		s.mu.Unlock()
		if limit > 0 {
			w.Header().Set("Content-Type", "application/problem+json")
			w.Header().Set("Retry-After", strconv.Itoa(int(limit/time.Second)))
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many new orders"}`)
			return
		}
		profile := requestedProfile(orderBody)
		s.mu.Lock()
		if profile != "" {
			if _, offered := s.profiles[profile]; !offered {
				s.mu.Unlock()
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprintf(w, `{"type":"urn:ietf:params:acme:error:invalidProfile","detail":"profile %s is not offered"}`, profile)
				return
			}
		}
		s.orderProfiles = append(s.orderProfiles, profile)
		s.orders++
		n := s.orders
		requireDV := s.requireDV
		{
			_, _, payload, _ := jwsParts(orderBody)
			var asked struct {
				Identifiers []struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"identifiers"`
			}
			_ = json.Unmarshal(payload, &asked)
			if s.orderNames == nil {
				s.orderNames = map[string]string{}
			}
			for _, id := range asked.Identifiers {
				if id.Type == "dns" {
					s.orderNames[fmt.Sprintf("/authz/%d", n)] = id.Value
					break
				}
			}
		}
		if s.revocationAuthority {
			kid, _, payload, _ := jwsParts(orderBody)
			var order struct {
				Identifiers []struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"identifiers"`
			}
			_ = json.Unmarshal(payload, &order)
			s.orderAccount[fmt.Sprint(n)] = kid
			if !requireDV {
				// A pre-authorized order is this account's valid
				// authorization for each of its names.
				if s.authorized[kid] == nil {
					s.authorized[kid] = map[string]bool{}
				}
				for _, id := range order.Identifiers {
					if id.Type == "dns" {
						s.authorized[kid][strings.ToLower(id.Value)] = true
					}
				}
			}
		}
		s.mu.Unlock()
		w.Header().Set("Location", s.u(fmt.Sprintf("/order/%d", n)))
		w.WriteHeader(http.StatusCreated)
		if requireDV {
			// PENDING. The order cannot be finalized until the authorization
			// validates, which happens only after the client publishes the
			// record and accepts the challenge.
			_, _ = fmt.Fprintf(w, `{"status":"pending","authorizations":[%q],"finalize":%q}`,
				s.u(fmt.Sprintf("/authz/%d", n)), s.u(fmt.Sprintf("/order/%d/finalize", n)))
			return
		}
		// Pre-authorized: the order is immediately ready to finalize.
		_, _ = fmt.Fprintf(w, `{"status":"ready","authorizations":[%q],"finalize":%q}`,
			s.u(fmt.Sprintf("/authz/%d", n)), s.u(fmt.Sprintf("/order/%d/finalize", n)))
	case strings.HasPrefix(r.URL.Path, "/authz/"):
		s.mu.Lock()
		requireDV := s.requireDV
		accepted := s.accepted[r.URL.Path]
		name := s.orderNames[r.URL.Path]
		identifier := s.identifier
		s.mu.Unlock()
		if identifier == "" {
			identifier = name
		}
		if !requireDV {
			if name == "" {
				name = "example.test"
			}
			writeJSON(w, map[string]any{"status": "valid", "identifier": map[string]string{"type": "dns", "value": name}})
			return
		}
		// A REAL pending authorization offering dns-01. It becomes valid only
		// once the challenge has been accepted, so a client that presents
		// nothing and accepts nothing never gets an order it can finalize.
		//
		// This is the whole point of the option: with a pre-authorized order,
		// a solver that does nothing passes every test — which is how the
		// upstream path shipped for this long unable to validate at all.
		status := "pending"
		if accepted {
			status = "valid"
		}
		writeJSON(w, map[string]any{
			"status":     status,
			"wildcard":   s.wildcard,
			"identifier": map[string]string{"type": "dns", "value": identifier},
			"challenges": []map[string]any{{
				"type":   "dns-01",
				"url":    s.u(strings.Replace(r.URL.Path, "/authz/", "/chal/", 1)),
				"token":  dnsChallengeToken,
				"status": status,
			}},
		})
	case strings.HasPrefix(r.URL.Path, "/chal/"):
		// Accepting the challenge is what flips the authorization to valid.
		authzPath := strings.Replace(r.URL.Path, "/chal/", "/authz/", 1)
		s.mu.Lock()
		s.accepted[authzPath] = true
		s.challengeAccepts++
		s.mu.Unlock()
		writeJSON(w, map[string]any{
			"type": "dns-01", "url": s.u(r.URL.Path),
			"token": dnsChallengeToken, "status": "valid",
		})
	case strings.HasPrefix(r.URL.Path, "/order/") && !strings.HasSuffix(r.URL.Path, "/finalize"):
		// Polling the order. After the authorization validates, the order
		// becomes ready — this is the transition a real client waits on, and
		// without it a DV order can never be finalized.
		n := strings.TrimPrefix(r.URL.Path, "/order/")
		authzPath := "/authz/" + n
		s.mu.Lock()
		accepted := s.accepted[authzPath]
		_, finalized := s.certs["/cert/"+n]
		s.mu.Unlock()
		if finalized {
			writeJSON(w, map[string]any{
				"status": "valid", "authorizations": []string{s.u(authzPath)},
				"finalize": s.u(r.URL.Path + "/finalize"), "certificate": s.u("/cert/" + n),
			})
			return
		}
		status := "pending"
		if accepted || !s.requireDV {
			status = "ready"
		}
		writeJSON(w, map[string]any{
			"status":         status,
			"authorizations": []string{s.u(authzPath)},
			"finalize":       s.u(r.URL.Path + "/finalize"),
		})
	case strings.HasSuffix(r.URL.Path, "/finalize"):
		s.mu.Lock()
		s.finalizes++
		gate := s.finalizeGate
		s.mu.Unlock()
		if gate == nil || !gate(w, r) {
			s.finalize(w, r)
		}
	case r.URL.Path == "/revoke-cert":
		// RFC 8555 §7.6. The body is a JWS whose payload carries the
		// base64url DER of the certificate and an optional reason. The double
		// records that the request ARRIVED, which is the property the test
		// needs: a Revoke that returns nil without reaching here is exactly
		// what the epic exists to prevent.
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.revocations = append(s.revocations, string(body))
		configured := s.revocationProblem
		enforce := s.revocationAuthority
		s.mu.Unlock()
		if configured != "" {
			problem(w, http.StatusBadRequest, configured, "configured revocation refusal")
			return
		}
		if enforce {
			s.revokeWithAuthority(w, body)
			return
		}
		w.WriteHeader(http.StatusOK)
	case strings.HasPrefix(r.URL.Path, "/cert/"):
		s.mu.Lock()
		pem := s.certs[r.URL.Path]
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(pem)
	default:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"type":"urn:ietf:params:acme:error:malformed","detail":"unhandled %s"}`, r.URL.Path) // #nosec G705 -- test-support package compiled only into test binaries (CWE-79)
	}
}

func (s *Server) finalize(w http.ResponseWriter, r *http.Request) {
	csr, err := csrFromJWS(r)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"type":"urn:ietf:params:acme:error:malformed","detail":%q}`, err.Error())
		return
	}
	issued, err := s.authority.IssueFromCSR(csr, 90*24*time.Hour)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"type":"urn:ietf:params:acme:error:badCSR","detail":%q}`, err.Error())
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/order/"), "/finalize")
	certPath := "/cert/" + id
	s.mu.Lock()
	s.certs[certPath] = issued.CertificatePEM
	if s.revocationAuthority {
		s.certOwner[normalSerial(issued.Serial)] = s.orderAccount[id]
	}
	asyncFinalize := s.asyncFinalize
	s.mu.Unlock()
	if asyncFinalize {
		_, _ = fmt.Fprintf(w, `{"status":"processing","finalize":%q}`, s.u(r.URL.Path)) // #nosec G705 -- test-support package compiled only into test binaries (CWE-79)
		return
	}
	w.Header().Set("Location", s.u("/order/"+id))
	_, _ = fmt.Fprintf(w, `{"status":"valid","finalize":%q,"certificate":%q}`, s.u(r.URL.Path), s.u(certPath)) // #nosec G705 -- test-support package compiled only into test binaries (CWE-79)
}

// revokeWithAuthority applies RFC 8555 §7.6 to a revokeCert request signed by
// an account (kid): the issuing account may revoke, and so may an account that
// holds valid authorizations for every name in the certificate.
func (s *Server) revokeWithAuthority(w http.ResponseWriter, body []byte) {
	kid, _, payload, err := jwsParts(body)
	var req struct {
		Certificate string `json:"certificate"`
	}
	if err != nil || json.Unmarshal(payload, &req) != nil || kid == "" {
		problem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "a revocation names its account and certificate")
		return
	}
	der, err := base64.RawURLEncoding.DecodeString(req.Certificate)
	if err != nil {
		problem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "certificate is not base64url DER")
		return
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		problem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:malformed", "certificate does not parse")
		return
	}
	serial := normalSerial(info.SerialNumber)
	s.mu.Lock()
	defer s.mu.Unlock()
	owner, issued := s.certOwner[serial]
	switch {
	case !issued:
		problem(w, http.StatusNotFound, "urn:ietf:params:acme:error:malformed", "this authority did not issue the certificate")
		return
	case s.revokedBy[serial] != "":
		problem(w, http.StatusBadRequest, "urn:ietf:params:acme:error:alreadyRevoked", "the certificate is already revoked")
		return
	}
	if owner != kid {
		for _, name := range info.DNSNames {
			if !s.authorized[kid][strings.ToLower(name)] {
				problem(w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized",
					"the account neither issued the certificate nor holds authorizations for all of its identifiers")
				return
			}
		}
		if len(info.DNSNames) == 0 {
			problem(w, http.StatusForbidden, "urn:ietf:params:acme:error:unauthorized", "the certificate names no DNS identifier")
			return
		}
	}
	s.revokedBy[serial] = kid
	w.WriteHeader(http.StatusOK)
}

// csrFromJWS extracts the finalize request's CSR from the flattened-JSON JWS body
// (the fake CA does not verify the signature).
func csrFromJWS(r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var jws struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		return nil, fmt.Errorf("acmefake: decode jws: %w", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return nil, fmt.Errorf("acmefake: decode payload: %w", err)
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		return nil, fmt.Errorf("acmefake: decode finalize: %w", err)
	}
	return base64.RawURLEncoding.DecodeString(req.CSR)
}

// writeJSON encodes a response value.
//
// The DV handlers used to interpolate identifiers and URLs into a JSON string
// template with %q, which is correct for well-formed input and a taint finding
// for anything else — the identifier arrives from the client's own order. A
// double that models a hostile authority should not itself be the thing that
// mis-encodes.
func writeJSON(w http.ResponseWriter, v any) {
	_ = json.NewEncoder(w).Encode(v)
}
