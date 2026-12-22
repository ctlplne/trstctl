// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/enroll"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/store"
)

// ownCAFixture is one of the deployment's own CAs with its key: name is the subject,
// provision is the start of a replica that keeps the certificate in certFile.
type ownCAFixture struct {
	name, handle string
	signer       crypto.DigestSigner
	provision    func(st *store.Store, certFile string) ([]byte, error)
}

func ownCAFixtures(t *testing.T, h *servedHarness) []ownCAFixture {
	t.Helper()
	client := h.srv.signer.Client()
	replica := func(st *store.Store) *Server {
		return &Server{signAuthz: h.srv.signAuthz, store: st, logger: h.srv.logger}
	}
	return []ownCAFixture{
		{"trstctl Issuing CA", issuingCAHandle, h.srv.caSigner, func(st *store.Store, certFile string) ([]byte, error) {
			s := replica(st)
			err := s.provisionCA(t.Context(), client, "", certFile, "")
			return s.caCertDER, err
		}},
		{mtls.AgentCACommonName, agentCAHandle, h.srv.agentCASigner, func(st *store.Store, certFile string) ([]byte, error) {
			s := replica(st)
			err := s.provisionAgentCA(t.Context(), client, certFile)
			return s.agentCACertDER, err
		}},
	}
}

func readCertFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- test-owned path under t.TempDir (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("%s holds no certificate", path)
	}
	return block.Bytes
}

func certificateEnd(t *testing.T, der []byte) time.Time {
	t.Helper()
	_, end, err := crypto.CertValidity(der)
	if err != nil {
		t.Fatal(err)
	}
	return end
}

// The certificates of the deployment's own CAs used to end after 90 days, and a control
// plane does not start with an expired one: from then on the product was down, with every
// agent locked out. A start now renews such a certificate for the same key.
func TestAStartRenewsTheDeploymentsOwnCAs(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	for _, ca := range ownCAFixtures(t, h) {
		t.Run(ca.name, func(t *testing.T) {
			certFile := filepath.Join(t.TempDir(), "ca.crt")
			for state, life := range map[string]time.Duration{"expired": -time.Minute, "in its first 90 days": 90 * 24 * time.Hour} {
				old, err := crypto.SelfSignedCACert(ca.signer, ca.name, life)
				if err != nil {
					t.Fatal(err)
				}
				if err := writeCertPEM(certFile, old); err != nil {
					t.Fatal(err)
				}
				renewed, err := ca.provision(nil, certFile)
				if err != nil {
					t.Fatalf("a control plane whose CA certificate is %s does not start: %v", state, err)
				}
				if err := crypto.SameSelfSignedCA(old, renewed); err != nil {
					t.Errorf("%s: the renewed certificate is another CA's: %v", state, err)
				}
				if left := time.Until(certificateEnd(t, renewed)); left < 9*365*24*time.Hour {
					t.Errorf("%s: the renewed certificate lasts %s", state, left)
				}
				if !bytes.Equal(readCertFile(t, certFile), renewed) {
					t.Errorf("%s: the certificate file still holds the old certificate", state)
				}
				again, err := ca.provision(nil, certFile)
				if err != nil || !bytes.Equal(again, renewed) {
					t.Errorf("%s: the next start changed the certificate again (%v)", state, err)
				}
			}
		})
	}
}

// Replicas that keep their own copies of the certificate file agree on one certificate:
// the first to start renews it, and the others take that one.
func TestReplicasAgreeOnARenewedCACertificate(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	for _, ca := range ownCAFixtures(t, h) {
		t.Run(ca.name, func(t *testing.T) {
			if _, err := h.store.SystemPool().Exec(t.Context(), `DELETE FROM own_ca_certificates WHERE signer_handle=$1`, ca.handle); err != nil {
				t.Fatal(err)
			}
			old, err := crypto.SelfSignedCACert(ca.signer, ca.name, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			var got [2][]byte
			for replica := range got {
				certFile := filepath.Join(t.TempDir(), "ca.crt")
				if err := writeCertPEM(certFile, old); err != nil {
					t.Fatal(err)
				}
				if got[replica], err = ca.provision(h.store, certFile); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(readCertFile(t, certFile), got[replica]) {
					t.Errorf("replica %d keeps another certificate in its file than it uses", replica)
				}
			}
			if !bytes.Equal(got[0], got[1]) || bytes.Equal(got[0], old) {
				t.Error("the replicas use different certificates for one CA, or the old one")
			}
			// Its file is read-only: the certificate in the database is enough.
			readOnly := filepath.Join(t.TempDir(), "missing", "ca.crt")
			s := &Server{store: h.store}
			current, err := s.ownCACertificate(t.Context(), ca.name, ca.handle, readOnly+"/not-a-directory", ca.signer, old)
			if err != nil || !bytes.Equal(current, got[0]) {
				t.Errorf("a replica with an unwritable file uses another certificate (%v)", err)
			}
		})
	}
}

// Another CA signed this certificate, so it is that CA's to renew.
func TestAStartLeavesASubordinateCAAlone(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	root, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(root.Destroy)
	profile := crypto.HierarchyCAProfile{CommonName: "Corporate root", MaxPathLen: 1, TTL: 48 * time.Hour}
	corporate, err := crypto.SelfSignedHierarchyCA(root, profile)
	if err != nil {
		t.Fatal(err)
	}
	profile.CommonName, profile.MaxPathLen, profile.TTL = "trstctl Issuing CA", 0, 24*time.Hour
	subordinate, err := crypto.SignIntermediateHierarchyCA(corporate.CertificateDER, root, h.srv.caSigner.Public(), profile)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: h.store}
	current, err := s.ownCACertificate(t.Context(), "issuing CA", issuingCAHandle, filepath.Join(t.TempDir(), "ca.crt"), h.srv.caSigner, subordinate.CertificateDER)
	if err != nil || !bytes.Equal(current, subordinate.CertificateDER) {
		t.Errorf("the certificate that the corporate root signed was replaced (%v)", err)
	}
}

// A leaf names the exact certificate of its issuer, so that one stays available after a
// renewal, next to the one that new leaves name.
func TestEarlierIssuerCertificatesStayAvailable(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	earlier, err := crypto.SelfSignedCACert(h.srv.caSigner, "trstctl Issuing CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv.recordOwnCACertificates(t.Context(), issuingCAHandle, earlier); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.configurePlatformPublication(t.Context(), "https://pki.example.test/"); err != nil {
		t.Fatal(err)
	}
	if want := "https://pki.example.test/aia/" + crypto.SHA256Hex(h.srv.caCertDER) + ".cer"; h.srv.leafProfile.IssuingCertificateURL[0] != want {
		t.Errorf("new leaves name their issuer at %s, want %s", h.srv.leafProfile.IssuingCertificateURL[0], want)
	}
	mux := http.NewServeMux()
	h.srv.revoc.routes(mux)
	for _, der := range [][]byte{earlier, h.srv.caCertDER} {
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/aia/"+crypto.SHA256Hex(der)+".cer", nil))
		if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), der) {
			t.Errorf("the issuer certificate that ends %s answers %d with %d bytes", certificateEnd(t, der), response.Code, response.Body.Len())
		}
	}
}

// An agent trusts the CA certificate its operator gave it. When the control plane has
// renewed that certificate, the agent learns the new one with its own next certificate
// and stays connected after the old one has ended, with nothing done on its host.
func TestAnAgentOutlivesTheCACertificateItWasGiven(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	prepareServedAgentTenant(t, h)
	ctx := t.Context()
	const life = 12 * time.Second
	given, err := crypto.SelfSignedCACert(h.srv.agentCASigner, mtls.AgentCACommonName, life)
	if err != nil {
		t.Fatal(err)
	}
	// The control plane that enrolled the agent still had that certificate.
	authority, err := enroll.NewAuthorityWithIssuer(agentCAIssuer{caSigner: h.srv.agentCASigner, caCertDER: given}, storeTokenStore{st: h.store},
		enroll.WithClientCertificateBinding(agentCertificateBinding(h.store, h.log)), enroll.WithCertificateRecorded(agentCertificateRecorded(h.store, h.log)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := authority.IssueBootstrapToken(ctx, h.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	a := agent.New(agent.Config{CommonName: "edge-agent-long-lived", BootstrapToken: token, ServerName: "agent.trstctl.local",
		ServerCAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: given})}, &bootstrapOnlyEnroller{a: authority})
	if err := a.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	channel, stop := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() { defer close(served); h.srv.serveAgentChannel(channel, ln) }()
	t.Cleanup(func() { stop(); <-served })
	beat := func(renew bool) error {
		credentials, err := a.Credentials()
		if err != nil {
			return err
		}
		conn, err := transport.Dial(ln.Addr().String(), credentials)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		call, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		client := channelClientAdapter{transport.NewAgentClient(conn)}
		if _, err := a.Heartbeat(call, client, nil); err != nil || !renew {
			return err
		}
		return a.RenewOverChannel(call, client)
	}
	if err := beat(true); err != nil {
		t.Fatalf("the agent could not renew under the CA certificate it was given: %v", err)
	}
	time.Sleep(time.Until(certificateEnd(t, given)) + time.Second)
	if err := beat(false); err != nil {
		t.Fatalf("the agent lost the control plane when the CA certificate it was given ended: %v", err)
	}
}

// The timestamping certificate and the certificate that receives encrypted SAML
// assertions were made once, for a year. A start renews them for the same key.
func TestAStartRenewsTheTimestampingAndSAMLCertificates(t *testing.T) {
	bed := newRATestBed(t)
	dir := t.TempDir()
	public := func(der []byte) []byte {
		t.Helper()
		pub, err := crypto.PublicKeyDERFromCert(der)
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}
	renewed := func(what string, ending, next, again, kept []byte) {
		t.Helper()
		if bytes.Equal(next, ending) || time.Until(certificateEnd(t, next)) < 300*24*time.Hour || !bytes.Equal(public(next), public(ending)) {
			t.Errorf("%s ends %s, want a new certificate for the same key", what, certificateEnd(t, next))
		}
		if !bytes.Equal(again, next) || !bytes.Equal(kept, next) {
			t.Errorf("%s was renewed again at the next start, or was not saved", what)
		}
	}

	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "trstctl TSA", RequestedEKUs: []string{"timeStamping"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	ending, err := crypto.SignTimestampingCertFromCSR(bed.caCertDER, bed.caKey, csr, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "tsa.crt")
	if err := writeCertPEM(file, ending); err != nil {
		t.Fatal(err)
	}
	start := func() []byte {
		t.Helper()
		s := &Server{caCertDER: bed.caCertDER, caSigner: bed.caKey}
		der, err := s.tsaCertificate(t.Context(), key, file, false)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	next := start()
	renewed("the timestamping certificate", ending, next, start(), readCertFile(t, file))

	encryption, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	defer encryption.Destroy()
	pkcs8, err := encryption.PKCS8()
	if err != nil {
		t.Fatal(err)
	}
	ending, err = crypto.SelfSignedTransportCert(encryption, samlEncryptionName, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sealed := filepath.Join(dir, "saml.key")
	if err := saveSealedTransportIdentity(sealed, bed.wrapper, samlSPEncryptionAAD, ending, pkcs8, os.Link); err != nil {
		t.Fatal(err)
	}
	load := func() (certDER, key []byte) {
		t.Helper()
		certDER, key, err := SAMLEncryptionIdentity(sealed, bed.wrapper)
		if err != nil {
			t.Fatal(err)
		}
		return certDER, key
	}
	next, sameKey := load()
	again, _ := load()
	kept, _, err := loadSealedTransportIdentity(sealed, bed.wrapper, samlSPEncryptionAAD)
	if err != nil {
		t.Fatal(err)
	}
	renewed("the SAML certificate", ending, next, again, kept)
	if !bytes.Equal(sameKey, pkcs8) {
		t.Error("an identity provider that has the previous SAML certificate encrypts to a key that is gone")
	}
}

// The certificate that trstctl shows to an external CA is the operator's to replace, and
// when it ends that CA issues nothing any more. The metric follows the file.
func TestTheCertificateShownToAnExternalCAIsWatched(t *testing.T) {
	bed := newRATestBed(t)
	file := filepath.Join(t.TempDir(), "client.pem")
	certificate := func(life time.Duration) time.Time {
		t.Helper()
		der, err := crypto.SelfSignedTransportCert(bed.caKey, "trstctl client", life)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeCertPEM(file, der); err != nil {
			t.Fatal(err)
		}
		return certificateEnd(t, der)
	}
	registry := observ.NewRegistry()
	s := &Server{caClientCerts: map[string]string{"corporate-ejbca": file},
		mCAClientExpiry: registry.GaugeVec("trstctl_external_ca_client_certificate_expiry_timestamp_seconds", "end", []string{"external_ca"})}
	if err := s.sampleExternalCAClients(); err == nil {
		t.Error("a missing client certificate was not reported")
	}
	for _, life := range []time.Duration{24 * time.Hour, 48 * time.Hour} {
		end := certificate(life)
		if err := s.sampleExternalCAClients(); err != nil {
			t.Fatal(err)
		}
		var metrics bytes.Buffer
		if err := registry.WriteProm(&metrics); err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf(`{external_ca="corporate-ejbca"} %v`, float64(end.Unix())); !strings.Contains(metrics.String(), want) {
			t.Errorf("the metric does not follow the file: want %s in\n%s", want, metrics.String())
		}
	}
}
