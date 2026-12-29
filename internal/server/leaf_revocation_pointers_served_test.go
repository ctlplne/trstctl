// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/testutil/repotree"
)

// What a certificate says about revocation must fit the list that is published
// for it. Every kind is issued through its own path and checked with OpenSSL
// against the list its certificate names, before and after it is revoked.
// TRSTCTL_REVOCATION_PROOF_DIR keeps the files for a check with a web server.
func TestServedEveryLeafKindIsCheckedByStandardSoftware(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skipf("openssl not found: %v", err)
	}
	const origin = "http://pki.example.test"
	h, owner, brokerBody := servedPublicBrokerRevocationFixture(t, func(d *Deps) {
		d.PublicationBaseURL = origin
		d.AttestedIssuance = AttestedIssuanceConfig{Enabled: true, TrustDomain: "served.test"}
		d.EphemeralIssuance = EphemeralIssuanceConfig{Enabled: true, TrustDomain: "served.test",
			DefaultTTL: 5 * time.Minute, MaxTTL: 5 * time.Minute, ApprovalTTL: time.Minute, RequiredApprovals: 1}
		d.Protocols.SPIFFE = config.SPIFFEProtocol{Enabled: true, TenantID: servedTestTenant,
			TrustDomain: "served.test", SocketPath: filepath.Join(t.TempDir(), "w.sock")}
	})
	leafFromPEM := func(text string) []byte {
		block, _ := pem.Decode([]byte(text))
		if block == nil {
			t.Fatalf("no certificate in %q", text)
		}
		return block.Bytes
	}
	// The workload keys are kept so that the proof files can open a handshake.
	workloadKeys := map[string]*crypto.LockedSigner{}
	withOwnKey := func(name string, body map[string]any) map[string]any {
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Destroy)
		workloadKeys[name] = key
		body["public_key_pem"] = string(crypto.MarshalPublicKeyPEM(key.Public().DER))
		return body
	}
	proof := func(agent string) map[string]any {
		body := servedBrokerAgentIssueBody(t, h, owner, agent)
		delete(body, "agent_id")
		delete(body, "scopes")
		return withOwnKey(agent, body)
	}

	type kind struct {
		name   string
		ca     []byte
		leaf   []byte
		revoke func()
	}
	bulkRevoke := func(name, certificateID string) func() {
		return func() {
			status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates/bulk-revoke", owner, "revoke-"+name,
				map[string]any{"certificate_ids": []string{certificateID}, "reason": "keyCompromise"})
			if status != http.StatusOK {
				t.Fatalf("revoke %s: HTTP %d %s", name, status, raw)
			}
		}
	}
	var kinds []kind

	platformDER, _ := issueCR069Identity(t, h, h.tenant, "kinds.example.test")
	platformID := certificateIDByDER(t, h, platformDER)
	kinds = append(kinds, kind{name: "identity", ca: h.srv.caCertDER, leaf: platformDER, revoke: bulkRevoke("identity", platformID)})

	agent := servedBrokerIssue(t, h, owner, "kinds-broker", withOwnKey("broker", brokerBody), http.StatusCreated)
	kinds = append(kinds, kind{name: "broker", ca: h.srv.caCertDER, leaf: leafFromPEM(agent.CertificatePEM),
		revoke: bulkRevoke("broker", agent.CertificateID)})

	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/attested-issuance", owner, "kinds-attested", proof("attested"))
	var attested struct {
		CertificatePEM string `json:"certificate_pem"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &attested) != nil {
		t.Fatalf("attested issuance: HTTP %d %s", status, raw)
	}
	attestedDER := leafFromPEM(attested.CertificatePEM)
	kinds = append(kinds, kind{name: "attested", ca: h.srv.caCertDER, leaf: attestedDER,
		revoke: bulkRevoke("attested", certificateIDByDER(t, h, attestedDER))})

	ephemeralBody := proof("ephemeral")
	ephemeralBody["request_id"] = "kinds-ephemeral"
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "kinds-requester", "certs:request", "certs:read")
	approver := seedScopedTokenSubject(t, h.store, h.tenant, "kinds-approver", "certs:issue", "certs:read")
	pending := servedEphemeralIssue(t, h, requester, "kinds-pending", ephemeralBody, http.StatusAccepted)
	servedEphemeralApprove(t, h, approver, "kinds-approve", pending.ApprovalRequestID, pending.IntentDigest, http.StatusOK)
	ephemeral := servedEphemeralIssue(t, h, requester, "kinds-issue", ephemeralBody, http.StatusCreated)
	kinds = append(kinds, kind{name: "ephemeral", ca: h.srv.caCertDER, leaf: leafFromPEM(ephemeral.CertificatePEM),
		revoke: bulkRevoke("ephemeral", ephemeral.CertificateID)})

	workloadKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer workloadKey.Destroy()
	workloadKeys["workload"] = workloadKey
	svids, err := h.srv.protocols.spiffe.wl.FetchX509SVIDs(t.Context(), workloadKey.Public().DER, []string{"unix"})
	if err != nil || len(svids) != 1 {
		t.Fatalf("Workload API identity: %v", err)
	}
	revoker := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:revoke")
	kinds = append(kinds, kind{name: "workload", ca: svids[0].Bundle[0], leaf: svids[0].CertChain[0], revoke: func() {
		status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/workloads/identities/revoke", revoker, "revoke-workload",
			map[string]any{"spiffe_id": svids[0].SPIFFEID})
		if status != http.StatusOK {
			t.Fatalf("revoke workload: HTTP %d %s", status, raw)
		}
	}})

	proofDir := os.Getenv("TRSTCTL_REVOCATION_PROOF_DIR")
	for _, k := range kinds {
		info, err := certinfo.Inspect(k.leaf)
		if err != nil {
			t.Fatal(err)
		}
		if len(info.CRLDistributionPoints) != 1 || len(info.OCSPServers) != 1 || len(info.IssuingCertificateURL) != 1 {
			t.Fatalf("%s certificate names CRL=%v OCSP=%v issuer=%v", k.name, info.CRLDistributionPoints, info.OCSPServers, info.IssuingCertificateURL)
		}
		if status, served := secretsReq(t, h, http.MethodGet, strings.TrimPrefix(info.IssuingCertificateURL[0], origin), "", nil); status != http.StatusOK || crypto.VerifyLeafSignedByCA(k.leaf, served) != nil {
			t.Fatalf("%s issuer address: HTTP %d, not the signing CA", k.name, status)
		}
		check := func(stage string) (string, error) {
			status, der := secretsReq(t, h, http.MethodGet, strings.TrimPrefix(info.CRLDistributionPoints[0], origin), "", nil)
			if status != http.StatusOK {
				t.Fatalf("%s list at %s: HTTP %d", k.name, info.CRLDistributionPoints[0], status)
			}
			dir := t.TempDir()
			if proofDir != "" {
				dir = filepath.Join(proofDir, k.name, stage)
				if err := os.MkdirAll(dir, 0o700); err != nil { // #nosec G703 -- a folder that the person who runs this test names (CWE-22)
					t.Fatal(err)
				}
			}
			files := map[string][]byte{
				"ca.pem":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k.ca}),
				"leaf.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k.leaf}),
				"crl.pem":  pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}),
			}
			if key := workloadKeys[k.name]; key != nil && proofDir != "" {
				private, err := key.PrivateKeyPEM()
				if err != nil {
					t.Fatal(err)
				}
				files["key.pem"] = private
			}
			for name, content := range files {
				if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil { // #nosec G703 -- the test's own folder and fixed names (CWE-22)
					t.Fatal(err)
				}
			}
			out, err := exec.CommandContext(t.Context(), openssl, "verify", "-CAfile", filepath.Join(dir, "ca.pem"), // #nosec G204,G702 -- a fixed tool on files that this test wrote (CWE-78)
				"-CRLfile", filepath.Join(dir, "crl.pem"), "-crl_check", filepath.Join(dir, "leaf.pem")).CombinedOutput()
			return string(out), err
		}
		if out, err := check("good"); err != nil {
			t.Fatalf("%s before revocation: %v\n%s", k.name, err, out)
		}
		k.revoke()
		if err := h.srv.obHandler.(*issuanceDispatcher).publishCRL(t.Context(), h.tenant); err != nil {
			t.Fatal(err)
		}
		if out, err := check("revoked"); err == nil || !strings.Contains(out, "certificate revoked") {
			t.Fatalf("%s after revocation: %v\n%s", k.name, err, out)
		}
	}
}

func certificateIDByDER(t *testing.T, h *servedHarness, der []byte) string {
	t.Helper()
	const firstPage = "00000000-0000-0000-0000-000000000000"
	rows, err := h.store.ListCertificatesPage(t.Context(), h.tenant, firstPage, nil, 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if bytes.Equal(row.CertificateDER, der) {
			return row.ID
		}
	}
	t.Fatal("the certificate is not in the inventory")
	return ""
}

// Only a CA whose list is handed out by other means may sign an identity
// certificate without saying where its status is.
func TestNoServedPathSignsAnIdentityCertificateWithoutStatusAddresses(t *testing.T) {
	empty := regexp.MustCompile(`SignSVID(WithPreparation)?\([^\n]*RevocationPointers\{\}`)
	for _, root := range repotree.Trees(t, "..", "../../ee", "../../cmd") {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			source, err := os.ReadFile(path) // #nosec G304,G122 -- reads this repository's own sources (CWE-22)
			if err == nil && empty.Match(source) {
				t.Errorf("%s signs an identity certificate with no status addresses", path)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
