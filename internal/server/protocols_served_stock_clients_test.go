// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/testutil/openssltest"
)

// TestServedACMECertbotManualDNSIssueRenewRevoke is the INTEROP-001 served-path
// stock-client proof: certbot drives the assembled control-plane handler (server.Build)
// through DNS-01 issue, renew, and revoke. CI sets TRSTCTL_REQUIRE_CERTBOT=1, so the
// test cannot silently skip in the required conformance job.
func TestServedACMECertbotManualDNSIssueRenewRevoke(t *testing.T) {
	certbot, err := exec.LookPath("certbot")
	if err != nil {
		if os.Getenv("TRSTCTL_REQUIRE_CERTBOT") == "1" {
			t.Fatalf("TRSTCTL_REQUIRE_CERTBOT is set but certbot is not on PATH: %v", err)
		}
		t.Skip("certbot not on PATH; set TRSTCTL_REQUIRE_CERTBOT=1 in CI to make the stock ACME client mandatory")
	}

	dir := t.TempDir()
	certName := "trstctl-served-acme-certbot"
	domain := "certbot.served.test"
	recordsPath := filepath.Join(dir, "certbot-dns-records.tsv")
	hookLogPath := filepath.Join(dir, "certbot-hooks.log")
	hooksDir := filepath.Join(dir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil { // #nosec G301 -- fixture tree in a test tempdir; the mode is part of the fixture (CWE-276)
		t.Fatal(err)
	}
	authHook := filepath.Join(hooksDir, "auth.sh")
	cleanupHook := filepath.Join(hooksDir, "cleanup.sh")
	servedWriteExecutable(t, authHook, servedCertbotAuthHookScript())
	servedWriteExecutable(t, cleanupHook, servedCertbotCleanupHookScript())

	const dnsWebhookToken = "certbot-aud73-webhook-token" // #nosec G101 -- fabricated test-only webhook credential (CWE-798)
	const eabKeyID = "certbot-aud73-publisher"
	eabKey := bytes.Repeat([]byte{0x51}, 32)
	dns := newServedDNSWebhookFixture(t, dnsWebhookToken)
	validators := acmesrv.Validators{
		DNS01: acmesrv.DNS01Validator{Resolver: servedCertbotDNSResolver{recordsPath: recordsPath}},
	}
	h := newServedHarness(t,
		config.Protocols{
			ACME: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
			ACMEEAB: config.ACMEExternalAccountBinding{Required: true, Keys: []config.ACMEExternalAccountBindingKey{{
				KeyID: eabKeyID, HMACKey: eabKey, AllowedIdentifiers: []string{domain},
			}}},
		},
		withSecretsEnabled(t, nil),
		func(d *Deps) { d.ACMEValidators = &validators },
		withDNS01LoopbackEgress,
	)
	startServedOutboxPump(t, h.srv)
	seedServedCertbotDNSPolicyAUD73(t, h, dns, domain, dnsWebhookToken)
	if !protoContains(h.srv.ServedProtocols(), "acme") {
		t.Fatal("ACME is not reported as served")
	}

	// certbot insists on HTTPS for non-local ACME directories. This TLS server wraps
	// the same assembled handler as h.ts, so the protocol path is still server.Build.
	ts := httptest.NewTLSServer(h.srv.Handler())
	t.Cleanup(ts.Close)
	caFile := filepath.Join(dir, "served-acme-https-ca.pem")
	servedWriteTLSCertPEM(t, caFile, ts)

	configDir := filepath.Join(dir, "config")
	workDir := filepath.Join(dir, "work")
	logsDir := filepath.Join(dir, "logs")
	for _, p := range []string{configDir, workDir, logsDir} {
		if err := os.MkdirAll(p, 0o755); err != nil { // #nosec G301 -- fixture tree in a test tempdir; the mode is part of the fixture (CWE-276)
			t.Fatal(err)
		}
	}
	issueLogPath := filepath.Join(dir, "certbot-issue.log")
	renewLogPath := filepath.Join(dir, "certbot-renew.log")
	revokeLogPath := filepath.Join(dir, "certbot-revoke.log")
	letsEncryptLogPath := filepath.Join(logsDir, "letsencrypt.log")
	liveDir := filepath.Join(configDir, "live", certName)
	certPath := filepath.Join(liveDir, "cert.pem")
	fullchainPath := filepath.Join(liveDir, "fullchain.pem")
	renewalPath := filepath.Join(configDir, "renewal", certName+".conf")
	t.Cleanup(func() {
		servedArchiveExistingConformanceTranscripts(t, "served-acme-certbot", caFile, recordsPath,
			hookLogPath, issueLogPath, renewLogPath, revokeLogPath, letsEncryptLogPath,
			certPath, fullchainPath, renewalPath)
	})

	env := append(os.Environ(),
		"REQUESTS_CA_BUNDLE="+caFile,
		"SSL_CERT_FILE="+caFile,
		"TRSTCTL_CERTBOT_RECORDS="+recordsPath,
		"TRSTCTL_CERTBOT_HOOK_LOG="+hookLogPath,
	)
	commonArgs := []string{
		"--server", ts.URL + "/directory",
		"--config-dir", configDir,
		"--work-dir", workDir,
		"--logs-dir", logsDir,
		"--non-interactive",
	}

	servedRunExternalClient(t, certbot, append([]string{
		"certonly",
		"--manual",
		"--preferred-challenges", "dns",
		"--manual-auth-hook", authHook,
		"--manual-cleanup-hook", cleanupHook,
		"--agree-tos",
		"--email", "acme-stock-client@example.com",
		"--no-eff-email",
		"--eab-kid", eabKeyID,
		"--eab-hmac-key", base64.RawURLEncoding.EncodeToString(eabKey),
		"--cert-name", certName,
		"-d", domain,
	}, commonArgs...), env, issueLogPath)
	servedAssertCertbotIssuedDomain(t, certPath, domain)

	servedRunExternalClient(t, certbot, append([]string{
		"renew",
		"--force-renewal",
		"--cert-name", certName,
		"--preferred-challenges", "dns",
		"--manual-auth-hook", authHook,
		"--manual-cleanup-hook", cleanupHook,
		"--no-random-sleep-on-renew",
	}, commonArgs...), env, renewLogPath)
	servedAssertCertbotIssuedDomain(t, certPath, domain)
	servedAssertCertbotDNSProofAUD73(t, dns, recordsPath, hookLogPath, domain, 2)

	leafDER := servedReadPEMCert(t, certPath)
	if err := crypto.VerifyLeafSignedByCA(leafDER, caCertDER(t, h.caPEM)); err != nil {
		t.Fatalf("certbot-issued served ACME cert does not verify against served CA: %v", err)
	}
	if !h.hasEvent(t, "certificate.recorded") {
		t.Error("no certificate.recorded event after certbot issuance")
	}

	servedRunExternalClient(t, certbot, append([]string{
		"revoke",
		"--cert-path", certPath,
		"--reason", "keycompromise",
		"--no-delete-after-revoke",
	}, commonArgs...), env, revokeLogPath)
	if st := servedOCSPStatus(t, h.srv, h.tenant, leafDER, h.caPEM); st != "revoked" {
		t.Fatalf("certbot ACME revoke did not feed served OCSP: status = %q, want revoked", st)
	}

	servedArchiveConformanceTranscripts(t, "served-acme-certbot", caFile, recordsPath,
		hookLogPath, issueLogPath, renewLogPath, revokeLogPath, certPath, fullchainPath, renewalPath)
}

func seedServedCertbotDNSPolicyAUD73(t *testing.T, h *servedHarness, dns *servedDNSWebhookFixture, domain, bearerToken string) string {
	t.Helper()
	const zone = "served.test"
	if domain != zone && !strings.HasSuffix(domain, "."+zone) {
		t.Fatalf("Certbot domain %q is outside required test zone %q", domain, zone)
	}
	// The secret and provider policies belong to a live tenant epoch. API-token
	// fixtures alone authenticate a caller but do not create that event-sourced
	// lifecycle root, so assemble it before either production mutation.
	registerServedTenant(t, h, "Certbot DNS policy tenant")
	token := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write", "secrets:read", "secrets:write", "egress:private")
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", token, map[string]any{
		"name":  "dns/certbot-aud73/bearer-token",
		"value": bearerToken,
	})
	if status != http.StatusCreated {
		t.Fatalf("create Certbot DNS webhook secret: status %d body %s", status, body)
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/acme/dns-01/provider-configs", token, map[string]any{
		"name":     "certbot-aud73-webhook",
		"provider": "webhook",
		"zone":     zone,
		"credential_refs": map[string]any{ // #nosec G101 -- fabricated secret reference, never raw credential material (CWE-798)
			"bearer_token_ref": "secret://dns/certbot-aud73/bearer-token",
		},
		"config": map[string]any{
			"endpoint": dns.URL(),
		},
		"allowed_methods":        []string{acmesrv.ChallengeDNS01},
		"allow_wildcards":        false,
		"allow_private_endpoint": true,
		"private_egress_cidrs":   []string{serviceNowSinkCIDR(t, dns.URL())},
	})
	if status != http.StatusCreated {
		t.Fatalf("create Certbot DNS-01 provider policy: status %d body %s", status, body)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode Certbot DNS-01 provider policy: %v body=%s", err, body)
	}
	if created.ID == "" {
		t.Fatalf("Certbot DNS-01 provider policy returned no id: %s", body)
	}
	t.Cleanup(func() {
		cleanupStatus, cleanupBody := secretsReq(t, h, http.MethodDelete,
			"/api/v1/acme/dns-01/provider-configs/"+url.PathEscape(created.ID), token, nil)
		if cleanupStatus != http.StatusNoContent {
			t.Errorf("delete Certbot DNS-01 provider policy: status %d body %s", cleanupStatus, cleanupBody)
		}
	})
	methods, constrained, err := h.srv.acmeDNS01.AllowedMethods(context.Background(), h.tenant, domain)
	if err != nil {
		t.Fatalf("read Certbot DNS-01 provider policy: %v", err)
	}
	if !constrained || len(methods) != 1 || methods[0] != acmesrv.ChallengeDNS01 {
		t.Fatalf("Certbot DNS-01 provider policy = constrained %t methods %v, want dns-01 only", constrained, methods)
	}
	return created.ID
}

func servedAssertCertbotDNSProofAUD73(t *testing.T, dns *servedDNSWebhookFixture, recordsPath, hookLogPath, domain string, minimumAuthorizations int) {
	t.Helper()
	records, err := os.ReadFile(recordsPath) // #nosec G304 -- test reads its own tempdir fixture (CWE-22)
	if err != nil {
		t.Fatalf("read Certbot DNS records: %v", err)
	}
	hooks, err := os.ReadFile(hookLogPath) // #nosec G304 -- test reads its own tempdir fixture (CWE-22)
	if err != nil {
		t.Fatalf("read Certbot hook log: %v", err)
	}
	wantName := acmesrv.DNS01RecordName(domain)
	var proofs [][2]string
	for _, line := range strings.Split(strings.TrimSpace(string(records)), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 2 || fields[0] != wantName || fields[1] == "" {
			t.Fatalf("invalid Certbot DNS record proof %q for %s", line, wantName)
		}
		proofs = append(proofs, [2]string{fields[0], fields[1]})
	}
	var authCount, cleanupCount int
	for _, line := range strings.Split(strings.TrimSpace(string(hooks)), "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 3 && fields[0] == "auth" && fields[1] == wantName && fields[2] != "":
			authCount++
		case len(fields) == 2 && fields[0] == "cleanup" && fields[1] == wantName:
			cleanupCount++
		default:
			t.Fatalf("invalid Certbot hook proof %q for %s", line, wantName)
		}
	}
	if authCount < minimumAuthorizations || cleanupCount != authCount || len(proofs) != authCount {
		t.Fatalf("Certbot DNS proof counts = records %d auth %d cleanup %d, want at least %d matched cycles",
			len(proofs), authCount, cleanupCount, minimumAuthorizations)
	}
	for _, proof := range proofs {
		dns.assertPresentedAndCleaned(t, proof[0], proof[1])
	}
}

// TestServedESTLibestSimpleEnroll proves the required libest estclient job reaches
// the mounted EST route, not the package-level EST server. It performs a real
// simpleenroll with a Bearer API token and verifies the issued cert against the served
// signer-backed CA.
func TestServedESTLibestSimpleEnroll(t *testing.T) {
	bin := os.Getenv("EST_LIBEST")
	if bin == "" {
		if os.Getenv("TRSTCTL_REQUIRE_LIBEST") == "1" || os.Getenv("TRSTCTL_REQUIRE_ESTCLIENT") == "1" {
			t.Fatal("EST_LIBEST is not set; CI must provide the pinned libest estclient")
		}
		t.Skip("EST_LIBEST not set; set TRSTCTL_REQUIRE_LIBEST=1 in CI to make libest mandatory")
	}
	if _, err := exec.LookPath(bin); err != nil {
		t.Fatalf("EST_LIBEST=%q is not executable: %v", bin, err)
	}

	h := newOperatingServedHarness(t, config.Protocols{
		EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	})
	if !protoContains(h.srv.ServedProtocols(), "est") {
		t.Fatal("EST is not reported as served")
	}
	token := seedAPIToken(t, h.store, servedTestTenant)

	ts := httptest.NewTLSServer(h.srv.Handler())
	t.Cleanup(ts.Close)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "served-est-https-ca.pem")
	servedWriteTLSCertPEM(t, caFile, ts)
	host, port := servedSplitHostPort(t, ts.URL)
	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logOut := filepath.Join(dir, "libest-simpleenroll.log")

	cmd := exec.Command(bin, // #nosec G204 G702 -- test executes a fixed local tool or fixture it built itself (CWE-78)
		"-e",
		"-s", host,
		"-p", port,
		"-o", outDir,
		"--auth-token", token,
		"--common-name", "libest-served-device",
		"-v",
	)
	cmd.Env = append(os.Environ(), "EST_OPENSSL_CACERT="+caFile)
	out, err := cmd.CombinedOutput()
	safeOut := bytes.ReplaceAll(out, []byte(token), []byte("[REDACTED]"))
	safeOut = bytes.ReplaceAll(safeOut, []byte(base64.StdEncoding.EncodeToString([]byte(token))), []byte("[REDACTED]"))
	leaked := !bytes.Equal(out, safeOut)
	if werr := os.WriteFile(logOut, safeOut, 0o600); werr != nil { // #nosec G703 -- test path inside its own tempdir/checkout (CWE-22)
		t.Fatalf("write libest log: %v", werr)
	}
	if leaked {
		t.Fatal("libest output attempted to expose the Bearer credential; use the checksum-pinned redacted build")
	}
	if err != nil {
		t.Fatalf("libest estclient simpleenroll failed against served EST endpoint: %v\n%s", err, safeOut)
	}
	p7Path := filepath.Join(outDir, "cert-0-0.pkcs7")
	gotB64, err := os.ReadFile(p7Path) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("libest estclient did not write %s: %v\n%s", p7Path, err, safeOut)
	}
	p7, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(gotB64)))
	if err != nil {
		t.Fatalf("libest simpleenroll output is not base64 PKCS#7: %v\n%s", err, gotB64)
	}
	certs, err := crypto.CertsFromPKCS7(p7)
	if err != nil || len(certs) == 0 {
		t.Fatalf("libest simpleenroll output carries no certificate: %v", err)
	}
	if err := crypto.VerifyLeafSignedByCA(certs[0], caCertDER(t, h.caPEM)); err != nil {
		t.Fatalf("libest-issued served EST cert does not verify against served CA: %v", err)
	}
	if !h.hasEvent(t, "certificate.recorded") {
		t.Error("no certificate.recorded event after libest simpleenroll")
	}
	servedArchiveConformanceTranscripts(t, "served-est-libest", caFile, p7Path, logOut)
}

// TestServedSCEPSSCEPClientEnrollment proves stock sscep drives /scep on the
// assembled control-plane handler, with PKIOperation request/response transcripts
// captured from the served path.
func TestServedSCEPSSCEPClientEnrollment(t *testing.T) {
	sscep, err := exec.LookPath("sscep")
	if err != nil {
		if os.Getenv("TRSTCTL_REQUIRE_SSCEP") == "1" {
			t.Fatalf("TRSTCTL_REQUIRE_SSCEP is set but sscep is not on PATH: %v", err)
		}
		t.Skip("sscep not on PATH; set TRSTCTL_REQUIRE_SSCEP=1 in CI to make the external SCEP client mandatory")
	}

	intuneCfg, challenge := servedSCEPIntuneChallenge(t, "sscep-served-device")
	h := newOperatingServedHarness(t, config.Protocols{
		SCEP:                config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		SCEPIntuneChallenge: intuneCfg,
	})
	if !protoContains(h.srv.ServedProtocols(), "scep") {
		t.Fatal("SCEP is not reported as served")
	}
	recorder := newServedSCEPTranscriptRecorder(t.TempDir(), h.srv.Handler())
	ts := httptest.NewServer(recorder)
	t.Cleanup(ts.Close)

	_, clientKey, csrDER := newSCEPClientWithChallenge(t, "sscep-served-device", challenge)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "sscep-ca.crt")
	clientKeyFile := servedWritePEMFile(t, dir, "sscep-client.key", "PRIVATE KEY", clientKey)
	csrFile := servedWritePEMFile(t, dir, "sscep-client.csr", "CERTIFICATE REQUEST", csrDER)
	issuedFile := filepath.Join(dir, "sscep-issued.crt")
	selfSignedFile := filepath.Join(dir, "sscep-selfsigned.crt")
	getCALog := filepath.Join(dir, "sscep-getca.log")
	enrollLog := filepath.Join(dir, "sscep-enroll.log")
	scepURL := ts.URL + "/scep/pkiclient.exe"

	getCA := exec.Command(sscep, "getca", // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
		"-u", scepURL,
		"-c", caFile,
		"-F", "sha256",
		"-v",
	)
	getCAOut, err := getCA.CombinedOutput()
	if werr := os.WriteFile(getCALog, getCAOut, 0o600); werr != nil {
		t.Fatalf("write sscep getca log: %v", werr)
	}
	if err != nil {
		t.Fatalf("sscep getca failed against served SCEP endpoint: %v\n%s", err, getCAOut)
	}
	servedIssuerDER := caCertDER(t, h.caPEM)
	caFiles, err := servedDiscoverSSCEPGetCACertFiles(caFile, servedIssuerDER)
	if err != nil {
		t.Fatalf("classify sscep GetCACert output: %v\n%s", err, getCAOut)
	}

	enroll := exec.Command(sscep, "enroll", // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
		"-u", scepURL,
		"-c", caFiles.RAPath,
		"-e", caFiles.EncPath,
		"-k", clientKeyFile,
		"-r", csrFile,
		"-l", issuedFile,
		"-L", selfSignedFile,
		"-E", "aes256",
		"-S", "sha256",
		"-t", "1",
		"-n", "1",
		"-v",
	)
	enrollOut, err := enroll.CombinedOutput()
	if werr := os.WriteFile(enrollLog, enrollOut, 0o600); werr != nil {
		t.Fatalf("write sscep enroll log: %v", werr)
	}
	if err != nil {
		t.Fatalf("sscep enroll failed against served SCEP endpoint: %v\n%s", err, enrollOut)
	}
	issuedDER := servedReadCertificateFile(t, issuedFile)
	if err := crypto.VerifyLeafSignedByCA(issuedDER, servedIssuerDER); err != nil {
		t.Fatalf("sscep-issued served SCEP cert does not verify against served CA: %v", err)
	}
	if !h.hasEvent(t, "certificate.recorded") {
		t.Error("no certificate.recorded event after sscep enrollment")
	}

	pkiReq, pkiResp := recorder.pkioOperationFiles(t)
	transcriptPaths := append([]string(nil), caFiles.AllPaths...)
	transcriptPaths = append(transcriptPaths, issuedFile, selfSignedFile, getCALog, enrollLog, pkiReq, pkiResp)
	servedArchiveConformanceTranscripts(t, "served-scep-sscep", transcriptPaths...)
}

// TestServedCMPOpenSSLClientP10CREnrollment proves stock OpenSSL cmp enrolls against
// the mounted /cmp endpoint on the assembled control-plane handler.
func TestServedCMPOpenSSLClientP10CREnrollment(t *testing.T) {
	ossl := openssltest.RequireCMP(t)

	// Served CMP now requires the PKIMessage protection identity to chain to a
	// configured anchor, so build the client FIRST and hand the deployment its
	// certificate as the anchor. The fixture is self-signed, so it is its own
	// anchor — which is what a deployment enrolling this device would configure.
	clientCert, clientKey, csrDER := newSCEPClient(t, "openssl-cmp-served-device")

	h := newOperatingServedHarness(t, config.Protocols{
		CMP:                      config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, clientCert),
	})
	if !protoContains(h.srv.ServedProtocols(), "cmp") {
		t.Fatal("CMP is not reported as served")
	}

	dir := t.TempDir()
	caFile := filepath.Join(dir, "served-cmp-ca.pem")
	if err := os.WriteFile(caFile, h.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	raFile := servedWritePEMFile(t, dir, "served-cmp-ra.pem", "CERTIFICATE", h.srv.protoRA.Identity().CMPSignCertDER)
	clientCertFile := servedWritePEMFile(t, dir, "client.pem", "CERTIFICATE", clientCert)
	clientKeyFile := servedWritePEMFile(t, dir, "client.key", "PRIVATE KEY", clientKey)
	csrFile := servedWritePEMFile(t, dir, "client.csr", "CERTIFICATE REQUEST", csrDER)
	reqOut := filepath.Join(dir, "openssl-cmp-p10cr-request.der")
	rspOut := filepath.Join(dir, "openssl-cmp-p10cr-response.der")
	certOut := filepath.Join(dir, "openssl-cmp-issued.pem")
	logOut := filepath.Join(dir, "openssl-cmp.log")

	cmd := exec.Command(ossl, "cmp", // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
		"-config", "",
		"-cmd", "p10cr",
		"-server", h.ts.URL,
		"-path", "/cmp",
		"-csr", csrFile,
		"-cert", clientCertFile,
		"-key", clientKeyFile,
		"-extracerts", clientCertFile,
		// C0153/C0156: the response is protected by a CA-issued certificate, so
		// the stock client checks it against the CA it trusts, key usage included.
		"-trusted", caFile,
		"-disable_confirm",
		"-certout", certOut,
		"-reqout", reqOut,
		"-rspout", rspOut,
		"-batch",
		"-verbosity", "7",
	)
	out, err := cmd.CombinedOutput()
	if werr := os.WriteFile(logOut, out, 0o600); werr != nil {
		t.Fatalf("write openssl cmp log: %v", werr)
	}
	if err != nil {
		t.Fatalf("openssl cmp p10cr enrollment failed against served CMP endpoint: %v\n%s", err, out)
	}
	for _, p := range []string{reqOut, rspOut, certOut} {
		if stat, err := os.Stat(p); err != nil {
			t.Fatalf("openssl cmp did not write %s: %v\n%s", p, err, out)
		} else if stat.Size() == 0 {
			t.Fatalf("openssl cmp wrote empty %s\n%s", p, out)
		}
	}
	issuedDER := servedReadPEMCert(t, certOut)
	if err := crypto.VerifyLeafSignedByCA(issuedDER, caCertDER(t, h.caPEM)); err != nil {
		t.Fatalf("openssl-cmp-issued served CMP cert does not verify against served CA: %v", err)
	}
	if !h.hasEvent(t, "certificate.recorded") {
		t.Error("no certificate.recorded event after OpenSSL CMP enrollment")
	}
	servedArchiveConformanceTranscripts(t, "served-cmp-openssl-p10cr", caFile, raFile, reqOut, rspOut, certOut, logOut)
}

type servedCertbotDNSResolver struct {
	recordsPath string
}

func (r servedCertbotDNSResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	wantName := strings.TrimSuffix(name, ".")
	deadline := time.NewTimer(15 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if vals := r.lookupTXTOnce(wantName); len(vals) > 0 {
			return vals, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return nil, fmt.Errorf("no certbot DNS-01 TXT record for %s", wantName)
		case <-tick.C:
		}
	}
}

func (r servedCertbotDNSResolver) lookupTXTOnce(wantName string) []string {
	b, err := os.ReadFile(r.recordsPath)
	if err != nil {
		return nil
	}
	var vals []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 || parts[0] != wantName {
			continue
		}
		vals = append(vals, parts[1])
	}
	return vals
}

func servedCertbotAuthHookScript() string {
	return `#!/bin/sh
set -eu
: "${TRSTCTL_CERTBOT_RECORDS:?missing records path}"
: "${TRSTCTL_CERTBOT_HOOK_LOG:?missing hook log path}"
name="_acme-challenge.${CERTBOT_DOMAIN}"
printf '%s\t%s\n' "$name" "$CERTBOT_VALIDATION" >> "$TRSTCTL_CERTBOT_RECORDS"
printf 'auth %s %s\n' "$name" "$CERTBOT_VALIDATION" >> "$TRSTCTL_CERTBOT_HOOK_LOG"
`
}

func servedCertbotCleanupHookScript() string {
	return `#!/bin/sh
set -eu
: "${TRSTCTL_CERTBOT_HOOK_LOG:?missing hook log path}"
printf 'cleanup _acme-challenge.%s\n' "$CERTBOT_DOMAIN" >> "$TRSTCTL_CERTBOT_HOOK_LOG"
`
}

func servedWriteExecutable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil { // #nosec G306 -- fixture file in a test tempdir; the mode is part of the fixture (CWE-276)
		t.Fatalf("write executable %s: %v", path, err)
	}
}

func servedWriteTLSCertPEM(t *testing.T, path string, ts *httptest.Server) {
	t.Helper()
	if len(ts.TLS.Certificates) == 0 || len(ts.TLS.Certificates[0].Certificate) == 0 {
		t.Fatal("httptest TLS server has no certificate")
	}
	der := ts.TLS.Certificates[0].Certificate[0]
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write TLS cert PEM: %v", err)
	}
}

func servedRunExternalClient(t *testing.T, bin string, args, env []string, logPath string) {
	t.Helper()
	cmd := exec.Command(bin, args...) // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if werr := os.WriteFile(logPath, out, 0o600); werr != nil {
		t.Fatalf("write external client log: %v", werr)
	}
	if err != nil {
		t.Fatalf("%s %s failed: %v\n%s", bin, strings.Join(args, " "), err, out)
	}
}

func servedAssertCertbotIssuedDomain(t *testing.T, certPath, domain string) {
	t.Helper()
	info, err := certinfo.Inspect(servedReadPEMCert(t, certPath))
	if err != nil {
		t.Fatalf("inspect certbot certificate: %v", err)
	}
	if !protoContains(info.DNSNames, domain) {
		t.Fatalf("certbot certificate DNSNames=%v, missing %q", info.DNSNames, domain)
	}
}

func servedReadPEMCert(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("read cert %s: %v", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("%s is not a certificate PEM", path)
	}
	return block.Bytes
}

func servedReadCertificateFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if block, _ := pem.Decode(raw); block != nil && block.Type == "CERTIFICATE" {
		return block.Bytes
	}
	return raw
}

func servedWritePEMFile(t *testing.T, dir, name, typ string, der []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func servedSplitHostPort(t *testing.T, rawURL string) (host, port string) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse test server URL %q: %v", rawURL, err)
	}
	host, port, err = net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("cannot split host:port from %q: %v", rawURL, err)
	}
	return host, port
}

type servedSCEPTranscriptRecorder struct {
	mu      sync.Mutex
	dir     string
	handler http.Handler
	pkiReq  string
	pkiResp string
}

func newServedSCEPTranscriptRecorder(dir string, handler http.Handler) *servedSCEPTranscriptRecorder {
	return &servedSCEPTranscriptRecorder{dir: dir, handler: handler}
}

func (r *servedSCEPTranscriptRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	var requestDER []byte
	if req.URL.Query().Get("operation") == "PKIOperation" {
		if req.Method == http.MethodPost {
			requestDER, _ = io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(requestDER))
		} else if msg := req.URL.Query().Get("message"); msg != "" {
			requestDER, _ = base64.StdEncoding.DecodeString(msg)
		}
	}
	rw := &servedRecordingResponseWriter{ResponseWriter: w}
	r.handler.ServeHTTP(rw, req)
	if req.URL.Query().Get("operation") != "PKIOperation" || len(requestDER) == 0 || len(rw.body.Bytes()) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	reqPath := filepath.Join(r.dir, "sscep-pkioperation-request.der")
	respPath := filepath.Join(r.dir, "sscep-pkioperation-response.der")
	if err := os.WriteFile(reqPath, requestDER, 0o600); err == nil { // #nosec G703 -- test path inside its own tempdir/checkout (CWE-22)
		r.pkiReq = reqPath
	}
	if err := os.WriteFile(respPath, rw.body.Bytes(), 0o600); err == nil {
		r.pkiResp = respPath
	}
}

func (r *servedSCEPTranscriptRecorder) pkioOperationFiles(t *testing.T) (string, string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range []string{r.pkiReq, r.pkiResp} {
		if p == "" {
			t.Fatalf("sscep enrollment did not produce a captured PKIOperation transcript")
		}
		if stat, err := os.Stat(p); err != nil {
			t.Fatalf("captured PKIOperation transcript %s is missing: %v", p, err)
		} else if stat.Size() == 0 {
			t.Fatalf("captured PKIOperation transcript %s is empty", p)
		}
	}
	return r.pkiReq, r.pkiResp
}

type servedRecordingResponseWriter struct {
	http.ResponseWriter
	body bytes.Buffer
}

func (w *servedRecordingResponseWriter) Write(p []byte) (int, error) {
	_, _ = w.body.Write(p)
	return w.ResponseWriter.Write(p)
}

func servedArchiveConformanceTranscripts(t *testing.T, prefix string, paths ...string) {
	t.Helper()
	dstDir := os.Getenv("TRSTCTL_INTEROP_TRANSCRIPT_DIR")
	if dstDir == "" {
		return
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil { // #nosec G301 G703 -- fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276)
		t.Fatalf("create transcript archive dir: %v", err)
	}
	for _, src := range paths {
		servedArchiveOneTranscript(t, dstDir, prefix, src)
	}
}

func servedArchiveExistingConformanceTranscripts(t *testing.T, prefix string, paths ...string) {
	t.Helper()
	dstDir := os.Getenv("TRSTCTL_INTEROP_TRANSCRIPT_DIR")
	if dstDir == "" {
		return
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil { // #nosec G301 G703 -- fixture tree in a test tempdir; the mode is part of the fixture (CWE-22, CWE-276)
		t.Fatalf("create transcript archive dir: %v", err)
	}
	for _, src := range paths {
		if src == "" {
			continue
		}
		if stat, err := os.Stat(src); err != nil || stat.Size() == 0 {
			continue
		}
		servedArchiveOneTranscript(t, dstDir, prefix, src)
	}
}

func servedArchiveOneTranscript(t *testing.T, dstDir, prefix, src string) {
	t.Helper()
	in, err := os.Open(src) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("open transcript %s: %v", src, err)
	}
	defer func() { _ = in.Close() }()
	dst := filepath.Join(dstDir, prefix+"-"+filepath.Base(src))
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 G703 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatalf("create archived transcript %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy transcript %s: %v", src, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close archived transcript %s: %v", dst, err)
	}
}
