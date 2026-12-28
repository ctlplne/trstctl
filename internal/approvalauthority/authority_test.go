// SPDX-License-Identifier: BUSL-1.1

package approvalauthority

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

const (
	purposeCASign   int32 = 1
	purposeCodeSign int32 = 4
)

// askingKey is a CA key whose every signature needs the authority's token, as a
// dual-control key in the signer does.
type askingKey struct {
	*crypto.LockedSigner
	handle  string
	purpose int32
	ask     func(crypto.SignIntent) ([]byte, error)
	verify  *crypto.SignAuthorizer
}

func (k askingKey) SignDigest(digest []byte, options crypto.SignOptions) ([]byte, error) {
	return k.SignDigestOfMessage(nil, digest, options)
}

func (k askingKey) SignDigestOfMessage(message, digest []byte, options crypto.SignOptions) ([]byte, error) {
	intent := crypto.SignIntent{KeyHandle: k.handle, Purpose: k.purpose, Hash: options.Hash, Padding: options.RSAPadding, Digest: digest}.WithMessage(message)
	token, err := k.ask(intent)
	if err != nil {
		return nil, err
	}
	if !k.verify.Verify(intent, token) {
		return nil, errors.New("the signer would refuse this token")
	}
	return k.LockedSigner.SignDigest(digest, options)
}

type fixture struct {
	dir        string
	authority  *Authority
	authorizer *crypto.SignAuthorizer
	ca         askingKey
	caDER      []byte
}

func newLocked(t *testing.T) *crypto.LockedSigner {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return key
}

const testRules = `version: 1
mode: enforce
reviewed_by: a PKI administrator
first_start:
  until: %UNTIL%
  self_signed_ca_keys: [issuing-ca]
rules:
  - {name: web, allow: certificate, keys: [issuing-ca], dns: ["*.apps.example.test"], usages: [server, client], max_lifetime: 90d, per_hour: 2}
  - {name: crl, allow: revocation_list, keys: [issuing-ca], max_lifetime: 7d}
  - {name: ocsp, allow: status_answer, keys: [issuing-ca], max_lifetime: 24h}
  - {name: responder, allow: status_responder, keys: [issuing-ca], max_lifetime: 90d}
  - {name: ssh, allow: ssh_certificate, keys: [ssh-ca], principals: [deploy, "app-*"], max_lifetime: 24h}
  - {name: tokens, allow: identity_token, keys: [spiffe-jwt-ca], subjects: ["spiffe://example.test/*"], max_lifetime: 1h}
  - {name: releases, allow: code_signature, keys: [release-signing]}
`

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	if err := Init(InitOptions{Dir: dir, Address: "127.0.0.1:1", Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	rules := strings.Replace(testRules, "%UNTIL%", time.Now().Add(time.Hour).UTC().Format(time.RFC3339), 1)
	writeRules(t, dir, rules)
	authorizer, err := crypto.NewSignAuthorizer([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authorizer.Destroy)
	f := &fixture{dir: dir, authorizer: authorizer}
	f.open(t)
	f.ca = askingKey{LockedSigner: newLocked(t), handle: "issuing-ca", purpose: purposeCASign, ask: f.ask, verify: authorizer}
	if f.caDER, err = crypto.SelfSignedCACert(f.ca, "Test Issuing CA", 24*time.Hour); err != nil {
		t.Fatalf("first start's own CA certificate: %v", err)
	}
	return f
}

func writeRules(t *testing.T, dir, rules string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, RulesFile), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) open(t *testing.T) {
	t.Helper()
	authority, err := Open(Options{Dir: f.dir, Authorizer: f.authorizer})
	if err != nil {
		t.Fatal(err)
	}
	f.authority = authority
	t.Cleanup(func() { _ = authority.Close() })
}

func (f *fixture) ask(intent crypto.SignIntent) ([]byte, error) {
	answer, err := f.authority.Decide(NewRequest(intent))
	if err != nil {
		return nil, err
	}
	if !answer.Approved {
		return nil, errors.New(answer.Reason)
	}
	return answer.Token, nil
}

func (f *fixture) leaf(t *testing.T, name string, ttl time.Duration) error {
	t.Helper()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: name, DNSNames: []string{name}}, newLocked(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = crypto.SignLeafFromCSR(f.caDER, f.ca, csr, ttl)
	return err
}

func refused(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("answer = %v, want a refusal that says %q", err, want)
	}
}

func TestCertificatesAreHeldToNamesLifetimeAndCount(t *testing.T) {
	f := newFixture(t)
	if err := f.leaf(t, "one.apps.example.test", time.Hour); err != nil {
		t.Fatal(err)
	}
	refused(t, f.leaf(t, "one.bank.example", time.Hour), "DNS name one.bank.example is not allowed")
	refused(t, f.leaf(t, "two.apps.example.test", 3000*time.Hour), "longer than")
	if err := f.leaf(t, "two.apps.example.test", time.Hour); err != nil {
		t.Fatal(err)
	}
	refused(t, f.leaf(t, "three.apps.example.test", time.Hour), "its limit")

	// The count survives a restart: it is read back from the log.
	_ = f.authority.Close()
	f.open(t)
	refused(t, f.leaf(t, "four.apps.example.test", time.Hour), "its limit")

	f.ca.handle = "another-key"
	refused(t, f.leaf(t, "one.apps.example.test", time.Hour), "key another-key is not one of its keys")
}

func TestStatusAnswersRevocationListsAndOtherKindsAreRead(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC()
	if _, err := crypto.CreateCRL(f.caDER, f.ca, nil, 1, now, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, err := crypto.CreateCRL(f.caDER, f.ca, nil, 2, now, now.Add(30*24*time.Hour))
	refused(t, err, "longer than")
	if _, err := crypto.SignOCSPResponse(f.caDER, f.ca, crypto.OCSPGood, "0a", now, now.Add(time.Hour), time.Time{}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := crypto.CreateOCSPResponderCertificate(f.caDER, f.ca, newLocked(t), "responder", now, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}

	_, public, err := crypto.GenerateSSHClientKey("subject")
	if err != nil {
		t.Fatal(err)
	}
	ssh := f.ca
	ssh.handle = "ssh-ca"
	certificate := crypto.SSHCertParams{SubjectPublicKey: public, KeyID: "k", Principals: []string{"deploy"},
		CertType: crypto.SSHUserCert, ValidAfter: now, ValidBefore: now.Add(time.Hour)}
	if _, err := crypto.SignSSHCertificate(ssh, certificate); err != nil {
		t.Fatal(err)
	}
	certificate.Principals = []string{"root"}
	_, err = crypto.SignSSHCertificate(ssh, certificate)
	refused(t, err, "principal root is not allowed")

	token := f.ca
	token.handle = "spiffe-jwt-ca"
	claims := map[string]any{"sub": "spiffe://example.test/web", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	if _, err := crypto.SignJWT(token, "kid", claims); err != nil {
		t.Fatal(err)
	}
	claims["sub"] = "spiffe://other.example/web"
	_, err = crypto.SignJWT(token, "kid", claims)
	refused(t, err, "subject spiffe://other.example/web is not allowed")

	// A code signature is allowed by key: what was hashed cannot be read.
	code := f.ca
	code.handle, code.purpose = "release-signing", purposeCodeSign
	if _, err := code.SignDigest(crypto.SHA256Sum([]byte("artifact")), crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}

	// What cannot be read is refused, whatever the key.
	_, err = f.ca.SignDigest(crypto.SHA256Sum([]byte("unseen")), crypto.SignOptions{Hash: crypto.SHA256})
	refused(t, err, "does not show the content")
	_, err = crypto.SignMessage(f.ca, []byte("free text"))
	refused(t, err, "does not show the content")
	_, err = f.ca.SignDigestOfMessage([]byte("free text"), crypto.SHA256Sum([]byte("free text")), crypto.SignOptions{Hash: crypto.SHA256})
	refused(t, err, "not of a kind")
}

func TestNewCACertificatesNeedAPersonsWord(t *testing.T) {
	f := newFixture(t)
	// The first start covered the CA's own certificate once, not a second one.
	sign := func() error {
		_, err := crypto.SelfSignedCACert(f.ca, "Second CA", 12*time.Hour)
		return err
	}
	refused(t, sign(), "needs a person")
	held, err := ListHeld(f.dir)
	if err != nil || len(held) != 1 || !strings.Contains(strings.Join(held[0].Facts, "\n"), "CA certificate for CN=Second CA") {
		t.Fatalf("held = %+v, %v", held, err)
	}
	if _, err := Approve(f.dir, held[0].ID, "dana", time.Now()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // a second try has another clock reading and serial number
	if err := sign(); err != nil {
		t.Fatalf("after a person's word: %v", err)
	}
	time.Sleep(1100 * time.Millisecond)
	refused(t, sign(), "needs a person") // one word, one signature
}

func TestWatchModeApprovesAndWritesDownWhatItWouldRefuse(t *testing.T) {
	f := newFixture(t)
	writeRules(t, f.dir, "version: 1\nmode: watch\nrules: []\n")
	if err := f.leaf(t, "anything.example", time.Hour); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(f.dir, StateDir, "decisions.log"))
	if err != nil || !strings.Contains(string(data), `"decision":"would_refuse"`) {
		t.Fatalf("log: %s, %v", data, err)
	}
	// A broken file keeps the rules in force and says so.
	writeRules(t, f.dir, "version: 1\nmode: enforce\nrules: []\n")
	if status := f.authority.Status(); status.Mode != ModeWatch || !strings.Contains(status.RulesError, "reviewed_by") {
		t.Fatalf("status = %+v", status)
	}
}

func TestRuleFileRefusesWhatItWouldNotHold(t *testing.T) {
	for name, text := range map[string]string{
		"misspelled limit":            "version: 1\nmode: watch\nrules:\n  - {name: a, allow: certificate, keys: [k], dns: [a.example], max_liftime: 1h}",
		"CA certificates by a rule":   "version: 1\nmode: watch\nrules:\n  - {name: a, allow: ca_certificate, keys: [k]}",
		"code signing with any key":   "version: 1\nmode: watch\nrules:\n  - {name: a, allow: code_signature, keys: [\"*\"]}",
		"certificate without a name":  "version: 1\nmode: watch\nrules:\n  - {name: a, allow: certificate, keys: [k], max_lifetime: 1h}",
		"field that means nothing":    "version: 1\nmode: watch\nrules:\n  - {name: a, allow: revocation_list, keys: [k], max_lifetime: 1h, dns: [a.example]}",
		"enforcing an unchecked file": "version: 1\nmode: enforce\nrules: []",
	} {
		if _, err := ParseRules([]byte(text)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestLogShowsEveryChange(t *testing.T) {
	f := newFixture(t)
	if err := f.leaf(t, "one.apps.example.test", time.Hour); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(f.dir, StateDir)
	head, err := VerifyLog(state, "")
	if err != nil || head.Sequence != 2 {
		t.Fatalf("head %s, %v", head, err)
	}
	path := filepath.Join(state, "decisions.log")
	whole, err := os.ReadFile(path) // #nosec G304 -- a file of this test (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(whole), "one.apps", "two.apps", 1)), 0o600); err != nil { // #nosec G703 -- a file of this test (CWE-22)
		t.Fatal(err)
	}
	if _, err := VerifyLog(state, ""); err == nil {
		t.Fatal("a changed line was not found")
	}
	// A cut-off end shows against a position noted before.
	first := whole[:strings.IndexByte(string(whole), '\n')+1]
	if err := os.WriteFile(path, first, 0o600); err != nil { // #nosec G703 -- a file of this test (CWE-22)
		t.Fatal(err)
	}
	if _, err := VerifyLog(state, head.String()); err == nil {
		t.Fatal("a cut-off end was not found")
	}
	// A line cut off by a crash is dropped, and the log goes on.
	if err := os.WriteFile(path, append(whole, []byte(`{"sequence":3,"ti`)...), 0o600); err != nil { // #nosec G703 -- a file of this test (CWE-22)
		t.Fatal(err)
	}
	_ = f.authority.Close()
	f.open(t)
	if got := f.authority.Status().Log; got != head {
		t.Fatalf("head after a torn line = %s, want %s", got, head)
	}
}

func serveOn(t *testing.T, f *fixture, address string) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	config, err := ServerTLS(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.authority.Serve(ctx, listener, config) }()
	return listener.Addr().String(), func() { cancel(); <-done }
}

func newClient(t *testing.T, folder string, addresses ...string) *Client {
	t.Helper()
	config, err := ControlPlaneTLS(folder)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ClientConfig{Addresses: addresses, ServerName: DefaultServerName, TLS: config, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func TestControlPlaneRidesOutARestartAndUsesTheSecondAuthority(t *testing.T) {
	f := newFixture(t)
	address, stop := serveOn(t, f, "127.0.0.1:0")
	client := newClient(t, filepath.Join(f.dir, ControlPlaneDir), address)
	f.ca.ask = client.Authorize
	if err := f.leaf(t, "one.apps.example.test", time.Hour); err != nil {
		t.Fatal(err)
	}
	stop()
	var group sync.WaitGroup
	group.Add(1)
	var restarted func()
	go func() {
		defer group.Done()
		time.Sleep(700 * time.Millisecond)
		_, restarted = serveOn(t, f, address)
	}()
	if err := f.leaf(t, "two.apps.example.test", time.Hour); err != nil {
		t.Fatalf("across a restart: %v", err)
	}
	group.Wait()
	defer restarted()

	two := newClient(t, filepath.Join(f.dir, ControlPlaneDir), "127.0.0.1:1", address)
	f.ca.ask = two.Authorize
	started := time.Now()
	if _, err := crypto.CreateCRL(f.caDER, f.ca, nil, 1, time.Now(), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("with the first authority away: %v", err)
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("the second authority took %s to answer", took)
	}
	statuses := two.Statuses(context.Background())
	if statuses[0].Err == nil || statuses[1].Err != nil {
		t.Fatalf("statuses = %+v", statuses)
	}

	// Another installation's control plane is not let in.
	other := t.TempDir()
	if err := Init(InitOptions{Dir: other, Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	stranger := newClient(t, filepath.Join(other, ControlPlaneDir), address)
	if status := stranger.Statuses(context.Background())[0]; status.Err == nil {
		t.Fatal("a stranger's key was accepted")
	}
}

// Work that cannot be approved because nobody answers waits like work that
// finds no signer: it does not use up its attempts.
func TestNoAuthorityIsAnOutageOfThisInstallation(t *testing.T) {
	f := newFixture(t)
	config, err := ControlPlaneTLS(filepath.Join(f.dir, ControlPlaneDir))
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ClientConfig{Addresses: []string{"127.0.0.1:1"}, ServerName: DefaultServerName, TLS: config, Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	f.ca.ask = client.Authorize
	err = f.leaf(t, "one.apps.example.test", time.Hour)
	if !errors.Is(err, ErrUnreachable) || !errors.Is(err, crypto.ErrSignerUnavailable) {
		t.Fatalf("answer = %v", err)
	}
}
