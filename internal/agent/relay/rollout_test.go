// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/sshtrustrollout"
)

const rolloutTenant = "11111111-1111-4111-8111-111111111111"

// rolloutCA is the installation's agent CA and the CA of the site's certificate.
type rolloutCA struct {
	agents *mtls.CA
	issuer *crypto.LockedSigner
	der    []byte
}

func newRolloutCA(t *testing.T) *rolloutCA {
	t.Helper()
	agents, err := mtls.NewCA("agent CA")
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Destroy)
	der, err := crypto.SelfSignedCACert(issuer, "site CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &rolloutCA{agents: agents, issuer: issuer, der: der}
}

func (c *rolloutCA) sign(t *testing.T, csrDER []byte) orderedrollout.Certificate {
	t.Helper()
	leaf, err := crypto.SignLeafFromCSR(c.der, c.issuer, csrDER, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})...)
	return orderedrollout.Certificate{Fingerprint: info.SHA256Fingerprint, ChainPEM: chain, NotAfter: info.NotAfter}
}

// site is one server: its agent, its host profile and a listener that serves
// whatever its certificate files hold.
type site struct {
	t                  *testing.T
	ca                 *rolloutCA
	name, targetID     string
	dir, profilePath   string
	certPath, keyPath  string
	address            string
	identity           *mtls.AgentIdentity
	store              *relay.HostRollbackStore
	storeDir           string
	channel            *rolloutChannel
	old                orderedrollout.Certificate
	connectorTargetRaw json.RawMessage
}

func newSite(t *testing.T, ca *rolloutCA, name, targetID string, old *site) *site {
	t.Helper()
	s := &site{t: t, ca: ca, name: name, targetID: targetID, dir: t.TempDir()}
	s.certPath, s.keyPath = filepath.Join(s.dir, "site", "tls.crt"), filepath.Join(s.dir, "site", "tls.key")
	if err := os.MkdirAll(filepath.Dir(s.certPath), 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateHostSubjectKeyFromTemplate(crypto.CertificateRequestTemplate{CommonName: "localhost", DNSNames: []string{"localhost"}})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	s.old = ca.sign(t, key.CSRDER)
	keyPEM, err := key.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if old != nil {
		// A second server of the same site starts with the same certificate.
		s.old = old.old
		if keyPEM, err = os.ReadFile(old.keyPath); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(s.certPath, s.old.ChainPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.keyPath, keyPEM, 0o600); err != nil { // #nosec G703 -- a path inside this test's folder (CWE-22)
		t.Fatal(err)
	}

	server, err := mtls.ServerCertFromFiles(s.certPath, s.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	server.SetReloadCheckInterval(time.Millisecond)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := server.Listener(inner)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	s.address = inner.Addr().String()

	s.identity, err = mtls.GenerateAgentKey(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.identity.Destroy)
	csr, err := s.identity.CSR()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ca.agents.SignClientCSRWithTenant(csr, rolloutTenant, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.identity.UseCertificate(chain); err != nil {
		t.Fatal(err)
	}
	s.storeDir = filepath.Join(t.TempDir(), "state")
	s.restart()
	s.profilePath = filepath.Join(s.dir, "host-profile.json")
	s.allow()
	s.channel = &rolloutChannel{site: s}
	s.connectorTargetRaw = renewTargetConfig(t, s.certPath, s.keyPath)
	return s
}

// restart drops everything the agent holds in memory.
func (s *site) restart() {
	s.t.Helper()
	store, err := relay.NewHostRollbackStore(s.storeDir, rolloutTenant)
	if err != nil {
		s.t.Fatal(err)
	}
	s.store = store
}

// allow writes the host profile with these permissions to copy keys.
func (s *site) allow(grants ...relay.KeyCopyGrant) {
	s.t.Helper()
	raw, err := json.Marshal(relay.HostProfile{
		AllowedRoots: []string{filepath.Join(s.dir, "site")},
		Actions:      []relay.HostAction{{LogicalName: "nginx", Command: trueProgram, PassArgs: true}},
		KeyCopies:    grants,
	})
	if err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(s.profilePath, raw, 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// trueProgram is the program itself: some systems have a link there, which a
// host profile may not name.
var trueProgram = func() string {
	program, err := filepath.EvalSymlinks("/usr/bin/true")
	if err != nil {
		return "/usr/bin/true"
	}
	return program
}()

func allowCopy(agent, device, pin string) relay.KeyCopyGrant {
	return relay.KeyCopyGrant{CertificateNames: []string{"localhost"}, Device: device, Receivers: []relay.KeyCopyReceiver{{Agent: agent, Pin: pin}}}
}

// fakeFirewallDevice is how a permission names the firewall of fakeFirewallTarget.
const fakeFirewallDevice = "firewall.example.com:443"

func fakeFirewallTarget(destination string) orderedrollout.JobTarget {
	return orderedrollout.JobTarget{TargetID: destination, Connector: "fortigate", Config: json.RawMessage(`{"endpoint":"https://firewall.example.com"}`)}
}

// device is how a permission names a server that installs on itself.
func (s *site) device() string { return "local/" + s.address }

func (s *site) served() string {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	time.Sleep(5 * time.Millisecond)
	observed, err := tlsprobe.Probe(ctx, s.address, tlsprobe.WithServerName("localhost"))
	if err != nil {
		s.t.Fatal(err)
	}
	info, err := certinfo.Inspect(observed.PeerCertificates[0])
	if err != nil {
		s.t.Fatal(err)
	}
	return info.SHA256Fingerprint
}

func (s *site) target() orderedrollout.JobTarget {
	return orderedrollout.JobTarget{TargetID: s.targetID, TargetName: s.name, Connector: "nginx",
		Config: s.connectorTargetRaw, VerifyAddress: s.address, VerifyName: "localhost"}
}

// run claims one job and returns what the agent reported, if anything.
func (s *site) run(job relay.Job) []report {
	s.t.Helper()
	s.channel.jobs, s.channel.reports = []relay.Job{job}, nil
	profile, err := relay.LoadHostProfile(s.profilePath)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := relay.RunOnceWithRoles(context.Background(), s.channel, http.DefaultClient, profile, nil, nil, s.store,
		[]string{mtls.AgentRoleHost}, 1, 60); err != nil {
		s.t.Fatal(err)
	}
	return s.channel.reports
}

func (s *site) job(id int64, kind string, attempt int, payload any) relay.Job {
	s.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		s.t.Fatal(err)
	}
	return relay.Job{JobID: id, Kind: kind, Attempt: attempt, Payload: raw}
}

// answer runs a job of the three rollout kinds and reads its report.
func (s *site) answer(kind string, payload any) orderedrollout.Report {
	s.t.Helper()
	// The control plane names the units of the destination, here the destination.
	if step, ok := payload.(orderedrollout.StepPayload); ok && step.Request.Units == nil {
		if step.Target.Connector == "paloalto" {
			// A firewall is named by its serial number, learned by its check.
			step.Request.AllUnits = true
		} else {
			step.Request.Units = []string{step.Target.TargetID}
		}
		payload = step
	}
	reports := s.run(s.job(500, kind, 1, payload))
	if len(reports) != 1 || reports[0].outcome != relay.OutcomeExecuted {
		s.t.Fatalf("%s reports = %+v", kind, reports)
	}
	var got orderedrollout.Report
	if err := json.Unmarshal([]byte(reports[0].detail), &got); err != nil {
		s.t.Fatalf("%s report: %v: %s", kind, err, reports[0].detail)
	}
	return got
}

type rolloutChannel struct {
	fakeChannel
	site *site
	// held answers a signing request with "wait for the switch".
	held bool
	// lost loses every report on its way.
	lost     bool
	signed   [][]byte
	copies   [][]transport.SealedKeyCopy
	issued   *orderedrollout.Certificate
	custody  []custody.Record
	signAsks int
}

func (c *rolloutChannel) ReportJobResult(ctx context.Context, jobID int64, attempt int, outcome, detail, evidence string) (bool, error) {
	if c.lost {
		return false, errors.New("the control plane does not answer")
	}
	return c.fakeChannel.ReportJobResult(ctx, jobID, attempt, outcome, detail, evidence)
}

func withUnit(step orderedrollout.StepPayload, unit string) orderedrollout.StepPayload {
	step.Request.Units = []string{unit}
	return step
}

func (c *rolloutChannel) RolloutIdentity() *mtls.AgentIdentity { return c.site.identity }
func (c *rolloutChannel) AgentCABundle() ([]byte, error)       { return c.site.ca.agents.BundlePEM(), nil }

func (c *rolloutChannel) sign(csrDER []byte, copies []transport.SealedKeyCopy) ([]byte, []byte, string, error) {
	c.signAsks++
	if len(c.signed) > 0 && !bytes.Equal(c.signed[len(c.signed)-1], csrDER) && c.issued != nil {
		c.issued = nil
	}
	c.signed = append(c.signed, bytes.Clone(csrDER))
	c.copies = append(c.copies, copies)
	if c.issued == nil {
		cert := c.site.ca.sign(c.site.t, csrDER)
		c.issued = &cert
	}
	if c.held {
		return nil, nil, "", transport.RolloutHeldError()
	}
	block, rest := pem.Decode(c.issued.ChainPEM)
	return pem.EncodeToMemory(block), rest, c.issued.Fingerprint, nil
}

func (c *rolloutChannel) SignJobCSR(_ context.Context, _ int64, _ int, csrDER []byte) ([]byte, []byte, string, error) {
	return c.sign(csrDER, nil)
}

func (c *rolloutChannel) SignJobCSRWithKeyCopies(_ context.Context, _ int64, _ int, csrDER []byte, copies []transport.SealedKeyCopy, _ *transport.HeldKeyProof) ([]byte, []byte, string, error) {
	return c.sign(csrDER, copies)
}

func (c *rolloutChannel) ReportJobResultWithCustody(ctx context.Context, jobID int64, attempt int,
	outcome, detail, evidence, _ string, record custody.Record) (bool, error) {
	c.custody = append(c.custody, record)
	return c.ReportJobResult(ctx, jobID, attempt, outcome, detail, evidence)
}

func (c *rolloutChannel) ReportHostRenewResultWithCustody(ctx context.Context, jobID int64, attempt int,
	outcome, detail, evidence, fingerprint string, record custody.Record, _, _, _ string) (bool, error) {
	return c.ReportJobResultWithCustody(ctx, jobID, attempt, outcome, detail, evidence, fingerprint, record)
}

// fakeFirewall records what a destination of a device type is given.
type fakeFirewall struct{ keys, certs *[][]byte }

func (fakeFirewall) Phases() []orderedrollout.Phase {
	return []orderedrollout.Phase{orderedrollout.PhaseCheck, orderedrollout.PhaseAdd, orderedrollout.PhaseRemove, orderedrollout.PhaseUndo}
}

func (f fakeFirewall) Run(_ context.Context, _ connector.Sandbox, request orderedrollout.Request) (orderedrollout.Answer, error) {
	if request.Phase == orderedrollout.PhaseAdd {
		*f.keys = append(*f.keys, bytes.Clone(request.Key))
		*f.certs = append(*f.certs, request.New.ChainPEM)
	}
	return orderedrollout.Answer{Units: []orderedrollout.Unit{{ID: "serial-1", Name: "fw", Kind: "firewall", State: orderedrollout.UnitDone}}}, nil
}

type rolloutRun struct {
	ref   orderedrollout.JobRef
	home  *site
	block orderedrollout.RenewBlock
}

func (r rolloutRun) refAt(destination string, phase orderedrollout.Phase) orderedrollout.JobRef {
	ref := r.ref
	ref.DestinationID, ref.Phase = destination, phase
	return ref
}

func (r rolloutRun) renewJob(attempt int, custodyWanted string) relay.Job {
	s := r.home
	return s.job(77, relay.KindEndpointRenew, attempt, relay.DeployIntent{
		Connector: "nginx", Target: s.name, TargetID: s.targetID, SubjectCommonName: "localhost", SubjectDNSNames: []string{"localhost"},
		TargetConfig: s.connectorTargetRaw, VerifyAddress: s.address, VerifyServerName: "localhost", KeyCustody: custodyWanted,
		Rollout: &r.block,
	})
}

func agentIDOf(s *site) string { return sshtrustrollout.EnrolledAgentID(rolloutTenant, s.name) }

func offerFrom(t *testing.T, run rolloutRun, receiver *site, target orderedrollout.JobTarget) orderedrollout.Recipient {
	t.Helper()
	destination := target.TargetID
	got := receiver.answer(orderedrollout.JobOffer, orderedrollout.OfferPayload{Ref: run.refAt(destination, ""), Target: target})
	if got.Error != "" || len(got.Offer) == 0 {
		t.Fatalf("offer = %+v", got)
	}
	return orderedrollout.Recipient{DestinationID: destination, AgentID: agentIDOf(receiver), Offer: got.Offer}
}

func sealedFor(t *testing.T, home *site, destination string) json.RawMessage {
	t.Helper()
	for _, copies := range home.channel.copies {
		for _, copy := range copies {
			if copy.DestinationID == destination {
				return copy.Sealed
			}
		}
	}
	t.Fatalf("no sealed copy for %s", destination)
	return nil
}

func receiverPin(t *testing.T, s *site) string {
	t.Helper()
	key, err := s.store.ReceiverKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	return crypto.KeyCopyReceiverPin(key.Public().DER)
}

func stateFiles(t *testing.T, s *site, suffix string) int {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(s.storeDir, "*"+suffix))
	if err != nil {
		t.Fatal(err)
	}
	return len(found)
}

// One renewal in order, with a restart of each agent between every two jobs,
// then the way back.
func TestAnOrderedRolloutFromConsentToUndo(t *testing.T) {
	defer relay.AllowProfileOwnerForTest(uint32(os.Getuid()))() // #nosec G115 -- a user id is not negative
	ca := newRolloutCA(t)
	web1 := newSite(t, ca, "web1", "target-web1", nil)
	web2 := newSite(t, ca, "web2", "target-web2", web1)
	fw := newSite(t, ca, "fw-relay", "target-fw", nil)
	var fwKeys, fwCerts [][]byte
	relay.RegisterRolloutDestination("fortigate", func(json.RawMessage, relay.Material, *http.Client) (relay.RolloutDestination, error) {
		return relay.RolloutDestination{Destination: fakeFirewall{keys: &fwKeys, certs: &fwCerts}}, nil
	})
	run := rolloutRun{ref: orderedrollout.JobRef{RolloutID: "ro1", RunID: "run1", Generation: 1}, home: web1}
	copiesTo := []orderedrollout.Recipient{{DestinationID: "target-fw", AgentID: agentIDOf(fw), AgentName: "fw-relay", Device: fakeFirewallDevice},
		{DestinationID: web2.targetID, AgentID: agentIDOf(web2), Device: web2.device()}}
	check := orderedrollout.StepPayload{Ref: run.refAt(web1.targetID, orderedrollout.PhaseCheck), Target: web1.target(),
		Request: orderedrollout.Request{Phase: orderedrollout.PhaseCheck, Old: &web1.old}, Recipients: copiesTo}

	// Step 0: without a permission the run does not start, and the answer holds
	// the entry to add.
	got := web1.answer(orderedrollout.JobStep, check)
	if got.Answer == nil || got.Answer.Units[0].State != orderedrollout.UnitRefused ||
		!strings.Contains(got.Answer.Units[0].Why, `"certificate_names":["localhost"]`) ||
		!strings.Contains(got.Answer.Units[0].Why, `"agent":"fw-relay"`) ||
		!strings.Contains(got.Answer.Units[0].Why, `"device":"`+fakeFirewallDevice+`"`) {
		t.Fatalf("check without permission = %+v", got.Answer)
	}
	web1.allow(allowCopy("fw-relay", fakeFirewallDevice, receiverPin(t, fw)), allowCopy("web2", web2.device(), receiverPin(t, web2)))
	if got = web1.answer(orderedrollout.JobStep, check); got.Answer == nil || got.Answer.Units[0].State != orderedrollout.UnitDone {
		t.Fatalf("check with permission = %+v", got.Answer)
	}

	fwOffer := offerFrom(t, run, fw, fakeFirewallTarget("target-fw"))
	web2Offer := offerFrom(t, run, web2, web2.target())
	web2.restart()
	run.block = orderedrollout.RenewBlock{Ref: run.refAt(web1.targetID, ""), Recipients: []orderedrollout.Recipient{fwOffer, web2Offer}}

	// The key step: signed, held, nothing reported, the server untouched.
	web1.channel.held = true
	if reports := web1.run(run.renewJob(1, "")); len(reports) != 0 {
		t.Fatalf("a held renewal reported %+v", reports)
	}
	if web1.served() != web1.old.Fingerprint || len(web1.channel.copies[0]) != 2 {
		t.Fatalf("served %s with %d copies", web1.served(), len(web1.channel.copies[0]))
	}
	issued := *web1.channel.issued
	// Days later, after a restart: the identical request, no copies, no new key.
	web1.restart()
	web1.channel.held = false
	reports := web1.run(run.renewJob(5, ""))
	if len(reports) != 1 || reports[0].outcome != transport.OutcomeVerified {
		t.Fatalf("switch of the key home = %+v", reports)
	}
	if web1.served() != issued.Fingerprint || !bytes.Equal(web1.channel.signed[0], web1.channel.signed[1]) || len(web1.channel.copies[1]) != 0 {
		t.Fatalf("the released job did not repeat its request")
	}
	installedKey, err := os.ReadFile(web1.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, copies := range web1.channel.copies {
		for _, one := range copies {
			if bytes.Contains(one.Sealed, installedKey[30:60]) {
				t.Fatal("a sealed copy shows key bytes")
			}
		}
	}

	// The firewall gets the key that belongs to the certificate.
	add := orderedrollout.StepPayload{Ref: run.refAt("target-fw", orderedrollout.PhaseAdd),
		Target:  fakeFirewallTarget("target-fw"),
		Request: orderedrollout.Request{Phase: orderedrollout.PhaseAdd, New: &issued, Old: &web1.old}, SealedKey: sealedFor(t, web1, "target-fw")}
	if got = fw.answer(orderedrollout.JobStep, add); got.Answer == nil || got.Answer.Units[0].State != orderedrollout.UnitDone {
		t.Fatalf("add = %+v", got)
	}
	if len(fwKeys) != 1 || !bytes.Equal(fwKeys[0], installedKey) {
		t.Fatal("the firewall did not get the certificate's key")
	}
	// Replayed into another run, destination or agent, the copy does not open.
	for name, change := range map[string]func(*orderedrollout.StepPayload, **site){
		"another run":         func(p *orderedrollout.StepPayload, _ **site) { p.Ref.RunID = "run2" },
		"another destination": func(p *orderedrollout.StepPayload, _ **site) { p.SealedKey = sealedFor(t, web1, web2.targetID) },
		"another receiver":    func(p *orderedrollout.StepPayload, s **site) { *s = web2 },
	} {
		replay, at := add, fw
		change(&replay, &at)
		if got = at.answer(orderedrollout.JobStep, replay); !got.Refused || len(fwKeys) != 1 {
			t.Errorf("replay into %s = %+v", name, got)
		}
	}

	switchStep := orderedrollout.StepPayload{Ref: run.refAt(web2.targetID, orderedrollout.PhaseSwitch), Target: web2.target(),
		Request: orderedrollout.Request{Phase: orderedrollout.PhaseSwitch, New: &issued, Old: &web1.old}, SealedKey: sealedFor(t, web1, web2.targetID)}
	web2.restart()
	// A report that does not arrive costs nothing: the job comes again, and the
	// agent still opens its copy.
	web2.channel.lost = true
	web2.run(web2.job(500, orderedrollout.JobStep, 1, withUnit(switchStep, web2.targetID)))
	web2.channel.lost = false
	if stateFiles(t, web2, ".keycopy") == 0 {
		t.Fatal("the one-time key went before the report was accepted")
	}
	web2.restart()
	if got = web2.answer(orderedrollout.JobStep, switchStep); got.Answer == nil || got.Answer.Units[0].State != orderedrollout.UnitDone {
		t.Fatalf("switch of the second server = %+v %+v", got, got.Answer)
	}
	if web2.served() != issued.Fingerprint || stateFiles(t, web2, ".keycopy") != 0 {
		t.Fatal("the second server does not serve the copy, or kept its one-time key")
	}
	// Asked again after its answer was lost: it looks first, and needs no key.
	again := switchStep
	again.SealedKey = nil
	if got = web2.answer(orderedrollout.JobStep, again); got.Answer == nil || got.Answer.Units[0].State != orderedrollout.UnitDone {
		t.Fatalf("switch asked again = %+v", got)
	}
	observed := web2.answer(orderedrollout.JobObserve, orderedrollout.ObservePayload{Ref: run.refAt("", ""),
		Address: web2.address, ServerName: "localhost", Expect: issued.Fingerprint})
	if observed.Probe == nil || observed.Probe.Fingerprint != issued.Fingerprint || observed.Probe.From != "web2" ||
		!strings.HasPrefix(observed.Probe.FromAddress, "127.0.0.1:") {
		t.Fatalf("observe = %+v", observed)
	}

	// Take it all back.
	for _, s := range []*site{web2, web1} {
		undo := orderedrollout.StepPayload{Ref: run.refAt(s.targetID, orderedrollout.PhaseUndo), Target: s.target(),
			Request: orderedrollout.Request{Phase: orderedrollout.PhaseUndo, New: &issued, Old: &web1.old}}
		for range 2 {
			if got = s.answer(orderedrollout.JobStep, undo); got.Answer == nil || got.Answer.Units[0].State != orderedrollout.UnitDone {
				t.Fatalf("undo at %s = %+v %+v", s.name, got, got.Answer)
			}
		}
		if s.served() != web1.old.Fingerprint {
			t.Fatalf("%s does not serve the old certificate", s.name)
		}
	}
}

// Who receives a copy is settled before a key is made.
func TestNoKeyIsMadeForACopyThatTheHostDoesNotAllow(t *testing.T) {
	defer relay.AllowProfileOwnerForTest(uint32(os.Getuid()))() // #nosec G115 -- a user id is not negative
	ca := newRolloutCA(t)
	web1 := newSite(t, ca, "web1", "target-web1", nil)
	fw := newSite(t, ca, "fw-relay", "target-fw", nil)
	number := 0
	try := func(custodyWanted string, prepare func(*rolloutRun)) (rolloutRun, []report) {
		t.Helper()
		number++
		run := rolloutRun{ref: orderedrollout.JobRef{RolloutID: "ro1", RunID: "run" + strconv.Itoa(number), Generation: 1}, home: web1}
		run.block = orderedrollout.RenewBlock{Ref: run.refAt(web1.targetID, ""), Recipients: []orderedrollout.Recipient{offerFrom(t, run, fw, fakeFirewallTarget("target-fw"))}}
		if prepare != nil {
			prepare(&run)
		}
		web1.channel.held = true
		asked := web1.channel.signAsks
		reports := web1.run(run.renewJob(1, custodyWanted))
		if len(reports) > 0 && (web1.channel.signAsks != asked || stateFiles(t, web1, ".renew") != 0) {
			t.Fatalf("a refused copy still made a key or asked for a signature: %+v", reports)
		}
		return run, reports
	}
	refused := func(want string, reports []report) {
		t.Helper()
		if len(reports) != 1 || reports[0].outcome != relay.OutcomeFailed || !strings.Contains(reports[0].detail, want) {
			t.Fatalf("want a refusal that says %q, got %+v", want, reports)
		}
	}
	// Forgetting a run removes its pending key.
	forget := func(run rolloutRun, at *site) {
		t.Helper()
		if got := at.answer(orderedrollout.JobOffer, orderedrollout.OfferPayload{Ref: run.refAt(at.targetID, ""), Target: at.target(), Forget: true}); got.Error != "" {
			t.Fatalf("forget = %+v", got)
		}
	}

	_, reports := try("", nil)
	refused("has not allowed", reports)
	web1.allow(relay.KeyCopyGrant{CertificateNames: []string{"other.example"}, Device: fakeFirewallDevice, Receivers: []relay.KeyCopyReceiver{{Agent: "fw-relay", Pin: receiverPin(t, fw)}}})
	_, reports = try("", nil)
	refused("has not allowed", reports)

	// Without the receiver's pin the control plane's word would decide who gets
	// the key, so such an entry is no permission and the agent does not start.
	web1.allow(allowCopy("fw-relay", "", receiverPin(t, fw)))
	if _, err := relay.LoadHostProfile(web1.profilePath); err == nil || !strings.Contains(err.Error(), `needs "device"`) {
		t.Fatalf("a permission without a device: %v", err)
	}
	// Another device than the one that the receiver offers is not allowed.
	web1.allow(allowCopy("fw-relay", "other.example.com:443", receiverPin(t, fw)))
	_, reports = try("", nil)
	refused("has not allowed", reports)
	web1.allow(allowCopy("fw-relay", fakeFirewallDevice, ""))
	if _, err := relay.LoadHostProfile(web1.profilePath); err == nil || !strings.Contains(err.Error(), "key-copy pin") {
		t.Fatalf("a permission without a pin: %v", err)
	}
	if grants, err := relay.LoadKeyCopyGrants(web1.profilePath); err == nil || grants != nil {
		t.Fatalf("a permission without a pin counts: %v %v", grants, err)
	}

	web1.allow(allowCopy("fw-relay", fakeFirewallDevice, receiverPin(t, fw)))
	_, reports = try(relay.HostKeyCustodyTPM, nil)
	refused("cannot leave", reports)
	_, reports = try("", func(run *rolloutRun) { run.block.Recipients[0].AgentID = agentIDOf(web1) })
	refused("another agent", reports)
	_, reports = try("", func(run *rolloutRun) { run.block.Ref.RunID = "replayed" })
	refused("does not check", reports)

	// A profile that an ordinary account may change allows nothing.
	if err := os.Chmod(web1.profilePath, 0o622); err != nil { // #nosec G302 -- the fault under test
		t.Fatal(err)
	}
	_, reports = try("", nil)
	refused("does not count", reports)
	if err := os.Chmod(web1.profilePath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Allowed: held. A permission taken back stops the next renewal.
	run, reports := try("", nil)
	if len(reports) != 0 || stateFiles(t, web1, ".renew") != 1 {
		t.Fatalf("allowed copy = %+v", reports)
	}
	forget(run, web1)
	forget(run, fw)
	if stateFiles(t, web1, ".renew") != 0 || stateFiles(t, fw, ".keycopy") != 0 {
		t.Fatal("a forgotten run left a pending or one-time key")
	}
	web1.allow()
	_, reports = try("", nil)
	refused("has not allowed", reports)

	// An agent set up anew under the same name is another receiver, until this
	// host's administrator pins its new key.
	web1.allow(allowCopy("fw-relay", fakeFirewallDevice, receiverPin(t, fw)))
	fw.storeDir = filepath.Join(t.TempDir(), "rebuilt")
	fw.restart()
	_, reports = try("", nil)
	refused("receiver key other than the one this host pins", reports)
	web1.allow(allowCopy("fw-relay", fakeFirewallDevice, receiverPin(t, fw)))
	if _, reports = try("", nil); len(reports) != 0 {
		t.Fatalf("a pinned new receiver = %+v", reports)
	}
}
