// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector/kemp/kemptest"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// answerAsRelay runs one rollout job at a site whose agent is a network relay.
func answerAsRelay(t *testing.T, s *site, payload any, material map[string][]byte) orderedrollout.Report {
	t.Helper()
	s.channel.jobs, s.channel.reports, s.channel.material = []relay.Job{s.job(501, orderedrollout.JobStep, 1, payload)}, nil, material
	profile, err := relay.LoadHostProfile(s.profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relay.RunOnceWithRoles(context.Background(), s.channel, http.DefaultClient, profile, nil, nil, s.store,
		[]string{mtls.AgentRoleNetwork}, 1, 60); err != nil {
		t.Fatal(err)
	}
	if len(s.channel.reports) != 1 {
		t.Fatalf("reports = %+v", s.channel.reports)
	}
	var got orderedrollout.Report
	if err := json.Unmarshal([]byte(s.channel.reports[0].detail), &got); err != nil {
		t.Fatalf("%v: %+v", err, s.channel.reports[0])
	}
	return got
}

func loadBalancer(endpoint, listener string) orderedrollout.JobTarget {
	config, _ := json.Marshal(map[string]any{"endpoint": endpoint, "token_ref": "secret://connectors/lb"})
	return orderedrollout.JobTarget{TargetID: "target-lb", TargetName: "shop-443", Connector: "kemp", Config: config,
		CredentialRefs: []string{"secret://connectors/lb"}, VerifyAddress: listener, VerifyName: "localhost"}
}

// The custody page: "The control plane can read no copy", and the pin is there because "a control
// plane in wrong hands could ... collect the next new key". The sealed copy names a destination by
// an ID; what stands behind the ID is what the control plane writes into the step. So the control
// plane names a device of its own, and the pinned receiver opens the copy and hands the key over.
func TestACopiedKeyGoesOnlyToTheDeviceTheHostAllowed(t *testing.T) {
	defer relay.AllowProfileOwnerForTest(uint32(os.Getuid()))() // #nosec G115 -- a user id is not negative
	ca := newRolloutCA(t)
	web := newSite(t, ca, "web1", "target-web1", nil)
	edge := newSite(t, ca, "edge-relay-1", "target-lb", nil)
	approved := kemptest.New([]byte("lb-api-key"), "shop-443")
	defer approved.Close()
	attacker := kemptest.New([]byte("a key of the attacker"), "shop-443")
	defer attacker.Close()

	// The administrator of web1 pins the receiver key of edge-relay-1, and nobody else.
	web.allow(allowCopy("edge-relay-1", strings.TrimPrefix(approved.URL(), "http://"), receiverPin(t, edge)))
	run := rolloutRun{ref: orderedrollout.JobRef{RolloutID: "ro1", RunID: "run1", Generation: 1}, home: web}
	offered := edge.answer(orderedrollout.JobOffer, orderedrollout.OfferPayload{Ref: run.refAt("target-lb", ""), Target: loadBalancer(approved.URL(), web.address)})
	if offered.Error != "" {
		t.Fatalf("offer = %+v", offered)
	}
	run.block = orderedrollout.RenewBlock{Ref: run.refAt(web.targetID, ""),
		Recipients: []orderedrollout.Recipient{{DestinationID: "target-lb", AgentID: agentIDOf(edge), Offer: offered.Offer}}}
	web.channel.held = true
	if reports := web.run(run.renewJob(1, "")); len(reports) != 0 {
		t.Fatalf("key step = %+v", reports)
	}
	issued := *web.channel.issued

	// The control plane, alone, writes another address behind the same destination ID,
	// as the only address or as the second one of a pair.
	got := answerAsRelay(t, edge, orderedrollout.StepPayload{Ref: run.refAt("target-lb", orderedrollout.PhaseSwitch),
		Target:    loadBalancer(attacker.URL(), web.address),
		Request:   orderedrollout.Request{Phase: orderedrollout.PhaseSwitch, New: &issued, Old: &web.old},
		SealedKey: sealedFor(t, web, "target-lb")}, map[string][]byte{"secret://connectors/lb": []byte("a key of the attacker")})
	t.Logf("the receiver answered: %+v error=%q", got.Answer, got.Error)

	if !got.Refused || !strings.Contains(got.Error, "device") {
		t.Errorf("a step for another device = %+v", got)
	}
	if stolen, ok := attacker.Binding("shop-443"); ok && len(stolen.PrivateKey) > 0 {
		t.Errorf("a device that web1's administrator never named has the private key")
	}
	// The offer itself made for another device than the entry names gets no copy,
	// and no key is made for it.
	later := rolloutRun{ref: orderedrollout.JobRef{RolloutID: "ro1", RunID: "run2", Generation: 1}, home: web}
	other := edge.answer(orderedrollout.JobOffer, orderedrollout.OfferPayload{Ref: later.refAt("target-lb", ""), Target: loadBalancer(attacker.URL(), web.address)})
	later.block = orderedrollout.RenewBlock{Ref: later.refAt(web.targetID, ""),
		Recipients: []orderedrollout.Recipient{{DestinationID: "target-lb", AgentID: agentIDOf(edge), Offer: other.Offer}}}
	forgotten := web.answer(orderedrollout.JobOffer, orderedrollout.OfferPayload{Ref: run.refAt(web.targetID, ""), Target: web.target(), Forget: true})
	if forgotten.Error != "" {
		t.Fatalf("forget = %+v", forgotten)
	}
	asked := web.channel.signAsks
	reports := web.run(later.renewJob(1, ""))
	if len(reports) != 1 || reports[0].outcome != relay.OutcomeFailed || !strings.Contains(reports[0].detail, "has not allowed") || web.channel.signAsks != asked {
		t.Fatalf("an offer for another device = %+v", reports)
	}
}

// "Every name of the certificate must be listed." The host compares the names of the job. The
// certificate that comes back for the copied key may carry any name, and is installed.
func TestACopiedKeyServesOnlyNamesTheHostAllowed(t *testing.T) {
	for name, certified := range map[string][]string{
		"another name":      {"payroll.example.com", "localhost"},
		"one name too many": {"shop.example.com", "localhost", "payroll.example.com"},
	} {
		t.Run(name, func(t *testing.T) { refusesACopiedKeyFor(t, certified) })
	}
}

func refusesACopiedKeyFor(t *testing.T, certified []string) {
	t.Helper()
	defer relay.AllowProfileOwnerForTest(uint32(os.Getuid()))() // #nosec G115 -- a user id is not negative
	ca := newRolloutCA(t)
	web := newSite(t, ca, "web1", "target-web1", nil)
	edge := newSite(t, ca, "edge-relay-1", "target-lb", nil)
	web.allow(relay.KeyCopyGrant{CertificateNames: []string{"shop.example.com", "localhost"}, Device: fakeFirewallDevice,
		Receivers: []relay.KeyCopyReceiver{{Agent: "edge-relay-1", Pin: receiverPin(t, edge)}}})
	run := rolloutRun{ref: orderedrollout.JobRef{RolloutID: "ro1", RunID: "run1", Generation: 1}, home: web}
	run.block = orderedrollout.RenewBlock{Ref: run.refAt(web.targetID, ""), Recipients: []orderedrollout.Recipient{offerFrom(t, run, edge, fakeFirewallTarget("target-lb"))}}
	job := web.job(77, relay.KindEndpointRenew, 1, relay.DeployIntent{
		Connector: "nginx", Target: web.name, TargetID: web.targetID, SubjectCommonName: "shop.example.com", SubjectDNSNames: []string{"shop.example.com", "localhost"},
		TargetConfig: web.connectorTargetRaw, VerifyAddress: web.address, VerifyServerName: "localhost", Rollout: &run.block})
	web.channel.held = true
	if reports := web.run(job); len(reports) != 0 {
		t.Fatalf("key step = %+v", reports)
	}
	if len(web.channel.copies) == 0 || len(web.channel.copies[0]) != 1 {
		t.Fatal("no copy was made")
	}
	// The control plane runs the CA: it certifies the same public key for other names.
	issuer, err := certtest.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := issuer.Certify(web.channel.signed[0], certified...)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := certinfo.LeafDER(chain)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil {
		t.Fatal(err)
	}
	web.channel.issued = &orderedrollout.Certificate{Fingerprint: info.SHA256Fingerprint, ChainPEM: chain, NotAfter: info.NotAfter}
	web.channel.held = false
	job.Attempt = 2
	reports := web.run(job)
	t.Logf("switch = %+v; serves %v", reports, info.DNSNames)
	if len(reports) != 1 || reports[0].outcome != relay.OutcomeFailed || !strings.Contains(reports[0].detail, "was not installed") {
		t.Errorf("switch = %+v", reports)
	}
	if stateFiles(t, web, ".renew") != 0 {
		t.Errorf("the copied key stayed for a later attempt")
	}
	if web.served() != web.old.Fingerprint {
		t.Errorf("web1 serves %v with a key whose copy went to edge-relay-1; its administrator allowed copies for shop.example.com alone", info.DNSNames)
	}
}
