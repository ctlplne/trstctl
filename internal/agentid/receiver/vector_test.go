// SPDX-License-Identifier: BUSL-1.1

package receiver_test

import (
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/agentid/receiver"
	"trstctl.com/trstctl/internal/crypto"
)

var writeVector = flag.Bool("update-vector", false, "write docs/examples/agent-delegation-vector.json anew")

const vectorPath = "../../../docs/examples/agent-delegation-vector.json"

// vector is the test vector of the guide: one call and what a receiver must
// answer to it and to its variations.
type vector struct {
	Comment          string       `json:"comment"`
	TenantID         string       `json:"tenant_id"`
	Now              int64        `json:"now"`
	Credential       []byte       `json:"credential_der"`
	IssuingCA        []byte       `json:"issuing_ca_der"`
	Roots            [][]byte     `json:"root_public_keys"`
	Chain            [][]byte     `json:"chain_records"`
	Status           string       `json:"status"`
	CredentialSHA256 string       `json:"status_credential_sha256"`
	Cases            []vectorCase `json:"cases"`
}

// vectorCase is one call. A case with a chain of its own brings the credential
// that binds it, and its status is that of this credential.
type vectorCase struct {
	Name             string   `json:"name"`
	Credential       []byte   `json:"credential_der,omitempty"`
	Chain            [][]byte `json:"chain_records,omitempty"`
	CredentialSHA256 string   `json:"status_credential_sha256,omitempty"`
	Scope            string   `json:"scope,omitempty"`
	Tool             string   `json:"tool,omitempty"`
	Audience         string   `json:"audience,omitempty"`
	Caller           string   `json:"caller,omitempty"`
	Later            int64    `json:"seconds_later,omitempty"`
	Status           string   `json:"status,omitempty"`
	Allowed          bool     `json:"allowed"`
	Says             string   `json:"reason_contains,omitempty"`
	Names            []string `json:"behind_the_call,omitempty"`
}

func TestTheGuidesTestVector(t *testing.T) {
	if *writeVector {
		makeVector(t)
	}
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 8 {
		t.Fatalf("the vector has %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		status := v.Status
		if c.Status != "" {
			status = c.Status
		}
		credential, chain, digest := v.Credential, v.Chain, v.CredentialSHA256
		if c.Chain != nil {
			credential, chain, digest = c.Credential, c.Chain, c.CredentialSHA256
		}
		got := receiver.Check(receiver.Input{
			TenantID: v.TenantID, Credential: credential, IssuingCA: v.IssuingCA, Roots: v.Roots, Chain: chain,
			Status: status, StatusSHA256: digest, Scope: c.Scope, Tool: c.Tool, Audience: c.Audience,
			Caller: c.Caller, Now: time.Unix(v.Now+c.Later, 0),
		})
		if got.Allowed != c.Allowed || !strings.Contains(got.Reason, c.Says) {
			t.Errorf("%s: allowed=%t %q, want allowed=%t containing %q", c.Name, got.Allowed, got.Reason, c.Allowed, c.Says)
		}
		if c.Allowed && strings.Join(got.Names, " ") != strings.Join(c.Names, " ") {
			t.Errorf("%s: behind the call = %v, want %v", c.Name, got.Names, c.Names)
		}
	}

	// A receiver that pins other keys honors nothing.
	other := receiver.Check(receiver.Input{
		TenantID: v.TenantID, Credential: v.Credential, IssuingCA: v.IssuingCA, Roots: [][]byte{[]byte("another key")},
		Chain: v.Chain, Status: v.Status, StatusSHA256: v.CredentialSHA256, Audience: "tool-server", Now: time.Unix(v.Now, 0),
	})
	if other.Allowed || !strings.Contains(other.Reason, "root key") {
		t.Errorf("another root: %+v", other)
	}
}

// makeVector signs a new delegation with fresh keys: a person, then an agent,
// then a second agent with less, among it one audience of two. A further chain
// leaves the audience out.
func makeVector(t *testing.T) {
	t.Helper()
	const tenant = "11111111-1111-1111-1111-111111111111"
	now := time.Now().UTC().Truncate(time.Second)
	key := func() *crypto.LockedSigner {
		k, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		return k
	}
	recordKey := func() crypto.Signer {
		k, err := crypto.NewSoftwareBackend().GenerateKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	person, planner, reconciler := recordKey(), recordKey(), recordKey()
	caKey, agentKey := key(), key()
	window := delegation.Window{NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.AddDate(10, 0, 0).Unix()}
	grant := func(scopes []string, depth uint32, audiences ...string) delegation.Authority {
		a := delegation.Authority{
			Scopes: scopes, Tools: []string{"search"}, AuthorityClasses: []string{"agent-worker"},
			Spend: delegation.Budget{Amount: 0, Currency: "usd"}, Rate: delegation.Rate{Limit: 10, Per: "minute"},
			Depth: depth, Validity: window,
		}
		for _, audience := range audiences {
			a.Resources = append(a.Resources, delegation.ResourceSelector{Kind: receiver.AudienceKind, Value: audience})
		}
		return a
	}
	sign := func(r delegation.Record, by crypto.Signer) delegation.RecordEnvelope {
		signed, err := r.Sign(by, nil)
		if err != nil {
			t.Fatal(err)
		}
		return delegation.RecordEnvelope{Record: signed, DelegatorPublicDER: by.Public().DER}
	}
	first := sign(delegation.Record{
		TenantID: tenant, DelegatorID: "person:maria", DelegatorKey: delegation.KeyRef{ID: "maria-key", Algorithm: string(person.Algorithm())},
		DelegateID: "agent:planner", DelegateKeyThumbprint: delegation.DelegateKeyThumbprintOf(planner.Public().DER),
		Authority: grant([]string{"invoices.approve", "invoices.read"}, 2, "tool-server", "billing"), DepthRemaining: 2, Validity: window, RootAnchor: true,
	}, person)
	parent, err := first.Record.Digest(nil)
	if err != nil {
		t.Fatal(err)
	}
	second := sign(delegation.Record{
		TenantID: tenant, DelegatorID: "agent:planner", DelegatorKey: delegation.KeyRef{ID: "planner-key", Algorithm: string(planner.Algorithm())},
		DelegateID: "agent:reconciler", DelegateKeyThumbprint: delegation.DelegateKeyThumbprintOf(reconciler.Public().DER),
		Authority: grant([]string{"invoices.read"}, 1, "tool-server"), DepthRemaining: 1, Validity: window, ParentDigest: parent,
	}, planner)
	caCert, err := crypto.SelfSignedCACert(caKey, "Example agent issuing CA", 20*365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// mint returns the records of a chain and the credential that binds its last one.
	mint := func(envelopes ...delegation.RecordEnvelope) (credential []byte, records [][]byte) {
		head, err := envelopes[len(envelopes)-1].Record.Digest(nil)
		if err != nil {
			t.Fatal(err)
		}
		credential, err = delegation.MintCredential(caCert, caKey, agentKey, "agent:reconciler", 10*365*24*3600, delegation.BindingMaterial{
			ChainHeadDigest: head, DesignatedClass: "agent-worker", VerifiedHeadScopes: []string{"invoices.read"},
			VerifiedHeadTools: []string{"search"}, VerifiedHeadAuthorityClasses: []string{"agent-worker"}, ComparatorVersion: "1",
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, env := range envelopes {
			record, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			records = append(records, record)
		}
		return credential, records
	}
	credential, chain := mint(first, second)
	unnamed := second.Record
	unnamed.Authority = grant([]string{"invoices.read"}, 1)
	droppedCredential, droppedChain := mint(first, sign(unnamed, planner))
	v := vector{
		Comment: "Made by go test ./internal/agentid/receiver -run TestTheGuidesTestVector -update-vector. " +
			"Check the cases at the time now + seconds_later. Its lifetime is ten years so that it can be tried at any time; " +
			"a real agent credential lives for less than an hour. Every key behind it was thrown away.",
		TenantID: tenant, Now: now.Unix(), Credential: credential, IssuingCA: caCert,
		Roots: [][]byte{person.Public().DER}, Status: "active", CredentialSHA256: crypto.SHA256Hex(credential), Chain: chain,
	}
	names := []string{"person:maria", "agent:planner", "agent:reconciler"}
	add := func(name, scope, tool, audience, caller, status, says string, later int64, allowed bool) {
		v.Cases = append(v.Cases, vectorCase{Name: name, Scope: scope, Tool: tool, Audience: audience, Caller: caller,
			Status: status, Says: says, Later: later, Allowed: allowed})
		if allowed {
			v.Cases[len(v.Cases)-1].Names = names
		}
	}
	add("within the limits", "invoices.read", "search", "tool-server", "agent:reconciler", "", "", 0, true)
	add("a scope the last link does not hold", "invoices.approve", "", "tool-server", "", "", "not delegated", 0, false)
	add("a tool that is not delegated", "", "shell", "tool-server", "", "", "not delegated", 0, false)
	add("another service", "invoices.read", "", "billing", "", "", "not for this service", 0, false)
	add("a service that gives no name", "invoices.read", "", "", "", "", "not for this service", 0, false)
	add("another caller", "invoices.read", "", "tool-server", "agent:planner", "", "not to the connected agent", 0, false)
	add("after the end", "invoices.read", "", "tool-server", "", "", "ended", 11*365*24*3600, false)
	add("withdrawn", "invoices.read", "", "tool-server", "", "revoked", "revoked", 0, false)
	for _, audience := range []string{"tool-server", ""} {
		name := "a link that leaves the audience out"
		if audience == "" {
			name += ", at a service that gives no name"
		}
		add(name, "invoices.read", "", audience, "", "", "leaves out the audience", 0, false)
		last := &v.Cases[len(v.Cases)-1]
		last.Credential, last.Chain, last.CredentialSHA256 = droppedCredential, droppedChain, crypto.SHA256Hex(droppedCredential)
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorPath, append(raw, '\n'), 0o644); err != nil { // #nosec G306 -- public test data in the documentation
		t.Fatal(err)
	}
}
