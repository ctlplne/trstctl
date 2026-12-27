// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

type lastListCA struct {
	*servedHarness
	t                  *testing.T
	operator, approver string
	root               store.CAAuthority
	leafPEM            string
}

// newLastListCA makes a root by ceremony and one certificate of sixty days under it.
func newLastListCA(t *testing.T) *lastListCA {
	t.Helper()
	ctx := t.Context()
	h := newOperatingServedHarness(t, config.Protocols{})
	c := &lastListCA{servedHarness: h, t: t,
		operator: seedServedAPIToken(t, ctx, h.store, h.tenant, "list-operator", []string{"issuers:write", "issuers:read", "certs:issue", "keys:write"}),
		approver: seedServedAPIToken(t, ctx, h.store, h.tenant, "list-approver", []string{"issuers:write", "issuers:read"})}
	spec := lastListSpec()
	ceremony := createCACeremony(t, h, c.operator, "create_root", "", spec, 1, "list-root-ceremony")
	approveCACeremony(t, h, c.approver, ceremony.ID, 1, "list-root-approval")
	made := createRootCA(t, h, c.operator, ceremony.ID, spec, "list-root-create")
	leaf := issueHierarchyLeafFor(t, c, made.ID)
	c.leafPEM = leaf
	var err error
	if c.root, err = h.store.GetCAAuthority(ctx, h.tenant, made.ID); err != nil {
		t.Fatal(err)
	}
	return c
}

func lastListSpec() map[string]any {
	return map[string]any{"common_name": "last list root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"list.example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
}

func issueHierarchyLeafFor(t *testing.T, c *lastListCA, caID string) string {
	t.Helper()
	code, body := secretsReqKey(t, c.servedHarness, http.MethodPost, "/api/v1/ca/authorities/"+caID+"/issue", c.operator, "list-leaf", map[string]any{
		"csr_pem":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hierarchyLeafCSR(t, "one.list.example.test")})),
		"ttl_seconds": int64((60 * 24 * time.Hour).Seconds())})
	var out struct {
		CertificatePEM string `json:"certificate_pem"`
	}
	if err := json.Unmarshal(body, &out); err != nil || code != http.StatusCreated {
		t.Fatalf("issue = %d %s", code, body)
	}
	return out.CertificatePEM
}

// replace re-keys the authority, after which it issues nothing with its own key.
func (c *lastListCA) replace() {
	c.t.Helper()
	ttl, reason := int64((300 * 24 * time.Hour).Seconds()), "planned replacement"
	spec := lastListSpec()
	spec["ttl_seconds"] = ttl
	ceremony := createCARekeyCeremony(c.t, c.servedHarness, c.operator, c.root.ID, spec, reason, 1, "list-rekey-ceremony")
	approveCACeremony(c.t, c.servedHarness, c.approver, ceremony.ID, 1, "list-rekey-approval")
	code, body := doBearer(c.t, c.ts, http.MethodPost, "/api/v1/ca/authorities/"+c.root.ID+"/rekey", c.operator, "list-rekey", map[string]any{
		"ceremony_id": ceremony.ID, "ttl_seconds": ttl, "reason": reason})
	if code != http.StatusCreated {
		c.t.Fatalf("re-key = %d %s", code, body)
	}
	var err error
	if c.root, err = c.store.GetCAAuthority(c.t.Context(), c.tenant, c.root.ID); err != nil || c.root.Status != "superseded" {
		c.t.Fatalf("the replaced authority: %s, %v", c.root.Status, err)
	}
}

func (c *lastListCA) startCeremony(idem string) (int, []byte, string) {
	c.t.Helper()
	code, body := doBearer(c.t, c.ts, http.MethodPost, "/api/v1/ca/ceremonies", c.operator, idem, map[string]any{
		"operation": "publish_last_crl", "authority_id": c.root.ID, "threshold": 1})
	var out servedCACeremony
	_ = json.Unmarshal(body, &out)
	return code, body, out.ID
}

func (c *lastListCA) approvedCeremony() string {
	c.t.Helper()
	code, body, id := c.startCeremony("list-ceremony")
	if code != http.StatusCreated {
		c.t.Fatalf("start the ceremony = %d %s", code, body)
	}
	approveCACeremony(c.t, c.servedHarness, c.approver, id, 1, "list-ceremony-approval")
	return id
}

func (c *lastListCA) publish(token, ceremonyID, idem string) (int, []byte) {
	c.t.Helper()
	body := map[string]any{}
	if ceremonyID != "" {
		body["ceremony_id"] = ceremonyID
	}
	return doBearer(c.t, c.ts, http.MethodPost, "/api/v1/ca/authorities/"+c.root.ID+"/last-crl", token, idem, body)
}

// ordinaryNextUpdate publishes an ordinary list and says how long it lasts.
func (c *lastListCA) ordinaryNextUpdate() time.Time {
	c.t.Helper()
	service, err := c.srv.managedCARevocationService(c.t.Context(), c.tenant, c.root.ID, true)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := service.generateCRL(c.t.Context(), c.tenant); err != nil {
		c.t.Fatal(err)
	}
	list, found, err := c.store.LatestCRL(c.t.Context(), c.tenant, c.root.ID)
	if err != nil || !found {
		c.t.Fatalf("latest list: %v", err)
	}
	return list.NextUpdate
}

// The last list lasts for months, so one person must not be able to give it to a CA that is
// in use: clients that hold it would learn of no later revocation.
func TestServedLastRevocationListBelongsToTheEndOfTheKey(t *testing.T) {
	c := newLastListCA(t)
	short := func(when string) {
		t.Helper()
		if until := c.ordinaryNextUpdate(); time.Until(until) > 8*24*time.Hour {
			t.Fatalf("%s an ordinary list lasts until %s", when, until.Format(time.DateOnly))
		}
	}
	if code, body := c.publish(c.operator, "", "active-without"); code < 400 {
		t.Fatalf("last list of a CA in use without a ceremony = %d %s", code, body)
	}
	if code, body, _ := c.startCeremony("active-ceremony"); code != http.StatusConflict {
		t.Fatalf("a last-list ceremony for a CA in use = %d %s", code, body)
	}
	short("after the refusals")
	c.replace()
	if code, body := c.publish(c.operator, "", "no-ceremony"); code != http.StatusUnprocessableEntity {
		t.Fatalf("without a ceremony = %d %s", code, body)
	}
	code, body, id := c.startCeremony("list-ceremony")
	if code != http.StatusCreated {
		t.Fatalf("start the ceremony = %d %s", code, body)
	}
	if code, body := c.publish(c.operator, id, "unapproved"); code != http.StatusConflict {
		t.Fatalf("before approval = %d %s", code, body)
	}
	approveCACeremony(t, c.servedHarness, c.approver, id, 1, "list-ceremony-approval")
	if code, body := c.publish(c.approver, id, "no-keys-right"); code != http.StatusForbidden {
		t.Fatalf("without keys:write = %d %s", code, body)
	}
	code, body = c.publish(c.operator, id, "publish")
	var published struct {
		NextUpdate time.Time `json:"next_update"`
	}
	if err := json.Unmarshal(body, &published); err != nil || code != http.StatusOK || time.Until(published.NextUpdate) < 59*24*time.Hour {
		t.Fatalf("publish the last list = %d %s, %v", code, body, err)
	}
	ceremony, err := c.store.GetKeyCeremony(t.Context(), c.tenant, id)
	if err != nil || ceremony.Status != "completed" {
		t.Fatalf("the ceremony is %q after its use, %v", ceremony.Status, err)
	}
	if code, body := c.publish(c.operator, id, "again"); code != http.StatusConflict {
		t.Fatalf("a used ceremony = %d %s", code, body)
	}
	// The key still exists, so the next publication is an ordinary one again.
	short("while the key exists")
}

// A stored list needs no key to be handed out: after the key is destroyed it is all the
// clients of the CA will ever get.
func TestServedLastRevocationListOutlivesItsKey(t *testing.T) {
	c := newLastListCA(t)
	c.replace()
	if code, body := c.publish(c.operator, c.approvedCeremony(), "publish"); code != http.StatusOK {
		t.Fatalf("publish the last list = %d %s", code, body)
	}
	signer, err := c.srv.caHierarchy.signerForAuthority(t.Context(), c.root)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Destroy(t.Context()); err != nil {
		t.Fatalf("destroy the key: %v", err)
	}
	// What a restart or another replica has: nothing of the authority in memory.
	c.srv.managedRevocMu.Lock()
	c.srv.managedRevocs = nil
	c.srv.managedRevocMu.Unlock()
	c.srv.caHierarchy.forgetSigner(c.root.ID)
	base := "/crl/" + c.tenant + "/authorities/" + c.root.ID
	for _, path := range []string{base, base + "/manifest.json"} {
		if status, body := c.get(path); status != http.StatusOK {
			t.Errorf("GET %s after the key is destroyed = %d %.200s", path, status, body)
		}
	}
	leaf, err := firstCertDER(c.leafPEM)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := firstCertDER(c.root.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	request, err := crypto.BuildOCSPRequest(leaf, issuer)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.Post(c.ts.URL+"/ocsp/"+c.tenant+"/authorities/"+c.root.ID, "application/ocsp-request", bytes.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || !bytes.Equal(answer, crypto.OCSPUnauthorizedResponse()) {
		t.Errorf("OCSP after the key is destroyed = %d %x, %v; want the answer that this responder cannot answer", response.StatusCode, answer, err)
	}
}

func (c *lastListCA) get(path string) (int, []byte) {
	c.t.Helper()
	response, err := http.Get(c.ts.URL + path)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return response.StatusCode, raw
}
