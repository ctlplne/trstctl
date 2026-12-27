// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/revcache"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// The complete list of a root carries no scope, so that a program which checks every list of
// a chain accepts it: a root certificate names no distribution point. The lists of the CAs
// below it keep their scope, and a relay takes both.
func TestServedRootCompleteListHasNoScope(t *testing.T) {
	ctx := t.Context()
	front := httptest.NewUnstartedServer(nil)
	origin := "http://" + front.Listener.Addr().String()
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.HierarchyRevocationBaseURL = origin })
	front.Config.Handler = h.srv.Handler()
	front.Start()
	t.Cleanup(front.Close)
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "scope-operator", []string{"issuers:write", "issuers:read", "certs:issue", "certs:read", "identities:write"})
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "scope-approver", []string{"issuers:write", "issuers:read", "certs:issue"})
	spec := func(name string, pathLen int) map[string]any {
		return map[string]any{"common_name": name, "max_path_len": pathLen, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
			"permitted_dns_domains": []string{"scope.example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	}
	ceremony := createCACeremony(t, h, operator, "create_root", "", spec("scope root", 1), 1, "scope-root-ceremony")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "scope-root-approval")
	root := createRootCA(t, h, operator, ceremony.ID, spec("scope root", 1), "scope-root")
	ceremony = createCACeremony(t, h, operator, "create_intermediate", root.ID, spec("scope issuing", 0), 1, "scope-inter-ceremony")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "scope-inter-approval")
	inter := createIntermediateCA(t, h, operator, ceremony.ID, root.ID, spec("scope issuing", 0), "scope-inter")
	issue := func(authority, name string) []byte {
		t.Helper()
		code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/ca/authorities/"+authority+"/issue", operator, "issue-"+name, map[string]any{
			"csr_pem":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hierarchyLeafCSR(t, name+".scope.example.test")})),
			"ttl_seconds": int64((24 * time.Hour).Seconds())})
		var issued struct {
			CertificatePEM string `json:"certificate_pem"`
		}
		if err := json.Unmarshal(body, &issued); err != nil || code != http.StatusCreated {
			t.Fatalf("issue %s = %d %s, %v", name, code, body, err)
		}
		return caCertDER(t, []byte(issued.CertificatePEM))
	}
	issue(root.ID, "direct")
	issue(inter.ID, "leaf")
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	for _, ca := range []struct {
		authority servedCAAuthority
		scoped    bool
	}{{root, false}, {inter, true}} {
		issuer := caCertDER(t, []byte(ca.authority.CertificatePEM))
		service, err := h.srv.managedCARevocationService(ctx, h.tenant, ca.authority.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.generateCRL(ctx, h.tenant); err != nil {
			t.Fatal(err)
		}
		address := origin + "/crl/" + h.tenant + "/authorities/" + ca.authority.ID
		list, found, err := h.store.LatestCRL(ctx, h.tenant, ca.authority.ID)
		if err != nil || !found {
			t.Fatalf("list of %s: %v %v", ca.authority.CommonName, found, err)
		}
		info, err := crypto.ParseCRL(list.DER, issuer)
		if err != nil || (len(info.IssuingDistributionPointURLs) != 0) != ca.scoped {
			t.Fatalf("scope of the list of %s = %v, %v", ca.authority.CommonName, info.IssuingDistributionPointURLs, err)
		}
		if due, err := service.scopeRefreshDue(context.WithoutCancel(ctx), h.tenant); err != nil || due {
			t.Fatalf("the list of %s is published again at once: %v %v", ca.authority.CommonName, due, err)
		}
		relay, err := revcache.New(address, issuer, revcache.Options{Client: front.Client()})
		if err != nil {
			t.Fatal(err)
		}
		if err := relay.Refresh(ctx); err != nil {
			t.Fatalf("a relay refuses the list of %s: %v", ca.authority.CommonName, err)
		}
	}
}
