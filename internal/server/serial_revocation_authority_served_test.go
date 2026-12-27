// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// One person who may revoke certificates puts no authority on a list by its
// serial number: that takes the authority's key ceremony.
func TestServedSerialRevocationRefusesAnAuthority(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	rights := []string{"issuers:write", "issuers:read"}
	opener := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "opener", rights)
	custodian := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "custodian", rights)
	rootSpec := map[string]any{"common_name": "Acme Root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()), "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h, opener, "create_root", "", rootSpec, 1, "serial-root")
	approveCACeremony(t, h, custodian, ceremony.ID, 1, "serial-root-ok")
	root := createRootCA(t, h, opener, ceremony.ID, rootSpec, "serial-root-create")
	interSpec := map[string]any{"common_name": "Acme Issuing CA", "max_path_len": 0, "ttl_seconds": int64((180 * 24 * time.Hour).Seconds()), "signature_algorithm": "ecdsa-p256"}
	ceremony = createCACeremony(t, h, opener, "create_intermediate", root.ID, interSpec, 1, "serial-inter")
	approveCACeremony(t, h, custodian, ceremony.ID, 1, "serial-inter-ok")
	inter := createIntermediateCA(t, h, opener, ceremony.ID, root.ID, interSpec, "serial-inter-create")
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	authority, err := h.store.GetCAAuthority(t.Context(), h.tenant, inter.ID)
	if err != nil {
		t.Fatal(err)
	}
	responder, found, err := h.store.ActiveOCSPResponder(t.Context(), h.tenant, root.ID)
	if err != nil {
		t.Fatal(err)
	}

	officer := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "help-desk", []string{"certs:revoke"})
	refused := map[string]string{"the intermediate": authority.Serial, "the intermediate, written with colons": "00:" + strings.ToUpper(authority.Serial)}
	if found {
		refused["the responder"] = responder.Serial
	}
	for what, serial := range refused {
		code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/serial-revocations", officer, "serial-"+what,
			map[string]any{"serial": serial, "confirm_serial": serial, "reason": "superseded"})
		if code != http.StatusUnprocessableEntity {
			t.Errorf("serial revocation of %s = %d %s; want it refused", what, code, body)
		}
	}
	resp, err := h.ts.Client().Get(h.ts.URL + "/crl/" + h.tenant + "/authorities/" + root.ID)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := readAllClose(resp)
	if resp.StatusCode == http.StatusOK {
		list, err := crypto.ParseCRL(der, caCertDER(t, []byte(root.CertificatePEM)))
		if err != nil {
			t.Fatal(err)
		}
		if crlNames(list, authority.Serial) {
			t.Error("the list of the root names its intermediate")
		}
	}
}
