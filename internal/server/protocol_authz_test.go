// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestProtocolAuthzManifestEnumeratesMountedProtocolSurfaces(t *testing.T) {
	entries := ProtocolAuthzManifest()
	if len(entries) == 0 {
		t.Fatal("protocol authz manifest is empty")
	}

	seen := map[string]ProtocolAuthzEntry{}
	for _, e := range entries {
		if e.Protocol == "" {
			t.Error("protocol authz entry has empty protocol")
		}
		if len(e.FeatureIDs) == 0 {
			t.Errorf("%s has no feature IDs", e.Protocol)
		}
		if len(e.RoutePatterns) == 0 {
			t.Errorf("%s has no route/RPC patterns", e.Protocol)
		}
		if e.Permission == "" && e.PublicRationale == "" {
			t.Errorf("%s has neither permission nor explicit public rationale", e.Protocol)
		}
		if e.Permission != "" && e.PublicRationale != "" {
			t.Errorf("%s declares both permission %q and public rationale %q", e.Protocol, e.Permission, e.PublicRationale)
		}
		if e.TenantMapping == "" {
			t.Errorf("%s has no tenant mapping", e.Protocol)
		}
		if e.PrincipalMapping == "" {
			t.Errorf("%s has no principal mapping", e.Protocol)
		}
		if e.EnablementAuthority == "" {
			t.Errorf("%s has no admin enablement authority", e.Protocol)
		}
		if e.DefaultDenyTest == "" {
			t.Errorf("%s has no default-deny/conformance test reference", e.Protocol)
		}
		placeholder := "TO" + "DO"
		if strings.Contains(e.PublicRationale, placeholder) || strings.Contains(e.TenantMapping, placeholder) || strings.Contains(e.PrincipalMapping, placeholder) {
			t.Errorf("%s contains placeholder authz rationale: %+v", e.Protocol, e)
		}
		seen[e.Protocol] = e
	}

	for _, protocol := range []string{"acme", "est", "scep", "cmp", "ssh", "tsa", "spiffe"} {
		e, ok := seen[protocol]
		if !ok {
			t.Errorf("protocol authz manifest missing %s", protocol)
			continue
		}
		got := append([]string(nil), e.RoutePatterns...)
		want := protocolAuthzRoutePatterns(protocol)
		sort.Strings(got)
		sort.Strings(want)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s route/RPC patterns = %v, want %v", protocol, got, want)
		}
	}
}

func TestProtocolHTTPNamespaceRegistryCoversEveryMountAUD75(t *testing.T) {
	want := map[string][]string{
		"acme": {"/directory", "/directory/", "/acme/"},
		"est":  {"/.well-known/est/"},
		"scep": {"/scep", "/scep/"},
		"cmp":  {"/cmp", "/cmp/"},
		"ssh":  {"/ssh/"},
		"tsa":  {"/tsa", "/tsa/"},
	}
	if len(httpProtocolNames) != len(want) {
		t.Fatalf("HTTP protocol registry has %d names, want %d: %v", len(httpProtocolNames), len(want), httpProtocolNames)
	}
	seen := make(map[string]struct{}, len(httpProtocolNames))
	for _, protocol := range httpProtocolNames {
		if _, duplicate := seen[protocol]; duplicate {
			t.Fatalf("duplicate HTTP protocol registry name %q", protocol)
		}
		seen[protocol] = struct{}{}
		if got := protocolHTTPNamespacePatterns(protocol); !reflect.DeepEqual(got, want[protocol]) {
			t.Errorf("%s namespace patterns=%v, want %v", protocol, got, want[protocol])
		}
		reserved := make(map[string]struct{}, len(want[protocol]))
		for _, pattern := range want[protocol] {
			reserved[pattern] = struct{}{}
		}
		for _, pattern := range protocolHTTPMountPatterns(protocol) {
			if _, ok := reserved[pattern]; !ok {
				t.Errorf("%s enabled mount %q is not reserved from the SPA fallback", protocol, pattern)
			}
		}
	}
}

// These expectations are independent of the manifest builder.
// A namespace reservation alone cannot tell an operator what a child path does.
var protocolAuthzChildRoutes = []struct {
	protocol, pattern string
	status            int
	mediaType         string
}{
	{"acme", "POST /acme/acct/{id}", http.StatusBadRequest, "application/problem+json"},
	{"acme", "POST /acme/acct/{id}/orders", http.StatusBadRequest, "application/problem+json"},
	{"est", "GET /.well-known/est/factory/cacerts", http.StatusOK, "application/pkcs7-mime"},
	{"est", "GET /.well-known/est/factory/csrattrs", http.StatusNoContent, ""},
	{"est", "POST /.well-known/est/factory/simpleenroll", http.StatusUnauthorized, "text/plain"},
	{"est", "POST /.well-known/est/factory/simplereenroll", http.StatusUnauthorized, "text/plain"},
	{"est", "POST /.well-known/est/serverkeygen", http.StatusNotFound, "text/plain"},
	{"scep", "GET /scep/mscep_admin/{policy}", http.StatusUnauthorized, "text/plain"},
	{"ssh", "GET /ssh/krl/signed", http.StatusOK, "application/octet-stream"},
	{"ssh", "GET /ssh/krl/resets", http.StatusOK, "application/json"},
}

func TestProtocolAuthzManifestListsChildRoutes(t *testing.T) {
	entries := ProtocolAuthzManifest()
	for _, route := range protocolAuthzChildRoutes {
		matches := 0
		for _, e := range entries {
			if e.Protocol == route.protocol {
				for _, pattern := range e.RoutePatterns {
					if pattern == route.pattern {
						matches++
					}
				}
			}
		}
		if matches != 1 {
			t.Errorf("%s manifest records %q %d times, want exactly once", route.protocol, route.pattern, matches)
		}
	}
}

func TestServedProtocolAuthzChildRoutes(t *testing.T) {
	enabled := config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}
	h := newServedHarness(t, config.Protocols{ACME: enabled, EST: enabled, SCEP: enabled, SSH: enabled})
	registerServedTenant(t, h, "protocol authorization manifest")
	for _, route := range protocolAuthzChildRoutes {
		t.Run(route.pattern, func(t *testing.T) {
			method, path, _ := strings.Cut(route.pattern, " ")
			path = strings.NewReplacer("{id}", "1", "{policy}", "00000000-0000-4000-8000-000000000001").Replace(path)
			req, err := http.NewRequest(method, h.ts.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := readAllClose(resp)
			if err != nil {
				t.Fatal(err)
			}
			mediaType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
			if resp.StatusCode != route.status || mediaType != route.mediaType {
				t.Fatalf("anonymous response = %d %q, want %d %q", resp.StatusCode, mediaType, route.status, route.mediaType)
			}
			switch route.protocol {
			case "acme":
				var problem struct{ Type string }
				if json.Unmarshal(body, &problem) != nil || problem.Type != "urn:ietf:params:acme:error:malformed" {
					t.Error("unsigned account request did not receive an ACME malformed problem")
				}
			case "scep":
				if !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic ") || resp.Header.Get("Cache-Control") != "no-store" {
					t.Error("missing policy authentication challenge or cache protection")
				}
			case "ssh":
				if resp.Header.Get("X-Trstctl-Tenant-ID") != h.tenant || len(body) == 0 {
					t.Error("missing tenant-scoped trust material")
				}
			}
		})
	}

	// A token allowed to enroll on the default path cannot substitute for
	// either factory proof or turn on server-generated private keys.
	token := seedAPIToken(t, h.store, h.tenant)
	csr := newDeviceCSR(t, "manifest-device")
	base := h.ts.URL + "/.well-known/est/"
	estEnroll(t, h.ts.Client(), base+"factory/simpleenroll", token, csr, http.StatusUnauthorized)
	estEnroll(t, h.ts.Client(), base+"factory/simplereenroll", token, csr, http.StatusUnauthorized)
	estEnroll(t, h.ts.Client(), base+"serverkeygen", token, csr, http.StatusNotFound)
	if h.hasEvent(t, "certificate.recorded") {
		t.Fatal("refused requests issued a credential")
	}
	estEnroll(t, h.ts.Client(), base+"simpleenroll", token, csr, http.StatusOK)
}
