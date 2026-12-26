// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

const (
	fakeOwner  = "11111111-1111-4111-8111-111111111111"
	fakeOwner2 = "11111111-1111-4111-8111-222222222222"
	fakeAgent  = "22222222-2222-4222-8222-222222222222"
)

type fakeCall struct {
	Method, Path, Key string
	Body              map[string]any
}

// fakeTrstctl is a small stateful stand-in for the control plane routes that the
// site resources use. It keeps what the provider sent, so a test can tell what
// a plan or an apply did.
type fakeTrstctl struct {
	t  *testing.T
	mu sync.Mutex

	calls     []fakeCall
	targets   map[string]map[string]any
	identity  map[string]map[string]any // identity id -> fields of the application view
	sources   map[string]map[string]any
	segments  map[string]map[string]any
	schedules map[string]map[string]any
	policies  map[string]map[string]any
	seq       int

	// serverNote is added to a target's settings when it is saved, as a server that fills in defaults does.
	serverNote bool
	// closeNeedsApproval makes a close answer that a second person must approve.
	closeNeedsApproval bool
	// notServed keeps the certificate of a new site from its host, as an agent that is offline does.
	notServed bool
	// closeFails makes a close end halfway under the key that it was asked with.
	closeFails map[string]bool
}

func newFake(t *testing.T) (*fakeTrstctl, *httptest.Server) {
	f := &fakeTrstctl{t: t, targets: map[string]map[string]any{}, identity: map[string]map[string]any{},
		sources: map[string]map[string]any{}, segments: map[string]map[string]any{}, schedules: map[string]map[string]any{}, policies: map[string]map[string]any{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeTrstctl) id(kind string) string {
	f.seq++
	return fmt.Sprintf("%08x-0000-4000-8000-%012x", f.seq, len(kind)*1000+f.seq)
}

func (f *fakeTrstctl) callsTo(method, path string) []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeCall
	for _, c := range f.calls {
		if c.Method == method && c.Path == path {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeTrstctl) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (f *fakeTrstctl) problem(w http.ResponseWriter, status int, detail string) {
	f.reply(w, status, map[string]any{"detail": detail})
}

func (f *fakeTrstctl) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var body map[string]any
	if raw, _ := io.ReadAll(r.Body); len(raw) > 0 {
		_ = json.Unmarshal(raw, &body)
	}
	if r.Method != http.MethodGet && r.URL.Path != "/api/v1/lifecycle/endpoint-bindings/preview" &&
		r.URL.Path != "/api/v1/notification-routing-policies/preview" && r.Header.Get("Idempotency-Key") == "" {
		f.t.Errorf("%s %s sent no Idempotency-Key", r.Method, r.URL.Path)
	}
	f.calls = append(f.calls, fakeCall{r.Method, r.URL.Path, r.Header.Get("Idempotency-Key"), body})
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case strings.HasPrefix(r.URL.Path, "/api/v1/connectors/targets"):
		f.targetRoute(w, r, parts, body)
	case r.URL.Path == "/api/v1/lifecycle/endpoint-bindings/preview":
		f.reply(w, 200, map[string]any{"ready": true, "approval_required": false, "request_fingerprint": "sha256:fp-" + fmt.Sprint(body["identity_name"], body["replace_identity_id"], body["owner_id"]), "changes": []string{}})
	case r.URL.Path == "/api/v1/lifecycle/endpoint-bindings":
		f.createEndpoint(w, body)
	case r.URL.Path == "/api/v1/identities/close":
		f.closeSites(w, r.Header.Get("Idempotency-Key"), body)
	case strings.HasPrefix(r.URL.Path, "/api/v1/identities/"):
		f.identityRoute(w, parts)
	case strings.HasPrefix(r.URL.Path, "/api/v1/discovery/"):
		f.discoveryRoute(w, r, parts, body)
	case strings.HasPrefix(r.URL.Path, "/api/v1/notification-routing-policies"):
		f.policyRoute(w, r, parts, body)
	case r.URL.Path == "/api/v1/agents":
		f.reply(w, 200, map[string]any{"agents": []any{map[string]any{"id": fakeAgent, "name": r.URL.Query().Get("name"), "status": "active"}}})
	case r.URL.Path == "/api/v1/issuance-requests/issuers":
		f.reply(w, 200, map[string]any{"items": []any{
			map[string]any{"source": "platform", "id": "trstctl-issuing-ca", "name": "Built-in CA"},
			map[string]any{"source": "private", "id": "33333333-3333-4333-8333-333333333333", "name": "Corp Issuing CA"}}})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeTrstctl) targetRoute(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	switch {
	case len(parts) == 4 && r.Method == http.MethodPost:
		id := f.id("target")
		f.saveTarget(id, body)
		f.reply(w, 201, f.targets[id])
	case len(parts) == 4 && r.Method == http.MethodGet:
		items := []any{}
		for _, t := range f.targets {
			items = append(items, t)
		}
		f.reply(w, 200, map[string]any{"items": items})
	case len(parts) == 6 && parts[5] == "impact":
		items := []any{}
		for _, v := range f.identity {
			if dest, _ := v["destination"].(map[string]any); dest["target_id"] == parts[4] {
				items = append(items, v["identity"])
			}
		}
		f.reply(w, 200, map[string]any{"kind": "deployment_target", "name": "x", "identities": items, "approvals": []any{}})
	case len(parts) == 5:
		t, ok := f.targets[parts[4]]
		switch {
		case !ok:
			f.problem(w, 404, "not found")
		case r.Method == http.MethodGet:
			f.reply(w, 200, t)
		case r.Method == http.MethodPut:
			f.saveTarget(parts[4], body)
			f.reply(w, 200, f.targets[parts[4]])
		case r.Method == http.MethodDelete:
			delete(f.targets, parts[4])
			w.WriteHeader(204)
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeTrstctl) saveTarget(id string, body map[string]any) {
	cfg, _ := body["config"].(map[string]any)
	if cfg == nil {
		cfg = map[string]any{}
	}
	if f.serverNote {
		cfg["server_default"] = "filled in"
	}
	enabled, ok := body["enabled"].(bool)
	if !ok {
		enabled = true
	}
	f.targets[id] = map[string]any{"id": id, "name": body["name"], "connector": body["connector"], "config": cfg, "enabled": enabled, "revision_id": "rev-" + fmt.Sprint(f.seq)}
	f.seq++
}

func (f *fakeTrstctl) createEndpoint(w http.ResponseWriter, body map[string]any) {
	want := "sha256:fp-" + fmt.Sprint(body["identity_name"], body["replace_identity_id"], body["owner_id"])
	if body["preview_fingerprint"] != want {
		f.problem(w, 409, "endpoint binding changed after preview")
		return
	}
	if body["replace_identity_id"] == nil {
		// The server sets the same name up again on the identity that already serves it.
		for id, v := range f.identity {
			if ident := v["identity"].(map[string]any); ident["name"] == body["identity_name"] && ident["status"] != "retired" {
				f.reply(w, 201, map[string]any{"identity": map[string]any{"id": id}})
				return
			}
		}
	}
	id := f.id("identity")
	issuer, _ := body["issuer"].(map[string]any)
	target := f.targets[fmt.Sprint(body["target_id"])]
	f.identity[id] = map[string]any{
		"identity":        map[string]any{"id": id, "name": body["identity_name"], "status": "issued", "kind": "x509_certificate", "attributes": chosenAttributes(body)},
		"inventory_state": "served", "owner": map[string]any{"id": body["owner_id"]},
		"issuer":   map[string]any{"source": issuer["source"], "id": issuer["id"], "certificate_issuer": "Fake CA"},
		"defaults": map[string]any{"owner_id": body["owner_id"]}, "destination": map[string]any{"target_id": body["target_id"], "name": target["name"]},
		"certificate": map[string]any{"serial": "0a" + id[:2], "not_after": "2027-01-01T00:00:00Z", "placement": "on_server", "status": "active"},
		"renewal":     map[string]any{"next_action": "renews automatically"}, "served": map[string]any{"fingerprint": "ab", "matches_current": true},
	}
	if f.notServed {
		f.identity[id]["inventory_state"] = "issued"
	}
	f.reply(w, 201, map[string]any{"identity": map[string]any{"id": id}})
}

// serveAll lets every host serve its newest certificate.
func (f *fakeTrstctl) serveAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notServed = false
	for _, v := range f.identity {
		v["inventory_state"] = "served"
	}
}

func (f *fakeTrstctl) identityRoute(w http.ResponseWriter, parts []string) {
	if len(parts) == 5 && parts[4] == "application" {
		if v, ok := f.identity[parts[3]]; ok {
			f.reply(w, 200, v)
			return
		}
	}
	if len(parts) == 3 {
		items := []any{}
		for id, v := range f.identity {
			items = append(items, v["identity"].(map[string]any))
			_ = id
		}
		f.reply(w, 200, map[string]any{"items": items})
		return
	}
	f.problem(w, 404, "not found")
}

func (f *fakeTrstctl) closeSites(w http.ResponseWriter, key string, body map[string]any) {
	ids, _ := body["identity_ids"].([]any)
	id := fmt.Sprint(ids[0])
	v, ok := f.identity[id]
	if !ok {
		f.problem(w, 404, "identity "+id+" was not found")
		return
	}
	preview, _ := body["preview"].(bool)
	item := map[string]any{"identity_id": id, "name": v["identity"].(map[string]any)["name"], "state": "issued", "result": "would_close",
		"steps": []string{"Renewal stops.", "The certificate is revoked with the reason cessationOfOperation."}, "yours": []string{"Remove the site from the configuration of its web server."}}
	if !preview {
		if f.closeNeedsApproval {
			f.problem(w, 403, "approval_required:revoke request_id=req-1 waits")
			return
		}
		if f.closeFails[key] {
			item["result"], item["detail"] = "failed", "The certificate is revoked, and the identity could not be retired."
			f.reply(w, 200, map[string]any{"preview": false, "items": []any{item}})
			return
		}
		v["identity"].(map[string]any)["status"] = "retired"
		f.removeUnusedTarget(fmt.Sprint(v["destination"].(map[string]any)["target_id"]))
		item["result"] = "closed"
	}
	f.reply(w, 200, map[string]any{"preview": preview, "approval_required": f.closeNeedsApproval, "items": []any{item}})
}

func (f *fakeTrstctl) discoveryRoute(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	switch {
	case r.URL.Path == "/api/v1/discovery/segments" && r.Method == http.MethodPost:
		name := fmt.Sprint(body["name"])
		if f.segments[name] == nil {
			f.segments[name] = map[string]any{"id": f.id("segment")}
		}
		for _, field := range []string{"name", "ranges", "staleness_hours", "excluded", "exclusion_reason"} {
			f.segments[name][field] = body[field]
		}
		f.reply(w, 201, f.segments[name])
	case r.URL.Path == "/api/v1/discovery/segments":
		items := []any{}
		for _, s := range f.segments {
			items = append(items, s)
		}
		f.reply(w, 200, map[string]any{"items": items})
	case r.URL.Path == "/api/v1/discovery/sources" && r.Method == http.MethodPost:
		for id, s := range f.sources {
			switch {
			case s["name"] != body["name"]:
				continue
			case reflect.DeepEqual(s["config"], body["config"]):
				f.reply(w, 201, s)
			default:
				f.reply(w, 409, map[string]any{"status": 409, "detail": "a discovery source with this name already exists with other settings, so nothing was changed; update source " + id + ", or choose another name"})
			}
			return
		}
		id := f.id("source")
		f.sources[id] = map[string]any{"id": id, "kind": body["kind"], "name": body["name"], "config": body["config"]}
		f.reply(w, 201, f.sources[id])
	case strings.HasPrefix(r.URL.Path, "/api/v1/discovery/sources/") && r.Method == http.MethodPut:
		s, ok := f.sources[strings.TrimPrefix(r.URL.Path, "/api/v1/discovery/sources/")]
		if !ok {
			f.reply(w, 404, map[string]any{"status": 404, "detail": "discovery source not found"})
			return
		}
		s["name"], s["config"] = body["name"], body["config"]
		f.reply(w, 200, s)
	case r.URL.Path == "/api/v1/discovery/sources":
		items := []any{}
		for _, s := range f.sources {
			items = append(items, s)
		}
		f.reply(w, 200, map[string]any{"items": items})
	case r.URL.Path == "/api/v1/discovery/schedules" && r.Method == http.MethodPost:
		id := f.id("schedule")
		f.schedules[id] = map[string]any{"id": id, "source_id": body["source_id"], "name": body["name"], "interval_seconds": body["interval_seconds"], "enabled": body["enabled"]}
		f.reply(w, 201, f.schedules[id])
	case r.URL.Path == "/api/v1/discovery/schedules":
		items := []any{}
		for _, s := range f.schedules {
			items = append(items, s)
		}
		f.reply(w, 200, map[string]any{"items": items})
	case len(parts) >= 5 && parts[3] == "schedules":
		s, ok := f.schedules[parts[4]]
		if !ok {
			f.problem(w, 404, "not found")
			return
		}
		if len(parts) == 6 {
			switch parts[5] {
			case "pause":
				s["enabled"] = false
			case "resume":
				s["enabled"] = true
			case "retire":
				s["retired_at"] = "2026-12-25T00:00:00Z"
			}
		}
		f.reply(w, 200, s)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeTrstctl) policyRoute(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	norm := func() map[string]any {
		out := map[string]any{}
		for k, v := range body {
			out[k] = v
		}
		if out["scope_kind"] == nil {
			out["scope_kind"] = "manual"
		}
		if out["digest_timezone"] == nil {
			out["digest_timezone"] = "UTC"
		}
		return out
	}
	switch {
	case len(parts) == 4 && parts[3] == "preview":
		missing := []string{}
		for _, c := range asStrings(body["default_channels"]) {
			if strings.EqualFold(c, "pagerduty") {
				missing = append(missing, c)
			}
		}
		f.reply(w, 200, map[string]any{"ready": len(missing) == 0, "blockers": []string{"Configure and enable every requested channel before saving this automatic route: " + strings.Join(missing, ", ") + "."}, "missing_channels": missing})
	case len(parts) == 3 && r.Method == http.MethodPost:
		p := norm()
		id := f.id("policy")
		p["id"] = id
		f.lowercaseChannels(p)
		f.policies[id] = p
		f.reply(w, 201, p)
	case len(parts) == 3:
		items := []any{}
		for _, p := range f.policies {
			items = append(items, p)
		}
		f.reply(w, 200, map[string]any{"items": items})
	default:
		p, ok := f.policies[parts[3]]
		switch {
		case !ok:
			f.problem(w, 404, "not found")
		case r.Method == http.MethodGet:
			f.reply(w, 200, p)
		case r.Method == http.MethodPut:
			n := norm()
			n["id"] = parts[3]
			f.lowercaseChannels(n)
			f.policies[parts[3]] = n
			f.reply(w, 200, n)
		case r.Method == http.MethodDelete:
			delete(f.policies, parts[3])
			w.WriteHeader(204)
		}
	}
}

// lowercaseChannels is what the server does to channel ids.
func (f *fakeTrstctl) lowercaseChannels(p map[string]any) {
	for _, key := range []string{"default_channels"} {
		var out []string
		for _, c := range asStrings(p[key]) {
			out = append(out, canonicalChannel(c))
		}
		p[key] = out
	}
}

func asStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, e := range list {
		out = append(out, fmt.Sprint(e))
	}
	return out
}

// tofuPath is the OpenTofu or Terraform program that the plugin tests drive, or
// empty when there is none.
func tofuPath() string {
	if p := os.Getenv("TRSTCTL_TERRAFORM_PATH"); p != "" {
		return p
	}
	for _, name := range []string{"tofu", "terraform"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

// runPluginTest runs steps against a fake control plane with a real OpenTofu or Terraform.
func runPluginTest(t *testing.T, f *fakeTrstctl, srv *httptest.Server, steps []resource.TestStep) {
	t.Helper()
	path := tofuPath()
	if path == "" {
		t.Skip("needs tofu or terraform on PATH, or TRSTCTL_TERRAFORM_PATH")
	}
	t.Setenv("TF_ACC", "1")
	t.Setenv("TF_ACC_TERRAFORM_PATH", path)
	if strings.Contains(filepath.Base(path), "tofu") {
		t.Setenv("TF_ACC_PROVIDER_HOST", "registry.opentofu.org")
		t.Setenv("TF_ACC_PROVIDER_NAMESPACE", "hashicorp")
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){
			"trstctl": providerserver.NewProtocol6WithError(NewWithHTTPClient("test", srv.Client())()),
		},
		Steps: steps,
	})
}

func providerBlock(url string) string {
	return fmt.Sprintf("provider \"trstctl\" {\n  endpoint = %q\n  token = \"tok-test\"\n}\n", url)
}

// removeUnusedTarget deletes a destination that no site in service uses, as closing a site does.
func (f *fakeTrstctl) removeUnusedTarget(id string) {
	for _, v := range f.identity {
		if dest := v["destination"].(map[string]any); dest["target_id"] == id && v["identity"].(map[string]any)["status"] != "retired" {
			return
		}
	}
	delete(f.targets, id)
}

// chosenAttributes are the attributes that the server keeps on an identity when somebody chose them.
func chosenAttributes(body map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{"profile_name", "subject_key_algorithm"} {
		if v, ok := body[key].(string); ok && v != "" {
			out[key] = v
		}
	}
	return out
}
