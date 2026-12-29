// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func targetConfig(url, name, cert string) string {
	return providerBlock(url) + fmt.Sprintf(`
resource "trstctl_deployment_target" "web" {
  name      = %q
  connector = "nginx"
  config_json = jsonencode({
    executor           = "agent"
    required_agent_id  = %q
    cert_path          = %q
    verify_server_name = "shop.example.test"
  })
}
`, name, fakeAgent, cert)
}

func TestDeploymentTargetCreatesReadsUpdatesAndImports(t *testing.T) {
	f, srv := newFake(t)
	f.serverNote = true // the server adds a setting of its own: that is no drift
	runPluginTest(t, f, srv, []resource.TestStep{
		{
			Config: targetConfig(srv.URL, "web-1-nginx", "/etc/nginx/tls/a.crt"),
			Check:  resource.TestCheckResourceAttr("trstctl_deployment_target.web", "enabled", "true"),
		},
		{
			// A second plan finds nothing to do, although the server added a default.
			Config:             targetConfig(srv.URL, "web-1-nginx", "/etc/nginx/tls/a.crt"),
			PlanOnly:           true,
			ExpectNonEmptyPlan: false,
		},
		{
			Config: targetConfig(srv.URL, "web-1-nginx", "/etc/nginx/tls/b.crt"),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("trstctl_deployment_target.web", plancheck.ResourceActionUpdate),
			}},
		},
		{
			ResourceName:      "trstctl_deployment_target.web",
			ImportState:       true,
			ImportStateId:     "web-1-nginx",
			ImportStateVerify: true,
			// An import reads the settings with the default that the server added; the next plan shows it.
			ImportStateVerifyIgnore: []string{"config_json"},
		},
		{
			// Somebody changes the settings in the console: the plan shows it and apply repairs it.
			PreConfig: func() {
				f.mu.Lock()
				defer f.mu.Unlock()
				for _, tg := range f.targets {
					tg["config"].(map[string]any)["cert_path"] = "/tmp/by-hand.crt"
				}
			},
			Config:             targetConfig(srv.URL, "web-1-nginx", "/etc/nginx/tls/b.crt"),
			PlanOnly:           true,
			ExpectNonEmptyPlan: true,
		},
		{
			Config: targetConfig(srv.URL, "web-1-nginx", "/etc/nginx/tls/b.crt"),
			Check: func(*terraform.State) error {
				f.mu.Lock()
				defer f.mu.Unlock()
				for _, tg := range f.targets {
					if got := tg["config"].(map[string]any)["cert_path"]; got != "/etc/nginx/tls/b.crt" {
						return fmt.Errorf("cert_path = %v after apply", got)
					}
				}
				return nil
			},
		},
	})
}

func TestDeploymentTargetRefusesBadSettingsAtPlanTime(t *testing.T) {
	f, srv := newFake(t)
	runPluginTest(t, f, srv, []resource.TestStep{
		{
			Config:      providerBlock(srv.URL) + "resource \"trstctl_deployment_target\" \"x\" {\n name = \"x\"\n connector = \"nginx\"\n config_json = \"[1]\"\n}\n",
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(`must be a JSON object`),
		},
		{
			Config:      providerBlock(srv.URL) + "resource \"trstctl_deployment_target\" \"x\" {\n name = \"x\"\n connector = \"nginx\"\n config_json = jsonencode({required_agent_id = \"web-1\"})\n}\n",
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(`required_agent_id must be the id of an agent`),
		},
	})
	if n := len(f.calls); n != 0 {
		t.Fatalf("plan-time validation made %d API calls", n)
	}
}

func siteConfig(url string, extra string) string {
	return providerBlock(url) + targetBody + fmt.Sprintf(`
data "trstctl_certificate_authority" "ca" {
  name = "Corp Issuing CA"
}

resource "trstctl_endpoint" "shop" {
  name          = "shop.example.test"
  owner_id      = %q
  target_id     = trstctl_deployment_target.web.id
  issuer_source = data.trstctl_certificate_authority.ca.source
  issuer_id     = data.trstctl_certificate_authority.ca.id
  %s
}

data "trstctl_endpoint_certificate" "shop" {
  endpoint_id = trstctl_endpoint.shop.id
}
`, fakeOwner, extra)
}

var targetBody = `
resource "trstctl_deployment_target" "web" {
  name        = "web-1-nginx"
  connector   = "nginx"
  config_json = jsonencode({ executor = "agent", cert_path = "/etc/nginx/tls/shop.crt" })
}
`

func TestEndpointReviewsCreatesAndReadsTheCertificate(t *testing.T) {
	f, srv := newFake(t)
	runPluginTest(t, f, srv, []resource.TestStep{
		{
			Config: siteConfig(srv.URL, ""),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("trstctl_endpoint.shop", "status", "issued"),
				resource.TestCheckResourceAttr("trstctl_endpoint.shop", "on_destroy", "keep"),
				resource.TestCheckResourceAttr("trstctl_endpoint.shop", "issuer_source", "private"),
				resource.TestCheckResourceAttrSet("data.trstctl_endpoint_certificate.shop", "serial"),
				resource.TestCheckResourceAttr("data.trstctl_endpoint_certificate.shop", "issuer", "Fake CA"),
				resource.TestCheckResourceAttr("data.trstctl_endpoint_certificate.shop", "served_matches_current", "true"),
				func(*terraform.State) error {
					creates := f.callsTo("POST", "/api/v1/lifecycle/endpoint-bindings")
					if len(creates) != 1 || creates[0].Key == "" {
						return fmt.Errorf("creates = %+v", creates)
					}
					if creates[0].Body["preview_fingerprint"] == "" || creates[0].Body["replace_identity_id"] != nil {
						return fmt.Errorf("create body = %v", creates[0].Body)
					}
					return nil
				},
			),
		},
		{Config: siteConfig(srv.URL, ""), PlanOnly: true},
		{
			// Somebody gives the site another profile in the console.
			PreConfig: func() {
				f.mu.Lock()
				defer f.mu.Unlock()
				for _, v := range f.identity {
					v["identity"].(map[string]any)["attributes"] = map[string]any{"profile_name": "by-hand"}
				}
			},
			Config:             siteConfig(srv.URL, ""),
			PlanOnly:           true,
			ExpectNonEmptyPlan: true,
		},
		{Config: siteConfig(srv.URL, `on_destroy = "close"`)},
	})
}

func TestEndpointReplacesTheCertificateBeforeClosingTheOldOne(t *testing.T) {
	f, srv := newFake(t)
	var first string
	runPluginTest(t, f, srv, []resource.TestStep{
		{
			Config: siteConfig(srv.URL, ""),
			Check: func(s *terraform.State) error {
				first = s.RootModule().Resources["trstctl_endpoint.shop"].Primary.ID
				return nil
			},
		},
		{
			Config: strings.ReplaceAll(siteConfig(srv.URL, ""), fakeOwner, fakeOwner2),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("trstctl_endpoint.shop", plancheck.ResourceActionUpdate),
			}},
			Check: func(s *terraform.State) error {
				second := s.RootModule().Resources["trstctl_endpoint.shop"].Primary.ID
				if second == first {
					return fmt.Errorf("the identity did not change")
				}
				creates := f.callsTo("POST", "/api/v1/lifecycle/endpoint-bindings")
				if len(creates) != 2 || creates[1].Body["replace_identity_id"] != first {
					return fmt.Errorf("the second create does not name %s as replaced: %+v", first, creates)
				}
				closes := f.callsTo("POST", "/api/v1/identities/close")
				last := closes[len(closes)-1]
				if ids := fmt.Sprint(last.Body["identity_ids"]); ids != "["+first+"]" || last.Body["preview"] == true {
					return fmt.Errorf("the old identity was not closed: %+v", last)
				}
				return nil
			},
		},
		{Config: strings.ReplaceAll(siteConfig(srv.URL, `on_destroy = "close"`), fakeOwner, fakeOwner2)},
	})
}

// Closing revokes the old certificate. A host that does not serve the new one yet still needs the old one.
func TestEndpointKeepsTheOldCertificateUntilTheHostServesTheNewOne(t *testing.T) {
	f, srv := newFake(t)
	closes := func() (n int) {
		for _, c := range f.callsTo("POST", "/api/v1/identities/close") {
			if c.Body["preview"] != true {
				n++
			}
		}
		return n
	}
	other := strings.ReplaceAll(siteConfig(srv.URL, `wait_for_certificate = "1s"`), fakeOwner, fakeOwner2)
	runPluginTest(t, f, srv, []resource.TestStep{
		{Config: siteConfig(srv.URL, `wait_for_certificate = "1s"`)},
		{
			PreConfig:   func() { f.mu.Lock(); f.notServed = true; f.mu.Unlock() },
			Config:      other,
			ExpectError: regexp.MustCompile(`The old one stays valid until the next apply`),
		},
		{
			// The replacement stays as an open point in the plan, and nothing was closed.
			PreConfig: func() {
				if n := closes(); n != 0 {
					t.Errorf("%d sites closed while the host still served the old certificate", n)
				}
			},
			Config: other, PlanOnly: true, ExpectNonEmptyPlan: true,
		},
		{
			// The host is back, and the close stops halfway.
			PreConfig: func() {
				f.serveAll()
				f.mu.Lock()
				defer f.mu.Unlock()
				f.closeFails = map[string]bool{}
				for id := range f.identity {
					f.closeFails[stableIdempotencyKey("endpoint", "close", id)] = true
				}
			},
			Config:      other,
			ExpectError: regexp.MustCompile(`The old one stays valid until the next apply`),
		},
		{
			// The next apply repeats the close under the same key, which trstctl runs again.
			PreConfig: func() { f.mu.Lock(); f.closeFails = nil; f.mu.Unlock() },
			Config:    other,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("trstctl_endpoint.shop", "replaced_identity_ids.#", "0"),
				resource.TestCheckResourceAttr("trstctl_endpoint.shop", "inventory_state", "served"),
				func(*terraform.State) error {
					if n := len(f.callsTo("POST", "/api/v1/lifecycle/endpoint-bindings")); n != 2 {
						return fmt.Errorf("%d sites set up, want the first and its replacement", n)
					}
					if n := closes(); n != 2 {
						return fmt.Errorf("%d closes, want one that failed and one that worked", n)
					}
					return nil
				},
			),
		},
		{Config: other, PlanOnly: true},
		{
			PreConfig: func() { f.mu.Lock(); f.closeFails = nil; f.mu.Unlock() },
			Config:    strings.ReplaceAll(siteConfig(srv.URL, `on_destroy = "close"`), fakeOwner, fakeOwner2),
		},
	})
}

func TestEndpointDestroyKeepsTheSiteByDefaultAndClosesWhenAsked(t *testing.T) {
	f, srv := newFake(t)
	runPluginTest(t, f, srv, []resource.TestStep{
		{Config: siteConfig(srv.URL, `on_destroy = "close"`)},
		{Config: providerBlock(srv.URL), Destroy: true},
	})
	var real int
	for _, c := range f.callsTo("POST", "/api/v1/identities/close") {
		if c.Body["preview"] != true {
			real++
		}
	}
	if real != 1 {
		t.Fatalf("a destroy with on_destroy = close sent %d close commands, want 1", real)
	}

	// With the default, the site stays in service, and so does the destination it needs:
	// deleting that would end the renewal that the default promises.
	f2, srv2 := newFake(t)
	runPluginTest(t, f2, srv2, []resource.TestStep{
		{Config: siteConfig(srv2.URL, "")},
		{Config: providerBlock(srv2.URL), Destroy: true, ExpectError: regexp.MustCompile(`still in service on this destination`)},
		{Config: siteConfig(srv2.URL, `on_destroy = "close"`)},
	})
	if n := len(f2.callsTo("POST", "/api/v1/identities/close")); n == 0 {
		t.Fatal("the final destroy never closed the site")
	}
}

func TestEndpointIsRecreatedWhenTheSiteWasClosedOutsideTerraform(t *testing.T) {
	f, srv := newFake(t)
	runPluginTest(t, f, srv, []resource.TestStep{
		{Config: siteConfig(srv.URL, "")},
		{
			PreConfig: func() {
				f.mu.Lock()
				defer f.mu.Unlock()
				for _, v := range f.identity {
					v["identity"].(map[string]any)["status"] = "retired"
				}
			},
			Config:             siteConfig(srv.URL, ""),
			PlanOnly:           true,
			ExpectNonEmptyPlan: true,
		},
	})
}

func TestEndpointRefusesWhatTheServerWouldRefuse(t *testing.T) {
	f, srv := newFake(t)
	bad := func(extra, want string) resource.TestStep {
		return resource.TestStep{Config: siteConfig(srv.URL, extra), PlanOnly: true, ExpectError: regexp.MustCompile(want)}
	}
	runPluginTest(t, f, srv, []resource.TestStep{
		bad(`subject_key_algorithm = "RSA-1024"`, `Use ECDSA-P256, ML-DSA-44`),
		bad(`on_destroy = "forget"`, `Use keep or close`),
		bad(`wait_for_certificate = "soon"`, `Use a duration such as 5m`),
		{
			Config:      strings.ReplaceAll(siteConfig(srv.URL, ""), fakeOwner, "alice"),
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(`id of an existing object`),
		},
	})
}

func scanConfig(url, interval, enabled string) string {
	return namedScanConfig(url, "lan-tls", "10.0.0.0/30", interval, enabled)
}

func namedScanConfig(url, name, cidr, interval, enabled string) string {
	sched := ""
	if interval != "" {
		sched = fmt.Sprintf("schedule_interval = %q\n  schedule_enabled = %s", interval, enabled)
	}
	return providerBlock(url) + fmt.Sprintf(`
resource "trstctl_discovery_source" "lan" {
  name        = %q
  kind        = "network"
  config_json = jsonencode({ segment = "lan", cidr = %q, ports = [443] })
  %s
}
`, name, cidr, sched)
}

// New settings and a new name change the source where it is, so its findings and its schedule
// stay with it.
func TestDiscoverySourceIsChangedWhereItIs(t *testing.T) {
	f, srv := newFake(t)
	is := func(name, cidr string) resource.TestCheckFunc {
		return func(*terraform.State) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.sources) != 1 || len(f.schedules) != 1 {
				return fmt.Errorf("%d sources and %d schedules, want one of each", len(f.sources), len(f.schedules))
			}
			for _, s := range f.sources {
				if config, _ := s["config"].(map[string]any); s["name"] != name || config["cidr"] != cidr {
					return fmt.Errorf("source = %v, want %s with %s", s, name, cidr)
				}
			}
			return nil
		}
	}
	runPluginTest(t, f, srv, []resource.TestStep{
		{Config: scanConfig(srv.URL, "24h", "true"), Check: is("lan-tls", "10.0.0.0/30")},
		{Config: namedScanConfig(srv.URL, "lan-tls", "10.0.1.0/30", "24h", "true"), Check: is("lan-tls", "10.0.1.0/30")},
		{Config: namedScanConfig(srv.URL, "branch-tls", "10.0.1.0/30", "24h", "true"), Check: is("branch-tls", "10.0.1.0/30")},
		{Config: namedScanConfig(srv.URL, "branch-tls", "10.0.1.0/30", "24h", "true"), PlanOnly: true},
	})
}

func TestDiscoverySourceKeepsItsScheduleInStep(t *testing.T) {
	f, srv := newFake(t)
	active := func() (n int, interval any, enabled any) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, s := range f.schedules {
			if s["retired_at"] == nil {
				n, interval, enabled = n+1, s["interval_seconds"], s["enabled"]
			}
		}
		return
	}
	runPluginTest(t, f, srv, []resource.TestStep{
		{
			Config: scanConfig(srv.URL, "24h", "true"),
			Check: func(*terraform.State) error {
				if n, iv, _ := active(); n != 1 || fmt.Sprint(iv) != "86400" {
					return fmt.Errorf("active schedules = %d, interval %v", n, iv)
				}
				return nil
			},
		},
		{Config: scanConfig(srv.URL, "24h", "true"), PlanOnly: true},
		{
			Config: scanConfig(srv.URL, "24h", "false"),
			Check: func(*terraform.State) error {
				if _, _, en := active(); en != false {
					return fmt.Errorf("enabled = %v, want paused", en)
				}
				return nil
			},
		},
		{
			Config: scanConfig(srv.URL, "6h", "true"),
			Check: func(*terraform.State) error {
				if n, iv, _ := active(); n != 1 || fmt.Sprint(iv) != "21600" {
					return fmt.Errorf("after a new interval: active schedules = %d, interval %v", n, iv)
				}
				if len(f.schedules) != 2 {
					return fmt.Errorf("%d schedules in all, want the retired one and the new one", len(f.schedules))
				}
				return nil
			},
		},
		{
			// A schedule that somebody retired in the console comes back.
			PreConfig: func() {
				f.mu.Lock()
				defer f.mu.Unlock()
				for _, s := range f.schedules {
					s["retired_at"] = "2026-12-25T00:00:00Z"
				}
			},
			Config:             scanConfig(srv.URL, "6h", "true"),
			PlanOnly:           true,
			ExpectNonEmptyPlan: true,
		},
		{Config: scanConfig(srv.URL, "", ""), Check: func(*terraform.State) error {
			if n, _, _ := active(); n != 0 {
				return fmt.Errorf("%d schedules still active after the interval was removed", n)
			}
			return nil
		}},
	})
	if len(f.sources) != 1 {
		t.Fatalf("%d sources after destroy, want the one that trstctl cannot delete", len(f.sources))
	}
}

// trstctl cannot delete a source, so a destroy leaves it. The next create takes it back, and
// leaves alone a source that somebody else set up.
func TestDiscoverySourceIsTakenBackAfterADestroy(t *testing.T) {
	f, srv := newFake(t)
	config := scanConfig(srv.URL, "24h", "true")
	runPluginTest(t, f, srv, []resource.TestStep{
		{Config: config},
		{Config: config, Destroy: true},
		{Config: config},
	})
	if len(f.sources) != 1 {
		t.Fatalf("%d sources, want the one that was taken back", len(f.sources))
	}
	for _, s := range f.sources {
		s["config"] = map[string]any{"segment": "lan", "cidr": "10.9.0.0/30"}
	}
	runPluginTest(t, f, srv, []resource.TestStep{{Config: config, ExpectError: regexp.MustCompile(`exists already`)}})
}

func TestOwnerThatHistoryKeepsIsForgottenWithAWarning(t *testing.T) {
	open, none := 2, 0
	for _, tc := range []struct {
		err  error
		kept bool
	}{
		{&Error{StatusCode: 409, Code: "owner_has_identities", OpenIdentities: &none}, true},
		{&Error{StatusCode: 409, Code: "owner_has_identities", OpenIdentities: &open}, false},
		{&Error{StatusCode: 409, Code: "owner_has_identities"}, false}, // an older server does not say
		{&Error{StatusCode: 409, Code: "owner_in_use"}, false},
		{nil, false},
	} {
		if got := keptForHistory(tc.err); got != tc.kept {
			t.Errorf("keptForHistory(%+v) = %v, want %v", tc.err, got, tc.kept)
		}
	}
}

func TestDiscoverySourceRefusesATooShortInterval(t *testing.T) {
	f, srv := newFake(t)
	runPluginTest(t, f, srv, []resource.TestStep{{
		Config: scanConfig(srv.URL, "10s", "true"), PlanOnly: true, ExpectError: regexp.MustCompile(`at least 1m`),
	}})
}

func routeConfig(url, channels, extra string) string {
	return providerBlock(url) + fmt.Sprintf(`
resource "trstctl_notification_routing_policy" "warn" {
  name            = "certificate warnings"
  scope_kind      = "global"
  default_channels = %s
  %s
}
`, channels, extra)
}

func TestRoutingPolicyTreatsChannelNamesLikeTheServerDoes(t *testing.T) {
	f, srv := newFake(t)
	runPluginTest(t, f, srv, []resource.TestStep{
		{Config: routeConfig(srv.URL, `["Slack", "Teams"]`, ``)},
		// The server stores slack and msteams; the plan must still be empty.
		{Config: routeConfig(srv.URL, `["Slack", "Teams"]`, ``), PlanOnly: true},
		{
			Config: routeConfig(srv.URL, `["slack"]`, `digest_interval_seconds = 7200`),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("trstctl_notification_routing_policy.warn", plancheck.ResourceActionUpdate),
			}},
		},
		{
			ResourceName: "trstctl_notification_routing_policy.warn", ImportState: true, ImportStateId: "certificate warnings", ImportStateVerify: true,
		},
	})
}

// A channel that the same run creates has no id at plan time; the policy that names it is no empty one.
func TestRoutingPolicyMayNameAChannelThatTheRunCreates(t *testing.T) {
	f, srv := newFake(t)
	runPluginTest(t, f, srv, []resource.TestStep{{
		Config: providerBlock(srv.URL) + `
resource "trstctl_notification_routing_policy" "warn" {
  name             = "warnings"
  default_channels = [trstctl_notification_channel.slack.id]
}
resource "trstctl_notification_channel" "slack" {
  channel_type = "slack"
  endpoint_url = "https://hooks.slack.com/services/T000/B000/replace-me"
}
`,
		PlanOnly:           true,
		ExpectNonEmptyPlan: true,
	}})
}

func TestRoutingPolicyStopsAtAChannelThatIsNotReady(t *testing.T) {
	f, srv := newFake(t)
	runPluginTest(t, f, srv, []resource.TestStep{{
		Config: routeConfig(srv.URL, `["pagerduty"]`, ``), ExpectError: regexp.MustCompile(`Configure and enable every requested channel`),
	}})
	if n := len(f.callsTo("POST", "/api/v1/notification-routing-policies")); n != 0 {
		t.Fatalf("a policy with a channel that is not ready was saved %d times", n)
	}
}

func TestRoutingPolicyRefusesBadScopeAtPlanTime(t *testing.T) {
	f, srv := newFake(t)
	bad := func(config, want string) resource.TestStep {
		return resource.TestStep{Config: providerBlock(srv.URL) + config, PlanOnly: true, ExpectError: regexp.MustCompile(want)}
	}
	runPluginTest(t, f, srv, []resource.TestStep{
		bad("resource \"trstctl_notification_routing_policy\" \"x\" {\n name = \"x\"\n scope_kind = \"owner\"\n scope_ref = \"alice\"\n default_channels = [\"slack\"]\n}\n", `owner/<owner id>`),
		bad("resource \"trstctl_notification_routing_policy\" \"x\" {\n name = \"x\"\n}\n", `at least one channel`),
		bad("resource \"trstctl_notification_routing_policy\" \"x\" {\n name = \"x\"\n channels_by_severity = { fatal = [\"slack\"] }\n}\n", `severity fatal is unknown`),
		bad("resource \"trstctl_notification_routing_policy\" \"x\" {\n name = \"x\"\n default_channels = [\"slack\"]\n digest_interval_seconds = 60\n}\n", `3600 to 604800`),
	})
}

func TestSiteDataSourcesFindByName(t *testing.T) {
	f, srv := newFake(t)
	runPluginTest(t, f, srv, []resource.TestStep{{
		Config: providerBlock(srv.URL) + `
data "trstctl_agent" "web" {
  name = "web-1"
}
data "trstctl_certificate_authority" "builtin" {
  name = "Built-in CA"
}
`,
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("data.trstctl_agent.web", "id", fakeAgent),
			resource.TestCheckResourceAttr("data.trstctl_certificate_authority.builtin", "source", "platform"),
			resource.TestCheckResourceAttr("data.trstctl_certificate_authority.builtin", "id", "trstctl-issuing-ca"),
		),
	}})
}

// A segment is declared, changed where it is, imported by name, and never silently taken
// over from someone else who declared it with other settings.
func TestDiscoverySegmentIsDeclaredAndChanged(t *testing.T) {
	f, srv := newFake(t)
	config := func(ranges string, extra string) string {
		return providerBlock(srv.URL) + fmt.Sprintf("resource \"trstctl_discovery_segment\" \"lan\" {\n  name = \"lan\"\n  ranges = [%q]\n  %s\n}\n", ranges, extra)
	}
	is := func(ranges string, hours float64) resource.TestCheckFunc {
		return func(*terraform.State) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			s := f.segments["lan"]
			if len(f.segments) != 1 || fmt.Sprint(s["ranges"]) != "["+ranges+"]" || s["staleness_hours"] != hours {
				return fmt.Errorf("segments = %v, want lan with %s for %v hours", f.segments, ranges, hours)
			}
			return nil
		}
	}
	runPluginTest(t, f, srv, []resource.TestStep{
		{Config: config("10.0.0.0/24", ""), Check: is("10.0.0.0/24", 168)},
		{Config: config("10.0.1.0/24", "staleness_hours = 24"), Check: is("10.0.1.0/24", 24)},
		{Config: config("10.0.1.0/24", "staleness_hours = 24"), PlanOnly: true},
		{ResourceName: "trstctl_discovery_segment.lan", ImportState: true, ImportStateId: "lan", ImportStateVerify: true},
	})
	other, otherSrv := newFake(t)
	other.segments["lan"] = map[string]any{"id": other.id("segment"), "name": "lan", "ranges": []any{"192.0.2.0/24"}, "staleness_hours": 168, "excluded": false, "exclusion_reason": ""}
	runPluginTest(t, other, otherSrv, []resource.TestStep{
		{Config: providerBlock(otherSrv.URL) + "resource \"trstctl_discovery_segment\" \"lan\" {\n  name = \"lan\"\n  ranges = [\"10.0.0.0/24\"]\n}\n",
			ExpectError: regexp.MustCompile(`exists already with other settings`)},
	})
}
