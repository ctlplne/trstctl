// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/native"
)

// The management API has separate running and startup configurations. Reboot
// discards the running copy. Record writes separately from login and logout.
type restartDevice struct {
	mu                            sync.Mutex
	family, mode                  string
	running, startup              map[string]string
	uploads, binds, saves, checks int
	dirty                         bool
}

func (d *restartDevice) reboot() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.running = d.startup
	d.dirty = false
	return d.running["cert"]
}
func (d *restartDevice) counts() (int, int, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.uploads, d.binds, d.saves
}
func (d *restartDevice) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := r.URL.Path
	answer := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	if d.family == "f5" {
		if u, pwd, ok := r.BasicAuth(); !ok || u != "qa" || pwd != appliancePassword {
			w.WriteHeader(401)
			return
		}
	} else {
		if p == "/nitro/v1/config/login" {
			_, _ = io.WriteString(w, `{"sessionid":"temporary","errorcode":0}`)
			return
		}
		if c, e := r.Cookie("NITRO_AUTH_TOKEN"); e != nil || c.Value != "temporary" {
			w.WriteHeader(401)
			return
		}
	}
	if d.family == "f5" && r.Method == http.MethodGet && strings.HasPrefix(p, "/mgmt/tm/sys/file/ssl-key/") {
		answer(map[string]any{"securityType": "normal"})
		return
	}
	if p == "/mgmt/tm/sys/config" || p == "/nitro/v1/config/nsconfig" && r.Method == "POST" {
		var body map[string]json.RawMessage
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 {
			w.WriteHeader(400)
			return
		}
		if d.family == "f5" {
			if string(body["command"]) != `"save"` || p != "/mgmt/tm/sys/config" {
				w.WriteHeader(400)
				return
			}
		} else if r.URL.Query().Get("action") != "save" || string(body["nsconfig"]) != `{"all":false}` {
			w.WriteHeader(400)
			return
		}
		d.saves++
		switch d.mode {
		case "denied":
			w.WriteHeader(403)
			_, _ = io.WriteString(w, "private-response")
			return
		case "queued":
			w.WriteHeader(202)
			return
		case "logical-error":
			_, _ = io.WriteString(w, `{"command":"save","code":500,"errorcode":337,"message":"private-response"}`)
			return
		case "malformed":
			_, _ = io.WriteString(w, `{"unknown":"private-response"}`)
			return
		case "dirty-after":
		default:
			d.startup = d.running
			d.dirty = false
		}
		if d.family == "f5" {
			_, _ = io.WriteString(w, `{"kind":"tm:sys:config:savestate","command":"save"}`)
		} else {
			_, _ = io.WriteString(w, `{"errorcode":0}`)
		}
		return
	}
	switch {
	case r.Method == "GET" && p == "/nitro/v1/config/nsconfig":
		d.checks++
		if d.mode == "concurrent" && d.checks >= 2 {
			d.dirty = true
		}
		if d.mode == "unknown" {
			_, _ = io.WriteString(w, `{"nsconfig":[{}]}`)
			return
		}
		answer(map[string]any{"errorcode": 0, "nsconfig": []map[string]bool{{"configchanged": d.dirty}}})
		return
	case p == "/mgmt/tm/ltm/profile/client-ssl/shop":
		if r.Method == "GET" {
			answer(map[string]any{"certKeyChain": []map[string]string{d.running}})
			return
		}
		var req struct {
			Slots []map[string]string `json:"certKeyChain"`
		}
		if r.Method != "PATCH" || json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Slots) != 1 {
			w.WriteHeader(400)
			return
		}
		d.binds++
		if d.mode != "stale" {
			d.running = req.Slots[0]
		}
	case r.Method == "POST" && p == "/nitro/v1/config/sslcertkey" && r.URL.RawQuery == "action=update":
		var req struct {
			Item struct{ Cert, Key, Certkey string } `json:"sslcertkey"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Item.Certkey != "shop" {
			w.WriteHeader(400)
			return
		}
		d.binds++
		if d.mode == "bind-error" {
			_, _ = io.WriteString(w, `{"errorcode":338,"message":"private-response"}`)
			return
		}
		if d.mode != "stale" {
			d.running = map[string]string{"certkey": "shop", "cert": req.Item.Cert, "key": req.Item.Key}
		}
		d.dirty = true
	case r.Method == "GET" && p == "/nitro/v1/config/sslcertkey/shop":
		answer(map[string]any{"errorcode": 0, "sslcertkey": []map[string]string{d.running}})
		return
	case r.Method == "GET" && p == "/nitro/v1/config/sslcertkey_sslvserver_binding/shop":
		_, _ = io.WriteString(w, `{"errorcode":0,"sslcertkey_sslvserver_binding":[{"servername":"shop"}]}`)
		return
	case r.Method == "POST" && p == "/mgmt/tm/util/unix-rm":
		_, _ = io.WriteString(w, `{}`)
		return
	case r.Method == "GET" && (strings.HasPrefix(p, "/mgmt/tm/sys/crypto/") || p == "/nitro/v1/config/systemfile"):
	case r.Method == "POST" && (strings.HasPrefix(p, "/mgmt/shared/file-transfer/uploads/") || p == "/nitro/v1/config/systemfile"):
		d.uploads++
	case r.Method == "POST" && (strings.HasPrefix(p, "/mgmt/tm/sys/crypto/") || p == "/nitro/v1/config/logout"):
	default:
		w.WriteHeader(404)
		return
	}
	_, _ = io.WriteString(w, `{"errorcode":0}`)
}

func TestRelayDevicePersistence(t *testing.T) {
	for _, family := range []string{"f5", "netscaler"} {
		modes := []string{"exclusive", "manual", "omitted", "denied", "queued", "logical-error", "malformed", "stale", "invalid"}
		if family == "netscaler" {
			modes = append(modes, "dirty", "unknown", "concurrent", "dirty-after", "bind-error")
		}
		for _, mode := range modes {
			t.Run(family+"/"+mode, func(t *testing.T) {
				old, newFP := strings.Repeat("aa", 32), strings.Repeat("bb", 32)
				oldBase, newBase := connector.DeployedObjectName("shop", old), connector.DeployedObjectName("shop", newFP)
				d := &restartDevice{family: family, mode: mode, dirty: mode == "dirty"}
				d.startup = map[string]string{"cert": oldBase + ".crt", "key": oldBase + ".key"}
				if family == "f5" {
					d.startup["name"] = "shop"
				} else {
					d.startup["certkey"] = "shop"
				}
				d.running = d.startup
				srv := httptest.NewTLSServer(d)
				defer srv.Close()
				target := map[string]string{"username": "qa", "password_ref": "secret://shop", "endpoint": srv.URL}
				if family == "f5" {
					target["client_ssl_profile"] = "shop"
				}
				if mode != "omitted" {
					target["configuration_save"] = "exclusive_device"
				}
				if mode == "invalid" || mode == "manual" {
					target["configuration_save"] = mode
				}
				raw, err := json.Marshal(target)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = native.DecodeTarget(family, raw); (err != nil) != (mode == "invalid") {
					t.Fatalf("target config: %v", err)
				}
				intent := relay.DeployIntent{Connector: family, Target: "shop", TargetConfig: raw, Fingerprint: newFP}
				mat := relay.Material{"secret://shop": []byte(appliancePassword), "credential.cert_pem": []byte(testCertPEM), "credential.key_pem": []byte(testKeyPEM)}
				ctx := context.Background()
				if mode == "exclusive" || mode == "manual" || mode == "omitted" {
					plan, err := relay.DryRun(ctx, srv.Client(), intent, mat)
					if err != nil || !plan.Ready {
						t.Fatalf("preview: %v, %v", plan.Steps, err)
					}
					words := strings.Join(plan.WouldMutate, " ")
					if !strings.Contains(words, map[bool]string{true: "device-wide", false: "manually"}[mode == "exclusive"]) {
						t.Fatalf("save scope not visible: %v", plan.WouldMutate)
					}
					if a, b, c := d.counts(); a+b+c != 0 {
						t.Fatal("preview changed device state")
					}
				}
				if mode == "dirty" || mode == "unknown" {
					plan, err := relay.DryRun(ctx, srv.Client(), intent, mat)
					if err != nil || plan.Ready {
						t.Fatalf("unsafe preview ready=%t err=%v", plan.Ready, err)
					}
				}
				if mode == "denied" || mode == "dirty" {
					ch := &fakeChannel{jobs: []relay.Job{intentJob(t, 9, intent)}, material: mat}
					if _, err := relay.RunOnce(ctx, ch, srv.Client(), 4, 60); err != nil {
						t.Fatal(err)
					}
					reason := transport.DeviceSaveUnconfirmed
					if mode == "dirty" {
						reason = transport.DeviceSaveBlocked
					}
					if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed || ch.reports[0].detail != reason {
						t.Fatal("relay failed to distinguish save preflight from a potentially live change")
					}
					uploads, binds, saves := d.counts()
					if mode == "denied" && (uploads != 2 || binds != 1 || saves != 1 || d.reboot() != oldBase+".crt") {
						t.Fatal("failed save persisted or sent incorrect calls")
					}
					if mode == "dirty" && uploads+binds+saves != 0 {
						t.Fatal("dirty device was changed")
					}
					return
				}
				_, err = relay.Execute(ctx, srv.Client(), intent, mat)
				a, b, c := d.counts()
				if err != nil && strings.Contains(err.Error(), "private-response") {
					t.Fatal("device text leaked")
				}
				switch mode {
				case "manual", "omitted":
					if err != nil || a != 2 || b != 1 || c != 0 || d.reboot() != oldBase+".crt" {
						t.Fatalf("manual %v writes=%d,%d,%d", err, a, b, c)
					}
				case "exclusive":
					if err != nil || a != 2 || b != 1 || c != 1 || d.reboot() != newBase+".crt" {
						t.Fatalf("deploy %v writes=%d,%d,%d", err, a, b, c)
					}
					_, err = relay.Rollback(ctx, srv.Client(), relay.RollbackIntent{Connector: family, Target: "shop", TargetConfig: raw, PredecessorFingerprint: old}, mat)
					a, b, c = d.counts()
					if err != nil || a != 2 || b != 2 || c != 2 || d.reboot() != oldBase+".crt" {
						t.Fatalf("rollback %v writes=%d,%d,%d", err, a, b, c)
					}
				case "invalid", "dirty", "unknown":
					if err == nil || a+b+c != 0 {
						t.Fatalf("unsafe preflight %v %d,%d,%d", err, a, b, c)
					}
				case "concurrent":
					if err == nil || b+c != 0 || a != 2 {
						t.Fatalf("pending edits during upload %v %d,%d,%d", err, a, b, c)
					}
				case "stale", "bind-error":
					if err == nil || b != 1 || c != 0 {
						t.Fatalf("saved an unverified change %v writes=%d,%d,%d", err, a, b, c)
					}
				default:
					if err == nil || b != 1 || c != 1 || d.reboot() != oldBase+".crt" {
						t.Fatalf("failed save %v %d,%d,%d", err, a, b, c)
					}
				}
			})
		}
	}
}

func TestRelayBIGIPSaveFailureOnStandbyAndRecovery(t *testing.T) {
	old, desired := strings.Repeat("ac", 32), strings.Repeat("db", 32)
	before := connector.DeployedObjectName("shop", old)
	after := connector.DeployedObjectName("shop", desired)
	start := func(mode string) (*restartDevice, *httptest.Server) {
		d := &restartDevice{family: "f5", mode: mode, startup: map[string]string{"name": "site", "cert": before + ".crt", "key": before + ".key"}}
		d.running = d.startup
		s := httptest.NewTLSServer(d)
		t.Cleanup(s.Close)
		return d, s
	}
	active, a := start("exclusive")
	standby, b := start("denied")
	raw, err := json.Marshal(map[string]string{"endpoint": a.URL, "peer_endpoint": b.URL, "username": "qa", "password_ref": "secret://shop", "client_ssl_profile": "shop", "cert_key_chain_name": "site", "configuration_save": "exclusive_device"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mat := relay.Material{"secret://shop": []byte(appliancePassword), "credential.cert_pem": []byte(testCertPEM), "credential.key_pem": []byte(testKeyPEM)}
	intent := relay.DeployIntent{Connector: "f5", Target: "shop", Fingerprint: desired, TargetConfig: raw}
	if _, err = relay.Execute(ctx, a.Client(), intent, mat); !errors.Is(err, connector.ErrSaveUnconfirmed) {
		t.Fatalf("lost partial pair result: %v", err)
	}
	if active.reboot() != after+".crt" || standby.reboot() != before+".crt" {
		t.Fatal("partial pair did not preserve each device's actual startup state")
	}
	standby.mu.Lock()
	standby.mode = "exclusive"
	standby.mu.Unlock()
	if _, err = relay.Execute(ctx, a.Client(), intent, mat); err != nil {
		t.Fatal(err)
	}
	if active.reboot() != after+".crt" || standby.reboot() != after+".crt" {
		t.Fatal("pair still diverged after retry")
	}
	_, err = relay.Rollback(ctx, a.Client(), relay.RollbackIntent{Connector: "f5", Target: "shop", PredecessorFingerprint: old, TargetConfig: raw}, mat)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []*restartDevice{active, standby} {
		if d.reboot() != before+".crt" {
			t.Fatal("a peer failed to restore its predecessor")
		}
		if uploads, binds, saves := d.counts(); uploads != 4 || binds != 3 || saves != 3 {
			t.Fatalf("unexpected retries or rollback uploads %d %d %d", uploads, binds, saves)
		}
	}
}
