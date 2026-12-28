// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package relay_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/enrollproxy"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/netscaler/netscalertest"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// firstBytes is a client whose connections end in a pipe that records how each
// one starts: what somebody on the way between the relay and the device reads.
type firstBytes struct {
	mu     sync.Mutex
	starts []byte
}

func (f *firstBytes) client() *http.Client {
	return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			defer func() { _ = far.Close() }()
			first, err := bufio.NewReader(far).Peek(1)
			if err == nil {
				f.mu.Lock()
				f.starts = append(f.starts, first[0])
				f.mu.Unlock()
			}
		}()
		return near, nil
	}}}
}

// The entry of a host names a device by host and port, so no family may be
// talked to without TLS there, a cloud store included.
func TestNoDeviceThatAnEntryCanNameIsSentAKeyWithoutTLS(t *testing.T) {
	issuer, err := certtest.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := issuer.Server("shop.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for family, settings := range map[string]string{
		"a10": "", "cisco": "", "f5": "", "fortigate": "", "kemp": "", "netscaler": "", "paloalto": "",
		"aws-acm":                 `,"region":"eu-central-1","access_key_id":"AKIAEXAMPLE","secret_access_key_ref":"secret://a"`,
		"azure-keyvault":          `,"bearer_token_ref":"secret://a"`,
		"gcp-certificate-manager": `,"project":"p1","location":"global","bearer_token_ref":"secret://a"`,
	} {
		plain := []byte(`{"endpoint":"http://device.example.com:443","username":"u","password_ref":"secret://a","token_ref":"secret://a","api_key_ref":"secret://a"` + settings + `}`)
		if device, err := orderedrollout.CopyDevice(family, plain, ""); err == nil {
			t.Errorf("%s: a permission names %s for an address without TLS", family, device)
		}
		tap := &firstBytes{}
		_, err := relay.Execute(t.Context(), tap.client(), relay.DeployIntent{Connector: family, Target: "shop", TargetConfig: plain},
			relay.Material{"credential.cert_pem": cert, "credential.key_pem": key, "secret://a": []byte("a-credential")})
		tap.mu.Lock()
		if err == nil || !strings.Contains(err.Error(), "https") || len(tap.starts) != 0 {
			t.Errorf("%s: %v; %d connections", family, err, len(tap.starts))
		}
		tap.mu.Unlock()
	}
}

// The entry for a server that installs through Envoy names the loopback port of
// Envoy, so the control plane cannot have the copy sent to whatever else
// listens there, such as an enrollment proxy that forwards to it.
func TestACopyForAServerDoesNotLeaveThroughALocalPort(t *testing.T) {
	defer relay.AllowProfileOwnerForTest(uint32(os.Getuid()))() // #nosec G115 -- a user id is not negative
	ca := newRolloutCA(t)
	web1 := newSite(t, ca, "web1", "target-web1", nil)
	web2 := newSite(t, ca, "web2", "target-web2", web1)
	var mu sync.Mutex
	var seen []string
	controlPlane := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
	}))
	defer controlPlane.Close()
	proxy, err := enrollproxy.NewPoolWithPublicURL([]string{controlPlane.URL}, "https://enroll.example.test", controlPlane.Client(), 0)
	if err != nil {
		t.Fatal(err)
	}
	local := httptest.NewServer(proxy)
	defer local.Close()

	web1.allow(allowCopy("web2", web2.device(), receiverPin(t, web2)))
	run := rolloutRun{ref: orderedrollout.JobRef{RolloutID: "ro1", RunID: "run1", Generation: 1}, home: web1}
	run.block = orderedrollout.RenewBlock{Ref: run.refAt(web1.targetID, ""), Recipients: []orderedrollout.Recipient{offerFrom(t, run, web2, web2.target())}}
	web1.channel.held = true
	if reports := web1.run(run.renewJob(1, "")); len(reports) != 0 {
		t.Fatalf("key step = %+v", reports)
	}
	issued := *web1.channel.issued
	step := web2.target()
	step.Connector, step.Config = "envoy", json.RawMessage(`{"endpoint":"`+local.URL+`/acme/x","secret_name":"shop"}`)
	got := web2.answer(orderedrollout.JobStep, orderedrollout.StepPayload{Ref: run.refAt(web2.targetID, orderedrollout.PhaseSwitch), Target: step,
		Request:   orderedrollout.Request{Phase: orderedrollout.PhaseSwitch, New: &issued, Old: &web2.old, Units: []string{web2.targetID}},
		SealedKey: sealedFor(t, web1, web2.targetID)})
	mu.Lock()
	defer mu.Unlock()
	if !got.Refused || len(seen) != 0 {
		t.Errorf("web2 answered %+v; the control plane got %v", got, seen)
	}
}

// A permission for a software key is for one object. A job that changes another
// object of the device does not get it, whatever the job says.
func TestASoftwareKeyPermissionOfAnotherObjectDoesNotCount(t *testing.T) {
	issuer, err := certtest.NewIssuer()
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := issuer.Server("shop.example.com")
	if err != nil {
		t.Fatal(err)
	}
	adc := netscalertest.New("trstctl", "adc-password", "payroll-certkey", "lab-certkey")
	defer adc.Close()
	// The device names a certificate and does not say where its key is.
	adc.SeedCertkey("payroll-certkey", "payroll.crt", "", "", "")
	before, _ := adc.Binding("payroll-certkey")
	for name, object := range map[string]string{"the settings name another object": `,"object":"lab-certkey"`, "the control plane names another object": ""} {
		intent := relay.DeployIntent{Connector: "netscaler", Target: "payroll-certkey", SoftwareKeyAllowed: true,
			TargetConfig: []byte(`{"endpoint":"` + adc.URL() + `","username":"trstctl","password_ref":"secret://a"` + object + `}`)}
		if object == "" {
			if err := json.Unmarshal([]byte(`{"software_key_object":"lab-certkey"}`), &intent); err != nil {
				t.Fatal(err)
			}
		}
		_, err := relay.Execute(t.Context(), adc.Client(), intent,
			relay.Material{"credential.cert_pem": cert, "credential.key_pem": key, "secret://a": []byte("adc-password")})
		if after, _ := adc.Binding("payroll-certkey"); after != before {
			t.Errorf("%s: the key of payroll-certkey was replaced", name)
		}
		// The report of a stopped job is made from the reading of the refusal.
		var refusal *connector.KeyStorageError
		if !errors.As(err, &refusal) {
			t.Fatalf("%s: %v", name, err)
		}
		if said := refusal.Reading.Words(); !strings.Contains(said, "allowed for the object lab-certkey only") ||
			!strings.Contains(said, "bound to the object payroll-certkey") {
			t.Errorf("%s: the refusal does not name both objects: %s", name, said)
		}
		if reported, ok := connector.ParseKeyRefusalDetail(connector.KeyRefusalDetail(refusal.Reading)); !ok || reported != refusal.Reading {
			t.Errorf("%s: the report loses the objects: %+v", name, reported)
		}
	}
}
