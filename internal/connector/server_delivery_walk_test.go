// SPDX-License-Identifier: BUSL-1.1

package connector_test

import (
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/a10"
	"trstctl.com/trstctl/internal/connector/a10/a10test"
	"trstctl.com/trstctl/internal/connector/acm"
	"trstctl.com/trstctl/internal/connector/acm/acmtest"
	"trstctl.com/trstctl/internal/connector/azurekv"
	"trstctl.com/trstctl/internal/connector/azurekv/azurekvtest"
	"trstctl.com/trstctl/internal/connector/cisco"
	"trstctl.com/trstctl/internal/connector/cisco/ciscotest"
	"trstctl.com/trstctl/internal/connector/f5"
	"trstctl.com/trstctl/internal/connector/f5/f5test"
	"trstctl.com/trstctl/internal/connector/fortigate"
	"trstctl.com/trstctl/internal/connector/fortigate/fortigatetest"
	"trstctl.com/trstctl/internal/connector/gcpcm"
	"trstctl.com/trstctl/internal/connector/gcpcm/gcpcmtest"
	"trstctl.com/trstctl/internal/connector/kemp"
	"trstctl.com/trstctl/internal/connector/kemp/kemptest"
	"trstctl.com/trstctl/internal/connector/netscaler"
	"trstctl.com/trstctl/internal/connector/netscaler/netscalertest"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto"
)

const (
	targetOK = iota
	targetRefuses
	targetBreaksAfterTheWrite
)

// faultyTarget stands between a connector and its double. It refuses every request in the
// words of a cloud that has taken a right away, or lets the first write arrive and loses the
// answer.
type faultyTarget struct {
	next http.RoundTripper
	mode int
}

func (f *faultyTarget) RoundTrip(req *http.Request) (*http.Response, error) {
	switch {
	case f.mode == targetRefuses:
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return &http.Response{StatusCode: http.StatusForbidden, Status: "403 Forbidden", Request: req, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(`{"__type":"AccessDeniedException","message":"no right to write this certificate"}`))}, nil
	case f.mode == targetBreaksAfterTheWrite && isWrite(req):
		resp, err := f.next.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		_ = resp.Body.Close()
		f.mode = targetRefuses + 10 // nothing after the lost answer arrives
		return nil, errors.New("connection reset by peer")
	case f.mode > targetBreaksAfterTheWrite:
		return nil, errors.New("connection reset by peer")
	}
	return f.next.RoundTrip(req)
}

func isWrite(req *http.Request) bool {
	op := req.Header.Get("X-Amz-Target")
	if strings.Contains(op, ".List") || strings.Contains(op, ".Describe") || strings.Contains(op, ".Get") {
		return false
	}
	path := req.URL.Path
	signIn := strings.Contains(path, "login") || strings.Contains(path, "authn") || strings.Contains(path, "/auth") ||
		req.URL.Query().Get("type") == "keygen"
	return req.Method != http.MethodGet && !signIn
}

func walkCredential(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	der, err := crypto.SelfSignedCACert(signer, "walk.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err = signer.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM
}

// Every connector that the control plane itself delivers through has to tell a refusal, which
// changed nothing, from a lost answer, which may have, and has to succeed once the target is
// back.
func TestServerDeliveryFailuresSayWhetherTheTargetChanged(t *testing.T) {
	families := map[string]func(t *testing.T) (connector.Connector, *http.Client, string){
		"a10": func(t *testing.T) (connector.Connector, *http.Client, string) {
			s := a10test.New("admin", "s3cret", "walk")
			t.Cleanup(s.Close)
			return a10.New(s.URL(), "admin", []byte("s3cret")), s.Client(), "walk"
		},
		"aws-acm": func(t *testing.T) (connector.Connector, *http.Client, string) {
			s := acmtest.New("AKIDWALK", "walk-secret")
			t.Cleanup(s.Close)
			return acm.New("us-east-1", acm.Credentials{AccessKeyID: "AKIDWALK", SecretAccessKey: []byte("walk-secret")},
				acm.WithEndpoint(s.URL())), s.Client(), "arn:aws:acm:us-east-1:123456789012:certificate/walk"
		},
		"azure-keyvault": func(t *testing.T) (connector.Connector, *http.Client, string) {
			s := azurekvtest.New("walk-token")
			t.Cleanup(s.Close)
			return azurekv.New(s.URL(), azurekv.StaticToken([]byte("walk-token"))), s.Client(), "walk"
		},
		"cisco": func(t *testing.T) (connector.Connector, *http.Client, string) {
			s := ciscotest.New("admin", []byte("s3cret-walk"))
			t.Cleanup(s.Close)
			return cisco.New(s.URL(), "admin", []byte("s3cret-walk")), s.Client(), "walk"
		},
		"f5": func(t *testing.T) (connector.Connector, *http.Client, string) {
			s := f5test.New("admin", "s3cret", "clientssl")
			t.Cleanup(s.Close)
			return f5.New(s.URL(), "clientssl", f5.WithBasicAuthBytes("admin", []byte("s3cret"))), s.Client(), "walk"
		},
		"fortigate": func(t *testing.T) (connector.Connector, *http.Client, string) {
			s := fortigatetest.New([]byte("fortios-walk-token"))
			t.Cleanup(s.Close)
			return fortigate.New(s.URL(), []byte("fortios-walk-token")), s.Client(), "walk"
		},
		"gcp-certificate-manager": func(t *testing.T) (connector.Connector, *http.Client, string) {
			s := gcpcmtest.New("walk-token")
			t.Cleanup(s.Close)
			return gcpcm.New("project", "global", gcpcm.StaticToken([]byte("walk-token")), gcpcm.WithEndpoint(s.URL()),
				gcpcm.WithPollInterval(time.Millisecond)), s.Client(), "walk"
		},
		"kemp": func(t *testing.T) (connector.Connector, *http.Client, string) {
			s := kemptest.New([]byte("token"), "walk")
			t.Cleanup(s.Close)
			return kemp.New(s.URL(), []byte("token")), s.Client(), "walk"
		},
		"netscaler": func(t *testing.T) (connector.Connector, *http.Client, string) {
			s := netscalertest.New("admin", "s3cret", "walk")
			t.Cleanup(s.Close)
			return netscaler.New(s.URL(), "admin", []byte("s3cret")), s.Client(), "walk"
		},
		"paloalto": func(t *testing.T) (connector.Connector, *http.Client, string) {
			s := paloaltotest.New([]byte("panos-walk-key"))
			t.Cleanup(s.Close)
			return paloalto.New(s.URL(), []byte("panos-walk-key")), s.Client(), "walk"
		},
	}
	// The census of the families that are reached over an API, so a new one cannot be
	// forgotten here.
	walked := []string{}
	for name := range families {
		walked = append(walked, name)
	}
	sort.Strings(walked)
	var relay []string
	for _, name := range connector.E1Families() {
		if connector.IsRelayVantageFamily(name) {
			relay = append(relay, name)
		}
	}
	if !slices.Equal(walked, relay) {
		t.Fatalf("walked %v, the control plane delivers through %v", walked, relay)
	}
	for _, name := range walked {
		t.Run(name, func(t *testing.T) {
			certPEM, keyPEM := walkCredential(t)
			c, client, target := families[name](t)
			fault := &faultyTarget{next: client.Transport, mode: targetRefuses}
			registry := connector.NewRegistry(func(string) connector.Ops {
				return connector.NewHTTPOps(&http.Client{Transport: fault})
			})
			registry.Register(c)
			send := func(mode int, again bool) error {
				fault.mode = mode
				return registry.Deploy(t.Context(), connector.DeployPayload{Connector: c.Name(), Target: target, CertPEM: certPEM, KeyPEM: keyPEM,
					Fingerprint: connector.CertificateFingerprint(certPEM), Redelivery: again})
			}
			// The target holds a certificate already: an outage meets a site in service.
			if err := send(targetOK, false); err != nil {
				t.Fatalf("first delivery: %v", err)
			}
			certPEM, keyPEM = walkCredential(t)
			deploy := func(mode int) error { return send(mode, true) }
			err := deploy(targetRefuses)
			if err == nil || !connector.Unchanged(err) || !strings.Contains(connector.Answer(err), "no right to write this certificate") {
				t.Fatalf("refusal: unchanged=%t answer=%q err=%v", connector.Unchanged(err), connector.Answer(err), err)
			}
			if err := deploy(targetBreaksAfterTheWrite); err == nil || connector.Unchanged(err) {
				t.Fatalf("a lost answer was taken for no change: %v", err)
			}
			if err := deploy(targetOK); err != nil {
				t.Fatalf("delivery after the target came back: %v", err)
			}
		})
	}
}
