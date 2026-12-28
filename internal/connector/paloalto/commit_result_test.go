// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
)

func TestProfileDeploymentChecksCommitAndActiveBinding(t *testing.T) {
	for _, tc := range []struct {
		name, job, active string
		success           bool
	}{
		{"commit-failed", `<id>42</id><status>FIN</status><result>FAIL</result><details>sensitive-example</details>`, "old", false},
		{"different-job", `<id>9</id><status>FIN</status><result>OK</result>`, "expected", false},
		{"active-stale", `<id>42</id><status>FIN</status><result>OK</result>`, "old", false},
		{"verified", `<id>42</id><status>FIN</status><result>OK</result>`, "expected", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dep := connector.NewDeployment("web", sampleCert, sampleKey)
			expected := connector.DeployedObjectName("web", dep.Fingerprint)
			var polls, reads, commits atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
					q = url.Values{"type": {r.FormValue("type")}}
				}
				body := ""
				switch q.Get("type") {
				case "import":
				case "config":
					switch q.Get("action") {
					case "get": // the certificate that the profile names is listed
						if strings.HasSuffix(q.Get("xpath"), "/certificate/entry/@name") {
							body = `<entry name="old"/><entry name="` + expected + `"/>`
						}
					case "set":
					case "show":
						reads.Add(1)
						cert := tc.active
						if cert == "expected" {
							cert = expected
						}
						body = `<entry name="web-profile"><certificate>` + cert + `</certificate></entry>`
					default:
						t.Error("expected active profile read")
					}
				case "commit":
					commits.Add(1)
					if q.Get("action") != "partial" || q.Get("cmd") != "<commit><partial><admin><member>trstctl</member></admin></partial></commit>" {
						t.Error("missing explicit partial commit")
					}
					body = "<job>42</job>"
				case "op":
					if q.Get("cmd") != "<show><jobs><id>42</id></jobs></show>" {
						t.Error("wrong job query")
					}
					body = "<job>" + tc.job + "</job>"
					if polls.Add(1) == 1 && tc.success {
						body = "<job><id>42</id><status>ACT</status><result>PEND</result></job>"
					}
				default:
					t.Error("unexpected call")
				}
				_, _ = fmt.Fprintf(w, `<response status="success"><result>%s</result></response>`, body)
			}))
			defer s.Close()
			c := paloalto.New(s.URL, testAPIKey, paloalto.WithSSLTLSProfile("web-profile", "trstctl"))
			defer c.Close()
			_, err := connector.Run(context.Background(), c, connector.NewHTTPOps(s.Client()), dep)
			if commits.Load() != 1 || polls.Load() < 1 || (err == nil) != tc.success || tc.success && (reads.Load() != 3 || polls.Load() != 2) {
				t.Fatalf("commits=%d polls=%d active reads=%d err=%v", commits.Load(), polls.Load(), reads.Load(), err)
			}
			if err != nil && strings.Contains(err.Error(), "sensitive-example") {
				t.Fatal("device detail disclosed")
			}
		})
	}
}

func TestReadbackUsesActiveNotCandidate(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cert := "staged"
		if r.URL.Query().Get("action") == "show" {
			cert = "live"
		}
		_, _ = io.WriteString(w, `<response status="success"><result><entry name="web-profile"><certificate>`+cert+`</certificate></entry></result></response>`)
	}))
	defer s.Close()
	c := paloalto.New(s.URL, testAPIKey, paloalto.WithSSLTLSProfile("web-profile", "trstctl"))
	defer c.Close()
	installed, err := connector.RunReadback(context.Background(), c, connector.NewHTTPOps(s.Client()), "web")
	if err != nil || !installed.Bound || installed.ObjectName != "live" {
		t.Fatalf("readback=%+v err=%v", installed, err)
	}
}
