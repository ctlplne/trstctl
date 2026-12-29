// SPDX-License-Identifier: BUSL-1.1

package f5_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
)

const pairBody = `{"certKeyChain":[{"name":"rsa","cert":"/Common/a.crt","key":"/Common/a.key","usage":"SERVER"},{"name":"ec","cert":"b.crt","key":"b.key","chain":"issuer.crt"}]}`

func TestMissingProfileRefusesAllWrites(t *testing.T) {
	var writes atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s.Close()
	c := f5.New(s.URL, profile)
	ops := connector.NewHTTPOps(s.Client())
	ctx := context.Background()
	if _, err := connector.Run(ctx, c, ops, connector.NewDeployment("app", sampleCert, sampleKey)); err == nil {
		t.Fatal("deployed to a missing profile")
	}
	if _, err := connector.RunTakedown(ctx, c, ops, connector.Takedown{Target: "app", Fingerprint: strings.Repeat("ab", 32)}); err == nil {
		t.Fatal("removed objects with no binding evidence")
	}
	if writes.Load() != 0 {
		t.Fatal("wrote to an absent profile")
	}
}

func TestUnsafeSelectionStopsBeforeSideEffects(t *testing.T) {
	for _, sample := range []struct{ name, body string }{
		{"unknown", strings.Replace(pairBody, `"ec"`, `"other"`, 1)},
		{"duplicate", strings.Replace(pairBody, `"rsa"`, `"ec"`, 1)},
		{"unnamed", strings.Replace(pairBody, `"name":"rsa",`, "", 1)},
		{"unsupported", strings.Replace(pairBody, `"usage"`, `"futureAttribute"`, 1)},
		{"secret", strings.Replace(pairBody, `"usage":"SERVER"`, `"passphrase":"do-not-repeat"`, 1)},
		{"incomplete", strings.Replace(pairBody, `"key":"b.key",`, "", 1)},
		{"ca", strings.Replace(pairBody, `"chain"`, `"usage":"CA","chain"`, 1)},
		{"absent", `{"certKeyChain":[]}`},
		{"bad response", `{}`},
		{"trailing", pairBody + " {}"},
		{"missing", ""},
	} {
		t.Run(sample.name, func(t *testing.T) {
			var writes atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					writes.Add(1)
				}
				if sample.body == "" {
					w.WriteHeader(404)
					return
				}
				_, _ = io.WriteString(w, sample.body)
			}))
			defer srv.Close()
			c := f5.New(srv.URL, profile, f5.WithCertKeyChainName("ec"))
			ops := connector.NewHTTPOps(srv.Client())
			ctx := context.Background()
			_, err := connector.Run(ctx, c, ops, connector.NewDeployment("app", sampleCert, sampleKey))
			if err == nil || strings.Contains(err.Error(), "do-not-repeat") {
				t.Fatal("unsafe deploy accepted or device text disclosed")
			}
			if _, _, err := connector.RunApplianceKey(ctx, c, ops, connector.ApplianceKeyRequest{ObjectName: "test", CommonName: "app.test"}); err == nil {
				t.Fatal("generated a key for an unsafe profile")
			}
			if _, err := connector.RunApplianceInstall(ctx, c, ops, connector.NewDeployment("app", sampleCert, nil), connector.ApplianceKey{ObjectName: "test"}); err == nil {
				t.Fatal("installed a certificate for an unsafe profile")
			}
			if writes.Load() != 0 {
				t.Fatalf("made %d writes", writes.Load())
			}
		})
	}
}

func TestBindingConflictsAndFalseAcknowledgments(t *testing.T) {
	for _, mode := range []string{"drift", "precondition", "ignored", "lost-sibling", "lost-setting", "wrong-key", "reordered"} {
		t.Run(mode, func(t *testing.T) {
			var patches, reads atomic.Int32
			dep := connector.NewDeployment("app", sampleCert, sampleKey)
			base := connector.DeployedObjectName(profile, dep.Fingerprint)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodGet:
					if strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/file/ssl-key/") {
						_, _ = io.WriteString(w, `{"securityType":"normal"}`)
						return
					}
					w.Header().Set("ETag", `"profile-4"`)
					body := pairBody
					if reads.Add(1) == 2 && mode == "drift" {
						body = strings.Replace(body, "b.crt", "other.crt", 1)
					}
					if patches.Load() > 0 && mode != "ignored" {
						sibling := `{"name":"rsa","cert":"/Common/a.crt","key":"/Common/a.key","usage":"SERVER"}`
						entry := fmt.Sprintf(`{"name":"ec","cert":"/Common/%s.crt","key":"/Common/%s.key","chain":"issuer.crt"}`, base, base)
						switch mode {
						case "wrong-key":
							entry = strings.Replace(entry, base+".key", "other.key", 1)
						case "lost-setting":
							entry = strings.Replace(entry, "issuer.crt", "other.crt", 1)
						case "lost-sibling":
							sibling = strings.Replace(sibling, "a.crt", "other.crt", 1)
						}
						body = `{"certKeyChain":[` + entry + "," + sibling + "]}"
					}
					_, _ = io.WriteString(w, body)
				case http.MethodPatch:
					if r.Header.Get("If-Match") != `"profile-4"` {
						t.Error("unconditional replacement despite strong validator")
					}
					patches.Add(1)
					if mode == "precondition" {
						w.WriteHeader(http.StatusPreconditionFailed)
					}
				}
			}))
			defer srv.Close()
			c := f5.New(srv.URL, profile, f5.WithCertKeyChainName("ec"))
			_, err := connector.Run(context.Background(), c, connector.NewHTTPOps(srv.Client()), dep)
			if (err == nil) != (mode == "reordered") {
				t.Fatalf("unexpected deploy result: %v", err)
			}
			want := int32(1)
			if mode == "drift" {
				want = 0
			}
			if patches.Load() != want {
				t.Fatalf("patch count %d want %d", patches.Load(), want)
			}
		})
	}
}

func TestSharedProfileChecksStandbyBeforeEitherWrite(t *testing.T) {
	var writes atomic.Int32
	peer := func(body string) *f5.Connector {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				writes.Add(1)
			}
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return f5.New(s.URL, profile, f5.WithCertKeyChainName("ec"))
	}
	pair := f5.NewHAPair(peer(pairBody), peer(strings.Replace(pairBody, `"ec"`, `"different"`, 1)))
	defer pair.Close()
	if _, err := connector.Run(context.Background(), pair, haOps(), connector.NewDeployment("app", sampleCert, sampleKey)); err == nil {
		t.Fatal("accepted missing standby slot")
	}
	if _, err := connector.RunRollback(context.Background(), pair, haOps(), connector.Rollback{PredecessorFingerprint: strings.Repeat("ab", 32)}); err == nil {
		t.Fatal("rolled back despite missing standby slot")
	}
	if writes.Load() != 0 {
		t.Fatal("active was changed before the standby was checked")
	}
}

func TestTakedownProtectsReferencedKeyAndIssuer(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	base := connector.DeployedObjectName(profile, fp)
	for _, body := range []string{strings.Replace(pairBody, "a.key", base+".key", 1), strings.Replace(pairBody, "issuer.crt", "/Common/"+base+".crt", 1)} {
		var writes atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				writes.Add(1)
			}
			_, _ = io.WriteString(w, body)
		}))
		c := f5.New(srv.URL, profile, f5.WithCertKeyChainName("ec"))
		_, err := connector.RunTakedown(context.Background(), c, connector.NewHTTPOps(srv.Client()), connector.Takedown{Target: "other", Fingerprint: fp})
		srv.Close()
		if !errors.Is(err, connector.ErrTakedownObjectBound) || writes.Load() != 0 {
			t.Fatalf("accepted removal of a referenced object: %v", err)
		}
	}
}
