// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

func TestCheckConfigCMPClientFiles(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, content []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	cert, err := crypto.SelfSignedCACert(key, "Local test issuer", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	envelope := func(kind string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	}
	anchor := envelope("CERTIFICATE", cert)
	good := write("root.pem", anchor)
	commented := write("commented.pem", append([]byte("# local CA\n"), anchor...))
	oversized := write("oversized.pem", append(bytes.Repeat([]byte{' '}, 2<<20), anchor...))
	missing := filepath.Join(root, "absent.pem")
	const marker = "invalid-material-must-stay-private"
	badDER := write("malformed.pem", envelope("CERTIFICATE", []byte(marker)))
	mixed := write("mixed.pem", append([]byte("-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n"), anchor...))
	now := time.Now().UTC()
	crl := func(name string, next time.Time) string {
		t.Helper()
		der, err := crypto.CreateCRL(cert, key, nil, 1, now.Add(-time.Hour), next)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, envelope("X509 CRL", der))
	}
	current := crl("current.pem", now.Add(time.Hour))
	stale := crl("stale.pem", now.Add(-time.Minute))
	badCRL := write("bad.crl", envelope("X509 CRL", []byte(marker)))
	const trustEnv = "TRSTCTL_PROTOCOLS_CMP_CLIENT_TRUST_ANCHOR_FILE"
	const listEnv = "TRSTCTL_PROTOCOLS_CMP_CLIENT_CRL_FILE"
	for _, tc := range []struct {
		name, mode, trust, list, wantErr string
	}{
		{"disabled ignores files", "off", missing, missing, ""},
		{"unconfigured refuses enrollment at runtime", "on", "", "", ""},
		{"internal issuer needs no file CRL", "on", good, "", ""},
		{"current bundle", "on", good, current, ""},
		{"commented CA file", "on", commented, "", ""},
		{"trust path points to directory", "on", root, "", trustEnv},
		{"oversize CA file", "on", oversized, "", trustEnv},
		{"missing trust file", "on", missing, "", trustEnv},
		{"empty trust file", "on", write("empty", nil), "", trustEnv},
		{"invalid trust DER", "on", badDER, "", trustEnv},
		{"damaged first certificate", "on", mixed, "", trustEnv},
		{"missing CRL", "on", good, missing, listEnv},
		{"revocation path points to directory", "on", good, root, listEnv},
		{"wrong CRL envelope", "on", good, good, listEnv},
		{"invalid CRL DER", "on", good, badCRL, listEnv},
		{"out of date CRL", "on", good, stale, listEnv},
		{"eval implicitly enables CMP", "eval", missing, "", trustEnv},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{trustEnv: tc.trust, listEnv: tc.list}
			switch tc.mode {
			case "on":
				env["TRSTCTL_PROTOCOLS_CMP_ENABLED"] = "true"
				env["TRSTCTL_PROTOCOLS_CMP_TENANT_ID"] = "trial"
			case "eval":
				env["TRSTCTL_PROTOCOLS_PROFILE"] = "eval"
				env["TRSTCTL_PROTOCOLS_EVAL_TENANT_ID"] = "trial"
				env["TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH"] = filepath.Join(root, "run", "api.sock")
			}
			var out bytes.Buffer
			err := run(t.Context(), []string{"--check-config"}, envFunc(env), &out, io.Discard)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), marker) || out.Len() != 0 {
					t.Fatalf("expected safe %s error before summary, got %v and %d output bytes", tc.wantErr, err, out.Len())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.mode == "off" {
				if strings.Contains(out.String(), "protocols.cmp.client_trust_anchors:") {
					t.Error("disabled CMP reported trust settings")
				}
				return
			}
			want := "protocols.cmp.client_trust_anchors: configured"
			if tc.trust == "" {
				want = "protocols.cmp.client_trust_anchors: unset (enrollment refused)"
			}
			if !strings.Contains(out.String(), want) || strings.Contains(out.String(), root) {
				t.Fatalf("missing %q or exposed a local file path", want)
			}
		})
	}
}
