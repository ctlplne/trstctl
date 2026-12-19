// SPDX-License-Identifier: BUSL-1.1

package f5_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
)

func TestDoNotOverwriteAmbiguousClientProfile(t *testing.T) {
	var patches, reads, uploads atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			reads.Add(1)
			_, _ = io.WriteString(w, `{"certKeyChain":[{"name":"rsa","cert":"/Common/one.crt","key":"/Common/one.key"},{"name":"ecdsa","cert":"/Common/two.crt","key":"/Common/two.key"}]}`)
		case http.MethodPost:
			uploads.Add(1)
		case http.MethodPatch:
			patches.Add(1)
		}
	}))
	defer s.Close()
	c := f5.New(s.URL, profile, f5.WithBasicAuthBytes(user, []byte(pass)))
	defer c.Close()
	ops := connector.NewHTTPOps(s.Client())
	_, err := connector.Run(context.Background(), c, ops, connector.NewDeployment("app", sampleCert, sampleKey))
	if uploads.Load() != 0 {
		t.Fatal("sent material for an ambiguous profile")
	}
	if err == nil || reads.Load() == 0 || patches.Load() != 0 {
		t.Fatalf("unselected profile reads=%d patches=%d error=%v", reads.Load(), patches.Load(), err)
	}
	if _, err = connector.RunReadback(context.Background(), c, ops, profile); err == nil {
		t.Fatal("readback silently picked a slot")
	}
}
