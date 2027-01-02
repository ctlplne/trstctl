// SPDX-License-Identifier: BUSL-1.1

package host

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/pluginhost"
)

type bodyDenialConnector struct {
	connector.Connector
	grant pluginhost.Grant
}

func (c bodyDenialConnector) Capabilities() pluginhost.Grant { return c.grant }

type bodyDenialProbe struct {
	io.Reader
	closes int
}

func (p *bodyDenialProbe) Close() error { p.closes++; return nil }

func TestSandboxClosesUndispatchedRequestBody(t *testing.T) {
	for _, outcome := range []string{"capability-denied", "unsupported-ops", "local-refusal", "memory-ops"} {
		t.Run(outcome, func(t *testing.T) {
			body := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			defer clear(body)
			probe := &bodyDenialProbe{Reader: bytes.NewReader(body)}
			grant := pluginhost.NewGrant(pluginhost.CapNetDial).WithPathPrefix(pluginhost.CapNetDial, "fixture.invalid")
			var ops connector.Ops = connector.NewMemoryOps()
			switch outcome {
			case "capability-denied":
				grant = pluginhost.NewGrant()
			case "unsupported-ops":
				ops = struct{ connector.Ops }{}
			case "local-refusal":
				var err error
				ops, err = connector.NewLocalOps(connector.LocalOpsConfig{AllowedRoots: []string{t.TempDir()}})
				if err != nil {
					t.Fatal("create owned local ops fixture")
				}
			}
			sb := connector.NewSandbox(context.Background(), bodyDenialConnector{grant: grant}, ops)
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://fixture.invalid/", probe)
			if err != nil {
				t.Fatal("create public body fixture request")
			}
			resp, err := sb.Request(req)
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			if (err != nil) != (outcome != "memory-ops") {
				t.Fatal("sandbox outcome changed")
			}
			if outcome == "capability-denied" && !errors.Is(err, connector.ErrDenied) {
				t.Fatal("capability denial identity changed")
			}
			if probe.closes != 1 {
				t.Fatal("completed or refused request body was not closed exactly once")
			}
		})
	}
}
