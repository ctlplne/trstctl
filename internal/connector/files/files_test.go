// SPDX-License-Identifier: BUSL-1.1

package files_test

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/files"
)

func TestFilesPassesConformance(t *testing.T) {
	for name, c := range map[string]*files.Connector{
		"watched": files.New(files.Paths{Cert: "/srv/app/tls.crt", Key: "/srv/app/tls.key"}),
		"reloaded": files.New(files.Paths{Bundle: "/srv/app/bundle.pem", Chain: "/srv/ca/chain.pem"},
			files.WithTestAction("app-test"), files.WithReloadAction("app-reload")),
	} {
		rep := connector.Conformance(context.Background(), c)
		for _, ch := range rep.Checks {
			if !ch.Passed {
				t.Errorf("%s: conformance %q failed: %s", name, ch.Name, ch.Detail)
			}
		}
	}
}

func TestFilesDestinationThatWouldLoseSomethingIsRefused(t *testing.T) {
	for name, c := range map[string]*files.Connector{
		"no certificate": files.New(files.Paths{Key: "/a/k", Chain: "/a/chain"}),
		"no key":         files.New(files.Paths{Cert: "/a/c"}),
		"same file":      files.New(files.Paths{Cert: "/a/c", Key: "/a/c"}),
		"command line":   files.New(files.Paths{Bundle: "/a/b"}, files.WithReloadAction("/bin/sh -c x")),
	} {
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
