// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"
	"testing"
)

// A server that listens on every address, as in a container, cannot know the one that people
// use, so the text beside the link says which part to replace. With a public address, or on
// loopback, there is nothing to say.
func TestSetupLinkSaysWhichPartToReplaceWhenThePublicAddressIsUnknown(t *testing.T) {
	f := &firstRunner{settings: FirstRunSettings{BindAddr: "0.0.0.0:8443", TLSEnabled: true}}
	note := f.linkNote()
	for _, want := range []string{"0.0.0.0:8443", `replace "localhost"`, "8443 with the port", "server.public_origin"} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q lacks %q", note, want)
		}
	}
	f.settings.BindAddr = "127.0.0.1:8443"
	if note := f.linkNote(); note != "" {
		t.Errorf("on loopback the note is %q; want none", note)
	}
	f.settings.BindAddr, f.settings.PublicOrigin = "0.0.0.0:8443", "https://pki.example.test"
	if note := f.linkNote(); note != "" {
		t.Errorf("with a public origin the note is %q; want none", note)
	}
	if base := f.linkBase(); base != "https://pki.example.test" {
		t.Errorf("link base = %q; want the public origin", base)
	}
}
