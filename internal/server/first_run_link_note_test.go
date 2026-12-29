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

// A container listens on a port of its own and people use the published one. The link names that
// port, and nothing refuses a person who opens the console by another name than localhost.
func TestSetupLinkNamesThePublishedPort(t *testing.T) {
	f := &firstRunner{settings: FirstRunSettings{BindAddr: ":8443", TLSEnabled: true, PublishedPort: "18443"}}
	if base := f.linkBase(); base != "https://localhost:18443" {
		t.Fatalf("link = %q, want the published port", base)
	}
	if note := f.linkNote(); !strings.Contains(note, "localhost") || strings.Contains(note, "8443 with the port") {
		t.Fatalf("note = %q, want the hint about the name and none about the port", note)
	}
	f.settings.PublicOrigin = "https://pki.example.test"
	if base := f.linkBase(); base != "https://pki.example.test" {
		t.Fatalf("link = %q, want the public origin, which says more than a port", base)
	}
}
