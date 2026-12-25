// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"strings"
	"testing"
)

// The preview refuses a path outside the folders the host's agent reports, names the folders and how
// to add one, and an agent that reports none changes nothing.
func TestPreviewRefusesAPathOutsideTheAgentsFolders(t *testing.T) {
	config := json.RawMessage(`{"cert_path":"/etc/other/site.pem","key_path":"/etc/ssl/private/site.key"}`)
	err := refuseOutsideHostRoots("web-1", []string{"/etc/ssl", "/srv/certs"}, config)
	if err == nil {
		t.Fatal("a path outside the folders was accepted")
	}
	for _, want := range []string{"cert_path", "/etc/other/site.pem", "/etc/ssl, /srv/certs", "allowed_roots", "restart the agent"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message lacks %q: %v", want, err)
		}
	}
	if err := refuseOutsideHostRoots("web-1", []string{"/etc/ssl", "/etc/other"}, config); err != nil {
		t.Fatalf("paths inside the folders were refused: %v", err)
	}
	if err := refuseOutsideHostRoots("web-1", []string{"/etc/ssl"}, json.RawMessage(`{"cert_path":"/etc/ssl/../other/x.pem"}`)); err == nil {
		t.Fatal("a path that climbs out of its folder was accepted")
	}
	if err := refuseOutsideHostRoots("web-1", []string{"/etc/ssl"}, json.RawMessage(`{"cert_path":"/etc/ssl-other/x.pem"}`)); err == nil {
		t.Fatal("a folder whose name only begins like an allowed one was accepted")
	}
	windows := []string{`C:\ProgramData\trstctl\certs`}
	if err := refuseOutsideHostRoots("win-1", windows, json.RawMessage(`{"cert_path":"c:\\programdata\\trstctl\\certs\\site.pem"}`)); err != nil {
		t.Fatalf("a Windows path inside its folder was refused: %v", err)
	}
	if err := refuseOutsideHostRoots("win-1", windows, json.RawMessage(`{"cert_path":"C:\\ProgramData\\trstctl\\certs\\..\\other\\site.pem"}`)); err == nil {
		t.Fatal("a Windows path outside its folder was accepted")
	}
	if err := refuseOutsideHostRoots("web-1", nil, config); err != nil {
		t.Fatalf("an agent that reports no folders must change nothing: %v", err)
	}
}
