// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// TestSSHSignInScriptA274: the sign-in report's scripts name the accounts as
// fixed strings or quoted literals only, refuse a name that could break out
// of them, and read nothing but sign-in records.
func TestSSHSignInScriptA274(t *testing.T) {
	since := time.Date(2026, 11, 7, 18, 0, 0, 0, time.UTC)
	script, err := SSHSignInScript(false, []string{"orders-single", "app.reader"}, since)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"grep -F -e 'for orders-single from ' -e 'for app.reader from '", "--since '@1794074400'", "/var/log/auth.log", "=== end"} {
		if !strings.Contains(script, want) {
			t.Fatalf("the Linux script lacks %q:\n%s", want, script)
		}
	}
	for _, forbidden := range []string{"/etc/shadow", "authorized_keys", "history", "chpasswd"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("the Linux script reads %q", forbidden)
		}
	}
	command, err := SSHSignInScript(true, []string{"svc-sql"}, since)
	if err != nil {
		t.Fatal(err)
	}
	encoded, ok := strings.CutPrefix(command, "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ")
	if !ok {
		t.Fatalf("the Windows command: %s", command)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw)%2 != 0 {
		t.Fatal("not UTF-16LE base64")
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	decoded := string(utf16.Decode(units))
	for _, want := range []string{"$accounts = @('svc-sql')", "Id=4624", "'2026-11-07T18:00:00Z'", "=== end"} {
		if !strings.Contains(decoded, want) {
			t.Fatalf("the Windows script lacks %q:\n%s", want, decoded)
		}
	}
	for _, bad := range [][]string{nil, {"a'b"}, {"a b"}, {"$(id)"}, {"a;b"}, {"a`b"}} {
		if _, err := SSHSignInScript(false, bad, since); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// C0402: the Linux script counts only lines whose syslog tag is sshd, reads
// the journal only for the sshd processes, and reports truncation instead of
// silently keeping the tail.
func TestC0402SignInScriptAnchored(t *testing.T) {
	script, err := SSHSignInScript(false, []string{"orders-single"}, time.Unix(1794074400, 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"grep -E '^(", "_COMM=sshd _COMM=sshd-session", "=== truncated"} {
		if !strings.Contains(script, want) {
			t.Fatalf("the script lacks %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "tail -n 5000") {
		t.Fatal("the script silently keeps only the last 5000 lines")
	}
	if !sshSignInTruncated.MatchString("=== journal\n=== truncated 6000\n=== end\n") ||
		sshSignInTruncated.MatchString("2026-11-07T18:00:00+0000 h sshd[1]: Accepted publickey for a from 1.2.3.4 port 1 ssh2\n") {
		t.Fatal("the truncation marker is not recognized exactly")
	}
}

// N0144: the Linux script marks each source readable or unreadable, and the
// Windows script stops treating an access error as "no events".
func TestN0144SignInScriptReportsUnreadableSources(t *testing.T) {
	script, err := SSHSignInScript(false, []string{"a"}, time.Unix(1794074400, 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"=== readable journal", "=== unreadable journal", "=== unreadable file $f", "=== readable file $f"} {
		if !strings.Contains(script, want) {
			t.Fatalf("the script lacks %q", want)
		}
	}
	if strings.Contains(sshWindowsSignInScript, "SilentlyContinue") || !strings.Contains(sshWindowsSignInScript, "=== unreadable security") {
		t.Fatal("the Windows script hides an unreadable Security log")
	}
	if ErrSignInNotReadable == nil {
		t.Fatal("no not-readable error")
	}
}
