// SPDX-License-Identifier: BUSL-1.1

package iis

import (
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
)

func TestPinnedImportPhases(t *testing.T) {
	g := connector.IISBinding{Binding: "127.0.0.1:443", ImportDir: "C:/ProgramData/isolated site", PowerShell: "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"}
	id := strings.Repeat("a", 64)
	a := HostActions(g, id, "first")[0]
	b := HostActions(g, strings.Repeat("b", 64), "second")[0]
	if len(a.Args) != 4 || !slices.Equal(a.Args, b.Args) || !slices.Equal(a.Args[:3], []string{"-NoProfile", "-NonInteractive", "-Command"}) || a.PassArgs || a.IISImportFingerprint != id || strings.Contains(a.Args[3], id) || strings.Contains(a.Args[3], g.ImportDir) {
		t.Fatal("import must pin a single script across renewals and use stdin for the identifier")
	}
	remaining := a.Args[3]
	for _, part := range []string{
		"[Console]::Error.WriteLine('trstctl-iis:input')", "[Console]::ReadLine()", "$id -cnotmatch",
		"try {", "[Console]::Error.WriteLine('trstctl-iis:module')", "Import-Module -Name PKI",
		"[Console]::Error.WriteLine('trstctl-iis:staging')", "Get-Content -LiteralPath $pwPath",
		"[Console]::Error.WriteLine('trstctl-iis:import')", "Import-PfxCertificate", "HasPrivateKey",
		"[Console]::Error.WriteLine('trstctl-iis:cleanup')", "finally { Remove-Item -LiteralPath $pfx,$pwPath",
	} {
		var found bool
		_, remaining, found = strings.Cut(remaining, part)
		if !found {
			t.Fatalf("missing or out-of-order import step %q", part)
		}
	}
}
