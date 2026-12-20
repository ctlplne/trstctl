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
	// The guest still requests the same approved import. Only the host's
	// separately pinned implementation may handle the staged bytes.
	if len(a.LogicalArgs) != 4 || !strings.Contains(a.LogicalArgs[3], "Get-Content -LiteralPath $pwPath") ||
		!strings.Contains(a.LogicalArgs[3], "Remove-Item -LiteralPath $pfx,$pwPath") {
		t.Fatal("changed the guest import command instead of the pinned host implementation")
	}
	for _, unsafe := range []string{"Get-Content", "ConvertTo-SecureString", "-AsPlainText", "ReadAllText", "ReadAllBytes", "Remove-Item"} {
		if strings.Contains(a.Args[3], unsafe) {
			t.Fatalf("unbounded text, implicit module or provider access through %s", unsafe)
		}
	}
	remaining := a.Args[3]
	for _, part := range []string{
		"[Console]::Error.WriteLine('trstctl-iis:input')", "[Console]::ReadLine()", "$id -cnotmatch",
		"try {", "[Console]::Error.WriteLine('trstctl-iis:module')", "Import-Module -Name PKI",
		"[Console]::Error.WriteLine('trstctl-iis:staging')", "$stream=[IO.FileStream]::new($pwPath,", "[IO.FileAccess]::Read", "[IO.FileShare]::None",
		"try {", "$stream.Length -ne 32", "[Console]::Error.WriteLine('trstctl-iis:encoding')",
		"[Security.SecureString]::new()", "$i -lt 32", "$octet=$stream.ReadByte()", "$octet -ge 48", "$octet -le 57",
		"$octet -ge 97", "$octet -le 102", "throw 'Invalid staging format'", "$sec.AppendChar([char]$octet)", "$sec.MakeReadOnly()",
		"finally { $octet=0; $stream.Dispose() }",
		"[Console]::Error.WriteLine('trstctl-iis:import')", "Import-PfxCertificate", "HasPrivateKey",
		"[Console]::Error.WriteLine('trstctl-iis:cleanup')", "finally {", "$sec.Dispose()", "finally { try { [IO.File]::Delete($pfx) } finally { [IO.File]::Delete($pwPath) }",
	} {
		var found bool
		_, remaining, found = strings.Cut(remaining, part)
		if !found {
			t.Fatalf("missing or out-of-order import step %q", part)
		}
	}
}
