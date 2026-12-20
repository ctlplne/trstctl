// SPDX-License-Identifier: BUSL-1.1

package iis

import (
	"context"
	"encoding/base64"
	"errors"

	"trstctl.com/trstctl/internal/connector"
)

// HostActions pins both sides of the sandbox boundary. The requested import
// must match the connector's exact request for this leaf. The executable
// receives a separate fixed script. Only the local certificate digest, encoded
// as lowercase hex, goes to stdin. Never forward the guest's PowerShell.
func HostActions(grant connector.IISBinding, fingerprint, thumbprint string) []connector.LocalAction {
	c := New(grant.Binding, WithImportDir(grant.ImportDir))
	bundle, password := c.importPaths(fingerprint)
	logical := []string{"-NoProfile", "-NonInteractive", "-Command", importCommand(bundle, password, c.store)}
	// Encode the operator directory as data so quotes and Unicode in a
	// Windows path never become PowerShell syntax.
	directory := base64.StdEncoding.EncodeToString([]byte(c.importDir + "/"))
	// EncodeTransient stages exactly 32 lowercase ASCII hex digits. Read only
	// those bytes and append one character at a time to the disposable secure
	// string. This avoids text copies and PowerShell provider and module
	// discovery during staging. The agent also cleans both paths after a
	// timeout, when the child's finally blocks may never run.
	script := "$ErrorActionPreference='Stop'; " +
		"[Console]::Error.WriteLine('trstctl-iis:input'); $id=[Console]::ReadLine(); if ($id -cnotmatch '\\A[0-9a-f]{64}\\z') { throw 'Invalid certificate identifier' }; " +
		"$base=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + directory + "'))+$id; " +
		"$pfx=$base+'.pfx'; $pwPath=$base+'.pw'; $sec=$null; " +
		"try { " +
		"[Console]::Error.WriteLine('trstctl-iis:module'); Import-Module -Name PKI -ErrorAction Stop; " +
		"[Console]::Error.WriteLine('trstctl-iis:staging'); " +
		"$stream=[IO.FileStream]::new($pwPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None,1); " +
		"try { if ($stream.Length -ne 32) { throw 'Invalid staging length' }; " +
		"[Console]::Error.WriteLine('trstctl-iis:encoding'); $sec=[Security.SecureString]::new(); " +
		"for ($i=0; $i -lt 32; $i++) { $octet=$stream.ReadByte(); " +
		"if (-not (($octet -ge 48 -and $octet -le 57) -or ($octet -ge 97 -and $octet -le 102))) { throw 'Invalid staging format' }; " +
		"$sec.AppendChar([char]$octet) }; $sec.MakeReadOnly() " +
		"} finally { $octet=0; $stream.Dispose() }; " +
		"[Console]::Error.WriteLine('trstctl-iis:import'); $cert=Import-PfxCertificate -FilePath $pfx -CertStoreLocation 'Cert:\\LocalMachine\\MY' -Password $sec; " +
		"if (-not ($cert | Where-Object { $_.HasPrivateKey })) { throw 'IIS import returned no private key' }; " +
		"[Console]::Error.WriteLine('trstctl-iis:cleanup'); } finally { " +
		"try { if ($null -ne $sec) { $sec.Dispose() } } " +
		"finally { try { [IO.File]::Delete($pfx) } finally { [IO.File]::Delete($pwPath) } } }"
	bind := func(name, verb string) connector.LocalAction {
		args := []string{"http", verb, "sslcert", "ipport=" + c.binding, "certhash=" + thumbprint, "appid=" + c.appID, "certstorename=" + c.store}
		return connector.LocalAction{LogicalName: name, LogicalArgs: args, Command: grant.Netsh, Args: args}
	}
	return []connector.LocalAction{
		{LogicalName: "powershell", LogicalArgs: logical, Command: grant.PowerShell, Args: []string{"-NoProfile", "-NonInteractive", "-Command", script}, IISImportFingerprint: fingerprint},
		bind("netsh", "update"), bind("iis-create-binding", "add"),
	}
}

// RestrictHostOps confines an import to this leaf and routes a create-only
// request to its own pin. LocalOps compares the entire argument list again.
func RestrictHostOps(ops connector.Ops, grant connector.IISBinding, fingerprint string) connector.Ops {
	pfx, pw := New(grant.Binding, WithImportDir(grant.ImportDir)).importPaths(fingerprint)
	return &hostOps{Ops: ops, pfx: pfx, pw: pw}
}

type hostOps struct {
	connector.Ops
	pfx, pw string
}

func (h *hostOps) WriteFile(path string, data []byte) error {
	if path != h.pfx && path != h.pw {
		return errors.New("iis: file outside this certificate import")
	}
	return h.Ops.WriteFile(path, data)
}

func (h *hostOps) Exec(name string, args []string) error {
	return h.ExecContext(context.Background(), name, args)
}

func (h *hostOps) ExecContext(ctx context.Context, name string, args []string) error {
	switch name {
	case "powershell":
	case "netsh":
		if len(args) > 1 && args[1] == "add" {
			name = "iis-create-binding"
		}
	default:
		return errors.New("iis: unexpected activation request")
	}
	executor, ok := h.Ops.(connector.ContextExecutor)
	if !ok {
		return errors.New("iis: missing host action executor")
	}
	return executor.ExecContext(ctx, name, args)
}
