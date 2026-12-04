// SPDX-License-Identifier: BUSL-1.1

package pluginhost

import (
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

// Plugin modules are signed over a structured statement, never over bare
// bytes (C0444). The statement names a context, the module's role, name and
// version, and its SHA-256, so a valid signature cannot be replayed under
// another name, role or version, and a module signature can never be
// accepted as a manifest signature (or the reverse).
//
// Statement layout, one "key=value" per line, each line ending in "\n":
//
//	trstctl-plugin-module-v1
//	kind=connector
//	name=partner-lb
//	version=1.2.0
//	module_sha256=<64 hex>
//
// The manifest statement uses the context trstctl-plugin-manifest-v1 and adds
// manifest_sha256=<64 hex> after module_sha256. A signature over bare module
// bytes (the format before C0444) is refused; there is no legacy path.
const (
	moduleStatementContext   = "trstctl-plugin-module-v1"
	manifestStatementContext = "trstctl-plugin-manifest-v1"
)

// Module roles. A module is admitted only in the role its statement names.
const (
	KindConnector = "connector"
	KindCA        = "ca"
	KindDNS       = "dns"
)

// ModuleID is what a module's signature binds besides its bytes.
type ModuleID struct {
	Kind    string
	Name    string
	Version string
}

// Validate refuses an identity that could not be written as one statement
// line each: an unknown role, a malformed name or a malformed version.
func (id ModuleID) Validate() error {
	switch id.Kind {
	case KindConnector, KindCA, KindDNS:
	default:
		return fmt.Errorf("pluginhost: module kind %q is connector, ca or dns", id.Kind)
	}
	if !manifestName.MatchString(id.Name) {
		return errors.New("pluginhost: module name is lower-case letters, digits, _ and -")
	}
	if !manifestVersion.MatchString(id.Version) {
		return errors.New("pluginhost: module version is MAJOR.MINOR.PATCH")
	}
	return nil
}

// ValidVersion reports whether v is a MAJOR.MINOR.PATCH module version.
func ValidVersion(v string) bool { return manifestVersion.MatchString(v) }

func statementHead(context string, id ModuleID, wasm []byte) *strings.Builder {
	var b strings.Builder
	b.WriteString(context + "\n")
	b.WriteString("kind=" + id.Kind + "\n")
	b.WriteString("name=" + id.Name + "\n")
	b.WriteString("version=" + id.Version + "\n")
	b.WriteString("module_sha256=" + crypto.SHA256Hex(wasm) + "\n")
	return &b
}

// ModuleStatement is the exact byte string a publisher signs for a module.
func ModuleStatement(id ModuleID, wasm []byte) []byte {
	return []byte(statementHead(moduleStatementContext, id, wasm).String())
}

// ManifestStatement is the exact byte string a publisher signs for a
// module's manifest: the same identity and module digest, plus the manifest's
// own SHA-256, under a different context from the module statement.
func ManifestStatement(id ModuleID, wasm, manifest []byte) []byte {
	b := statementHead(manifestStatementContext, id, wasm)
	b.WriteString("manifest_sha256=" + crypto.SHA256Hex(manifest) + "\n")
	return []byte(b.String())
}
