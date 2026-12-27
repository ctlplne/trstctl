// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pluginhost"
)

// What a publisher needs to sign a connector module, with the shipped program
// only. Checking and approving a module are --check-connector-modules and
// --approve-connector-module.
const moduleUsage = `usage:
  trstctl-agent module keygen --out <directory>
  trstctl-agent module sign --wasm <name>.wasm --manifest <name>.manifest.json --key <private key>`

func moduleCommand(out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New(moduleUsage)
	}
	switch args[0] {
	case "keygen":
		return moduleKeygen(out, args[1:])
	case "sign":
		return moduleSign(out, args[1:])
	}
	return errors.New(moduleUsage)
}

func moduleKeygen(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("trstctl-agent module keygen", flag.ContinueOnError)
	dir := fs.String("out", "", "existing directory for plugin-signing.key and plugin-signing.pub.pem")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("--out is required")
	}
	private, public, err := crypto.GenerateEd25519KeyPEM()
	if err != nil {
		return err
	}
	defer secret.Wipe(private)
	keyPath, publicPath := filepath.Join(*dir, "plugin-signing.key"), filepath.Join(*dir, "plugin-signing.pub.pem")
	// Never over a key that is already there.
	file, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the publisher names the directory (CWE-22)
	if err != nil {
		return err
	}
	if _, err = file.Write(private); err == nil {
		err = file.Close()
	}
	if err != nil {
		return err
	}
	if err := os.WriteFile(publicPath, public, 0o644); err != nil { // #nosec G306 -- a public key (CWE-276)
		return err
	}
	_, err = fmt.Fprintf(out, "wrote %s (keep it where you release from) and %s (give it to the relay as --connector-plugin-key)\n", keyPath, publicPath)
	return err
}

func moduleSign(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("trstctl-agent module sign", flag.ContinueOnError)
	wasmPath := fs.String("wasm", "", "the module, <name>.wasm")
	manifestPath := fs.String("manifest", "", "its manifest, <name>.manifest.json, in the same directory")
	keyPath := fs.String("key", "", "the publisher's Ed25519 private key (PEM)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *wasmPath == "" || *manifestPath == "" || *keyPath == "" {
		return errors.New("--wasm, --manifest and --key are required")
	}
	name, isModule := strings.CutSuffix(filepath.Base(*wasmPath), ".wasm")
	if !isModule || filepath.Base(*manifestPath) != name+".manifest.json" {
		return fmt.Errorf("name the module <name>.wasm and its manifest <name>.manifest.json; the relay finds them by name")
	}
	wasm, err := os.ReadFile(*wasmPath) // #nosec G304 -- the publisher's own module (CWE-22)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*manifestPath) // #nosec G304 -- the publisher's own manifest (CWE-22)
	if err != nil {
		return err
	}
	manifest, err := pluginhost.ParseManifest(raw)
	if err != nil {
		return err
	}
	if manifest.Name != name {
		return fmt.Errorf("the manifest names %q and the module file %q; they must agree", manifest.Name, name)
	}
	if digest := crypto.SHA256Hex(wasm); manifest.ModuleSHA256 != digest {
		return fmt.Errorf("the manifest's module_sha256 is not this build; set it to %s", digest)
	}
	id := pluginhost.ModuleID{Kind: pluginhost.KindConnector, Name: name, Version: manifest.Version}
	if err := id.Validate(); err != nil {
		return err
	}
	private, err := os.ReadFile(*keyPath) // #nosec G304 -- the publisher's own key file (CWE-22)
	if err != nil {
		return err
	}
	defer secret.Wipe(private)
	for path, statement := range map[string][]byte{
		*wasmPath + ".sig":     pluginhost.ModuleStatement(id, wasm),
		*manifestPath + ".sig": pluginhost.ManifestStatement(id, wasm, raw),
	} {
		signature, err := crypto.SignEd25519(private, statement)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, signature, 0o644); err != nil { // #nosec G306 G703 -- a public signature beside the file that the operator names (CWE-276)
			return err
		}
	}
	_, err = fmt.Fprintf(out, "signed %s %s; copy the .wasm, the manifest and both .sig files into the relay's --connector-plugin-dir\n", name, manifest.Version)
	return err
}
