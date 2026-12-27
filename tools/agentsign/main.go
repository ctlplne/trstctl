// SPDX-License-Identifier: BUSL-1.1

// Command agentsign signs and checks the agent builds that a release offers for
// upgrades. It runs where the release is built. The control plane never gets
// the private key.
//
//	agentsign sign  -releases DIR -version vX.Y.Z -key agent-release.key
//	agentsign check -releases DIR -version vX.Y.Z -pub agent-release.pub
//	agentsign trust -pub agent-release.pub -test-pubs FILE[,FILE]
//
// sign reads the builds named trstctl-agent_<os>_<arch>[.exe] in
// DIR/vX.Y.Z and writes manifest.json. trust refuses a public key that is
// missing or is one of the test keys in the repository.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "agentsign:", err)
		os.Exit(1)
	}
}

var buildName = regexp.MustCompile(`^trstctl-agent_(linux|darwin|windows)_(amd64|arm64)(\.exe)?$`)

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("say sign, check or trust")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	releases := flags.String("releases", "", "folder of releases")
	version := flags.String("version", "", "release version")
	keyFile := flags.String("key", "", "publisher private key (PEM)")
	pubFile := flags.String("pub", "", "publisher public key (PEM)")
	testPubs := flags.String("test-pubs", "", "public keys that no release may trust, comma separated")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "sign":
		return sign(*releases, *version, *keyFile)
	case "check":
		key, err := publicKey(*pubFile)
		if err != nil {
			return err
		}
		return fleet.Releases{*releases}.Check(*version, [][]byte{key})
	case "trust":
		return trust(*pubFile, strings.Split(*testPubs, ","))
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func publicKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- named on the command line by the release job (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("no publisher public key: %w", err)
	}
	return fleet.ParsePublisherKey(raw)
}

// trust fails a release whose official key is missing or is a test key, whose
// private half anybody can read.
func trust(pubFile string, testFiles []string) error {
	key, err := publicKey(pubFile)
	if err != nil {
		return err
	}
	for _, path := range testFiles {
		if path == "" {
			continue
		}
		test, err := publicKey(path)
		if err != nil {
			return err
		}
		if bytes.Equal(test, key) {
			return fmt.Errorf("%s is a test key: an official build must not trust it", pubFile)
		}
	}
	fmt.Println("official agent publisher key " + fleet.PublisherKeyFingerprint(key))
	return nil
}

func sign(dir, version, keyFile string) error {
	if !fleet.PlainName(version) {
		return errors.New("name the release with -version")
	}
	key, err := os.ReadFile(keyFile) // #nosec G304 G703 -- named on the command line by the release job (CWE-22)
	if err != nil {
		return err
	}
	defer func() { clear(key) }()
	entries, err := os.ReadDir(filepath.Join(dir, version))
	if err != nil {
		return err
	}
	manifest := fleet.Manifest{Version: version}
	for _, e := range entries {
		m := buildName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, version, e.Name())) // #nosec G304 G703 -- a build in the release folder (CWE-22)
		if err != nil {
			return err
		}
		a := fleet.Artifact{OS: m[1], Arch: m[2], SHA256: crypto.SHA256Hex(body)}
		signature, err := fleet.SignArtifact(a, version, key)
		if err != nil {
			return err
		}
		manifest.Artifacts = append(manifest.Artifacts, fleet.ManifestEntry{OS: a.OS, Arch: a.Arch, File: e.Name(), SHA256: a.SHA256, Signature: signature})
	}
	if len(manifest.Artifacts) == 0 {
		return errors.New("no build named trstctl-agent_<os>_<arch> in the release folder")
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, version, fleet.ManifestName), append(raw, '\n'), 0o644) // #nosec G306 G703 -- a public manifest (CWE-276)
}
