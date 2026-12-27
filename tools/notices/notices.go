// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"

	"golang.org/x/mod/module"
)

// The files of a legal folder. Package checks look for these names.
const (
	licenseName     = "LICENSE"
	eeLicenseName   = "LICENSE.ee"
	noticeName      = "NOTICE"
	thirdPartyName  = "THIRD_PARTY_NOTICES.txt"
	sourceName      = "SOURCE.txt"
	ownModule       = "trstctl.com/trstctl"
	repositoryURL   = "https://github.com/ctlplne/trstctl"
	embeddedPGPath  = ownModule + "/third_party/embedded-postgres"
	sessionBPFPath  = ownModule + "/internal/agent/sessionobserve"
	paidPackagePath = ownModule + "/ee/"
)

var legalFile = regexp.MustCompile(`(?i)^(licen[sc]e|copying|notice|patents|copyright)([-._].*)?$`)

// component is one piece of other people's work that an artifact carries.
type component struct {
	name, version string
	texts         map[string]string // file name to content
}

func (c component) mpl() bool {
	for _, text := range c.texts {
		if strings.Contains(text, "Mozilla Public License") && strings.Contains(text, "2.0") {
			return true
		}
	}
	return false
}

// artifact is what one package or image holds, read from its programs.
type artifact struct {
	modules []component
	others  []component // runtime, vendored trees, console packages
	paid    bool
	bpf     bool
}

type options struct {
	root     string // repository root
	modcache string
	goroot   string
	binaries []string
	console  bool
	version  string
	commit   string
}

// inspect reads the programs' own build records, the same records the SBOM
// tools read, so the notices cannot name another set of modules than they do.
func inspect(o options) (artifact, error) {
	var a artifact
	seen := map[string]bool{}
	others := map[string]component{}
	for _, path := range o.binaries {
		info, err := buildinfo.ReadFile(path)
		if err != nil {
			return a, fmt.Errorf("read the build record of %s: %w", path, err)
		}
		for _, dep := range info.Deps {
			mod := dep
			if dep.Replace != nil {
				mod = dep.Replace
			}
			key := mod.Path + "@" + mod.Version
			if seen[key] {
				continue
			}
			seen[key] = true
			c, err := moduleComponent(o, dep, mod)
			if err != nil {
				return a, err
			}
			a.modules = append(a.modules, c)
		}
		goc, err := readTexts("Go runtime and standard library", info.GoVersion, o.goroot)
		if err != nil {
			return a, err
		}
		others[goc.name+goc.version] = goc
		body, err := os.ReadFile(path) // #nosec G304 -- developer tool reading the programs it is pointed at (CWE-22)
		if err != nil {
			return a, err
		}
		a.paid = a.paid || bytes.Contains(body, []byte(paidPackagePath))
		a.bpf = a.bpf || bytes.Contains(body, []byte(sessionBPFPath+"."))
		if bytes.Contains(body, []byte(embeddedPGPath+".")) {
			c, err := readTexts("embedded-postgres (vendored in third_party/)", "", filepath.Join(o.root, "third_party/embedded-postgres"))
			if err != nil {
				return a, err
			}
			others[c.name] = c
		}
	}
	if o.console {
		packages, err := consolePackages(o.root)
		if err != nil {
			return a, err
		}
		for _, c := range packages {
			others["console "+c.name] = c
		}
	}
	for _, c := range others {
		a.others = append(a.others, c)
	}
	byName := func(list []component) {
		sort.Slice(list, func(i, j int) bool { return list[i].name+"@"+list[i].version < list[j].name+"@"+list[j].version })
	}
	byName(a.modules)
	byName(a.others)
	return a, nil
}

func moduleComponent(o options, dep, mod *debug.Module) (component, error) {
	var dir string
	if strings.HasPrefix(mod.Path, "./") || strings.HasPrefix(mod.Path, "../") {
		dir = filepath.Join(o.root, mod.Path)
	} else {
		escaped, err := module.EscapePath(mod.Path)
		if err != nil {
			return component{}, err
		}
		version, err := module.EscapeVersion(mod.Version)
		if err != nil {
			return component{}, err
		}
		dir = filepath.Join(o.modcache, filepath.FromSlash(escaped)+"@"+version)
	}
	// A replaced module keeps the name under which it is imported.
	c, err := readTexts(dep.Path, mod.Version, dir)
	if err == nil && dep.Replace != nil && mod.Version == "" {
		c.version = "replaced by " + mod.Path
	}
	return c, err
}

// readTexts collects the license, notice and patent files at the top of dir. A
// component without any is an error: it cannot be shipped unnamed.
func readTexts(name, version, dir string) (component, error) {
	c := component{name: name, version: version, texts: map[string]string{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return c, fmt.Errorf("license files of %s %s: %w", name, version, err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !legalFile.MatchString(e.Name()) || strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- developer tool reading dependency license files (CWE-22)
		if err != nil {
			return c, err
		}
		c.texts[e.Name()] = string(body)
	}
	if len(c.texts) == 0 {
		return c, fmt.Errorf("%s %s has no license file in %s", name, version, dir)
	}
	return c, nil
}

// consolePackages are the packages that the console bundle is built from: the
// runtime dependencies of web/package-lock.json, the OFL fonts among them.
func consolePackages(root string) ([]component, error) {
	raw, err := os.ReadFile(filepath.Join(root, "web/package-lock.json")) // #nosec G304 -- developer tool reading the repository (CWE-22)
	if err != nil {
		return nil, err
	}
	var lock struct {
		Packages map[string]struct {
			Version  string `json:"version"`
			License  string `json:"license"`
			Dev      bool   `json:"dev"`
			Optional bool   `json:"optional"`
			Peer     bool   `json:"peer"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return nil, err
	}
	var out []component
	for path, p := range lock.Packages {
		if path == "" || p.Dev || p.Optional || p.Peer {
			continue
		}
		name := path[strings.LastIndex(path, "node_modules/")+len("node_modules/"):]
		c, err := readTexts(name, p.Version, filepath.Join(root, "web", filepath.FromSlash(path)))
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("console package %s is not installed; run npm ci in web/: %w", name, err)
		}
		if err != nil {
			// Some packages state their license only in package.json.
			if p.License == "" {
				return nil, err
			}
			c.texts = map[string]string{"package.json": "License stated by the package: " + p.License + "\n"}
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("web/package-lock.json lists no runtime package")
	}
	return out, nil
}

// write puts the legal files of one artifact into dir.
func write(o options, a artifact, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- public files in a package (CWE-276)
		return err
	}
	files := map[string][]byte{}
	copies := map[string]string{licenseName: "LICENSE", noticeName: "NOTICE"}
	if a.paid {
		copies[eeLicenseName] = "ee/LICENSE"
	}
	for name, source := range copies {
		body, err := os.ReadFile(filepath.Join(o.root, source)) // #nosec G304 -- developer tool reading the repository (CWE-22)
		if err != nil {
			return err
		}
		files[name] = body
	}
	files[thirdPartyName] = thirdParty(o, a)
	files[sourceName] = sourceText(o, a)
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil { // #nosec G306 -- public files in a package (CWE-276)
			return err
		}
	}
	return nil
}

func thirdParty(o options, a artifact) []byte {
	var b bytes.Buffer
	b.WriteString("Third-party components of this package and their license texts.\n\n")
	all := append(append([]component{}, a.modules...), a.others...)
	for _, c := range all {
		fmt.Fprintf(&b, "  %s %s\n", c.name, c.version)
	}
	for _, c := range all {
		fmt.Fprintf(&b, "\n%s\n%s %s\n%s\n", strings.Repeat("=", 72), c.name, c.version, strings.Repeat("=", 72))
		names := make([]string, 0, len(c.texts))
		for name := range c.texts {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintf(&b, "\n--- %s ---\n\n%s\n", name, strings.TrimRight(c.texts[name], "\n"))
		}
	}
	return b.Bytes()
}

// sourceArchiveName is the release asset that carries the source for somebody
// without internet access (scripts/release/source-archive.sh).
func sourceArchiveName(version string) string {
	return "trstctl_" + strings.TrimPrefix(version, "v") + "_source.tar.gz"
}

func sourceText(o options, a artifact) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "Where the source of this package is\n\nVersion: %s\nCommit:  %s\n\n", o.version, o.commit)
	fmt.Fprintf(&b, "trstctl:\n  %s/tree/%s\n  %s/archive/%s.tar.gz\n\n", repositoryURL, o.commit, repositoryURL, o.commit)
	fmt.Fprintf(&b, "Without internet access: the release %s publishes %s beside this package.\n"+
		"It holds this commit and the source of the Mozilla Public License components below.\n"+
		"Keep a copy with the packages that you carry to the closed network.\n", o.version, sourceArchiveName(o.version))
	var mpl []component
	for _, c := range a.modules {
		if c.mpl() {
			mpl = append(mpl, c)
		}
	}
	if len(mpl) > 0 {
		b.WriteString("\nComponents under the Mozilla Public License 2.0, unchanged, and their source:\n")
		for _, c := range mpl {
			escaped, _ := module.EscapePath(c.name)
			version, _ := module.EscapeVersion(c.version)
			fmt.Fprintf(&b, "  %s %s\n    https://proxy.golang.org/%s/@v/%s.zip\n", c.name, c.version, escaped, version)
		}
	}
	if a.bpf {
		b.WriteString("\nThe TLS session observer (an eBPF program, GPL-2.0-only OR BSD-3-Clause) is built from\n" +
			"internal/agent/sessionobserve/bpf/ of the source above.\n")
	}
	return b.Bytes()
}

// check fails when the legal files in dir do not fit the programs.
func check(o options, a artifact, dir string) error {
	read := func(name string) ([]byte, error) {
		return os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- developer tool reading the folder it is pointed at (CWE-22)
	}
	same := map[string]string{licenseName: "LICENSE", noticeName: "NOTICE"}
	if a.paid {
		same[eeLicenseName] = "ee/LICENSE"
	}
	for name, source := range same {
		got, err := read(name)
		if err != nil {
			return fmt.Errorf("missing %s: %w", name, err)
		}
		want, err := os.ReadFile(filepath.Join(o.root, source)) // #nosec G304 -- developer tool reading the repository (CWE-22)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("%s differs from %s", name, source)
		}
	}
	notices, err := read(thirdPartyName)
	if err != nil {
		return err
	}
	for _, c := range append(append([]component{}, a.modules...), a.others...) {
		if !bytes.Contains(notices, []byte("\n"+c.name+" "+c.version+"\n")) {
			return fmt.Errorf("%s does not name %s %s, which the programs carry", thirdPartyName, c.name, c.version)
		}
	}
	source, err := read(sourceName)
	if err != nil {
		return err
	}
	if o.commit != "" && !bytes.Contains(source, []byte(o.commit)) {
		return fmt.Errorf("%s does not name commit %s", sourceName, o.commit)
	}
	return nil
}

func goEnv(name string) (string, error) {
	out, err := exec.Command("go", "env", name).Output() // #nosec G204 -- fixed command, fixed variable names (CWE-78)
	return strings.TrimSpace(string(out)), err
}
