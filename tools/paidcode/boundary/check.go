// SPDX-License-Identifier: BUSL-1.1

package boundary

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// Options configures one check.
type Options struct {
	// Root is the repository root.
	Root string
	// Features are the license table's features, and Constants maps each to the
	// Go constant that names it (license.FeatureBYOK).
	Features  []string
	Constants map[string]string
	// Release refuses anything that is not finished.
	Release bool
}

// Check returns every finding, sorted. No findings means the list holds.
func Check(l *List, opts Options) ([]string, error) {
	sources, err := walkSources(opts.Root)
	if err != nil {
		return nil, err
	}
	c := &checker{list: l, opts: opts, sources: sources, covered: map[string]map[string]bool{}}
	c.table()
	c.entries()
	c.outsiders()
	c.stale()
	sort.Strings(c.findings)
	return slices.Compact(c.findings), nil
}

type checker struct {
	list     *List
	opts     Options
	sources  map[string]source
	findings []string
	// covered records, per "feature path", the signals that were really found.
	covered map[string]map[string]bool
}

func (c *checker) fail(format string, args ...any) {
	c.findings = append(c.findings, fmt.Sprintf(format, args...))
}

// table compares the list with the license table.
func (c *checker) table() {
	for _, f := range c.opts.Features {
		if _, ok := c.list.Features[f]; !ok {
			c.fail("feature %s of the license table has no entry in %s", f, ListPath)
		}
	}
	for _, name := range c.list.FeatureNames() {
		entry := c.list.Features[name]
		if !slices.Contains(c.opts.Features, name) && entry.Planned == "" {
			c.fail("entry %s names a feature that the license table does not have", name)
		}
		if entry.Planned != "" {
			if !slices.Contains(Orders, entry.Planned) {
				c.fail("entry %s: planned names an unknown order %q", name, entry.Planned)
			}
			if c.opts.Release {
				c.fail("release candidate: feature %s is still planned by %s", name, entry.Planned)
			}
		}
		if len(entry.PaidCode) == 0 && len(entry.Outside) == 0 && entry.NoCode == "" && entry.Planned == "" {
			c.fail("entry %s lists no code and no reason why it has none", name)
		}
	}
}

// entries checks the listed paths themselves.
func (c *checker) entries() {
	for _, rule := range c.list.CoreAlways {
		c.exists("core_always", rule.Path)
		if rule.Reason == "" {
			c.fail("core_always %s needs a reason", rule.Path)
		}
	}
	for _, name := range c.list.FeatureNames() {
		seen := map[string]bool{}
		for _, p := range c.list.Features[name].PaidCode {
			if !isUnder(p, "ee") {
				c.fail("entry %s: %s is listed as paid code but is not under ee/", name, p)
			}
			c.exists(name, p)
		}
		for _, e := range c.list.Features[name].Outside {
			c.entry(name, e)
			if seen[e.Path] {
				c.fail("entry %s lists %s twice", name, e.Path)
			}
			seen[e.Path] = true
		}
	}
}

func (c *checker) entry(feature string, e Entry) {
	c.exists(feature, e.Path)
	if isUnder(e.Path, "ee") {
		c.fail("entry %s: %s is under ee/; list it under ee, not outside", feature, e.Path)
	}
	if strings.TrimSpace(e.Reason) == "" {
		c.fail("entry %s: %s needs a reason", feature, e.Path)
	}
	switch e.State {
	case StateStays:
		if e.Order != "" {
			c.fail("entry %s: %s stays, so it names no order", feature, e.Path)
		}
	case StateMovesSoon:
		if !slices.Contains(Orders, e.Order) {
			c.fail("entry %s: %s moves soon with an unknown order %q", feature, e.Path, e.Order)
		}
		if c.opts.Release {
			c.fail("release candidate: %s of %s still has to move (%s)", e.Path, feature, e.Order)
		}
	default:
		c.fail("entry %s: %s has the state %q; use %q or %q", feature, e.Path, e.State, StateStays, StateMovesSoon)
	}
}

func (c *checker) exists(feature, p string) {
	if p == "" || path.Clean(p) != p || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "..") {
		c.fail("entry %s: %q is not a repository path", feature, p)
		return
	}
	if _, err := os.Stat(filepath.Join(c.opts.Root, filepath.FromSlash(p))); err != nil {
		c.fail("entry %s: %s is gone; update or remove the entry", feature, p)
	}
}

// outsiders finds code outside ee/ that looks paid and has no entry.
func (c *checker) outsiders() {
	eeNames := c.eeFolderNames()
	for rel, src := range c.sources {
		if c.coreAlways(rel) {
			continue
		}
		if name := path.Base(path.Dir(rel)); strings.HasSuffix(rel, ".go") && eeNames[name] && !c.listedByAnyone(rel) {
			c.fail("%s: a package named %q also exists under ee/; list the file under its feature or move it", rel, name)
		}
		for _, feature := range c.list.FeatureNames() {
			for _, hit := range c.hits(feature, src) {
				c.require(feature, rel, hit)
			}
		}
	}
}

// require fails unless the feature lists rel and, for a file that stays, the
// signal.
func (c *checker) require(feature, rel, hit string) {
	e, ok := c.lookup(feature, rel)
	if !ok {
		c.fail("%s looks like paid code of %s (%s) and has no entry; move it to ee/ or add it to %s with a reason", rel, feature, hit, ListPath)
		return
	}
	if e.State != StateStays {
		return
	}
	key := feature + " " + e.Path
	if c.covered[key] == nil {
		c.covered[key] = map[string]bool{}
	}
	c.covered[key][hit] = true
	if !covers(e.Covers, hit) {
		c.fail("%s stays in Core but has a new paid signal of %s (%s); move it to ee/ or add it to the entry's covers", rel, feature, hit)
	}
}

// covers reports whether the entry's covers name the signal. A cover that ends
// in "*" names every signal that begins with it, for catalogs that only hold
// names (command routes, settings).
func covers(list []string, hit string) bool {
	return slices.ContainsFunc(list, func(c string) bool { return matches(c, hit) })
}

func carries(found map[string]bool, cover string) bool {
	for hit := range found {
		if matches(cover, hit) {
			return true
		}
	}
	return false
}

func matches(cover, hit string) bool {
	if prefix, ok := strings.CutSuffix(cover, "*"); ok {
		return strings.HasPrefix(hit, prefix)
	}
	return cover == hit
}

// stale finds covers that no file carries any more.
func (c *checker) stale() {
	for _, feature := range c.list.FeatureNames() {
		for _, e := range c.list.Features[feature].Outside {
			for _, hit := range e.Covers {
				if !carries(c.covered[feature+" "+e.Path], hit) {
					c.fail("entry %s: %s no longer carries %s; remove it from covers", feature, e.Path, hit)
				}
			}
		}
	}
}

// hits returns the feature's signals that one file carries.
func (c *checker) hits(feature string, src source) []string {
	f := c.list.Features[feature]
	var out []string
	if constant := c.opts.Constants[feature]; constant != "" && slices.Contains(src.constants, constant) {
		out = append(out, "license."+constant)
	}
	imports := slices.Clone(f.Signals.Imports)
	for _, e := range f.Outside {
		// A package or console module that is going to move is paid: whoever
		// imports it has to be listed too.
		if e.State == StateMovesSoon {
			imports = append(imports, c.importPath(e.Path))
		}
	}
	for _, imported := range src.imports {
		for _, want := range imports {
			if want != "" && isUnder(imported, want) {
				out = append(out, "import "+imported)
			}
		}
	}
	for _, lit := range src.literals {
		if signalled(f.Signals, lit) {
			out = append(out, lit)
		}
	}
	return out
}

// importPath is how another file imports a listed path: a Go package folder by
// its import path, a console module by its path without extension. Single Go
// files are not imported.
func (c *checker) importPath(p string) string {
	if strings.HasPrefix(p, "web/src/") {
		return strings.TrimSuffix(strings.TrimSuffix(p, ".tsx"), ".ts")
	}
	if strings.HasSuffix(p, ".go") {
		return ""
	}
	return modulePath + "/" + p
}

func signalled(s Signals, lit string) bool {
	if slices.Contains(s.Names, lit) {
		return true
	}
	for _, p := range s.Prefixes {
		if strings.HasPrefix(lit, p) {
			return true
		}
	}
	for _, route := range s.Routes {
		for rest := lit; ; {
			i := strings.Index(rest, route)
			if i < 0 {
				break
			}
			rest = rest[i+len(route):]
			if rest == "" || strings.ContainsRune("/?{ $", rune(rest[0])) || strings.HasSuffix(route, "/") {
				return true
			}
		}
	}
	return false
}

func (c *checker) lookup(feature, rel string) (Entry, bool) {
	var found Entry
	ok := false
	for _, e := range c.list.Features[feature].Outside {
		if isUnder(rel, e.Path) && len(e.Path) > len(found.Path) {
			found, ok = e, true
		}
	}
	return found, ok
}

func (c *checker) listedByAnyone(rel string) bool {
	for _, feature := range c.list.FeatureNames() {
		if _, ok := c.lookup(feature, rel); ok {
			return true
		}
	}
	return false
}

func (c *checker) coreAlways(rel string) bool {
	for _, rule := range c.list.CoreAlways {
		if isUnder(rel, rule.Path) {
			return true
		}
	}
	return false
}

func (c *checker) eeFolderNames() map[string]bool {
	names := map[string]bool{}
	entries, err := os.ReadDir(filepath.Join(c.opts.Root, "ee"))
	if err != nil {
		return names // a tree without ee/ has nothing to compare with
	}
	for _, e := range entries {
		// ee/web and ee/docs are folders of another kind than Go packages.
		if e.IsDir() && e.Name() != "web" && e.Name() != "docs" && e.Name() != "clusterfuzz" {
			names[e.Name()] = true
		}
	}
	return names
}
