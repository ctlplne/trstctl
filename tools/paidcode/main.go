// SPDX-License-Identifier: BUSL-1.1

// Command paidcode checks the list of paid code against the tree and writes the
// page that shows it (docs/paid-features.md). With -check it changes nothing.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"trstctl.com/trstctl/tools/paidcode/boundary"
)

func main() {
	root := flag.String("root", ".", "repository root")
	check := flag.Bool("check", false, "report drift instead of writing")
	release := flag.Bool("release", false, "also refuse unfinished entries: the tree is a release candidate")
	flag.Parse()
	if err := run(*root, *check || *release, *release); err != nil {
		fmt.Fprintln(os.Stderr, "paidcode:", err)
		os.Exit(1)
	}
}

func run(root string, check, release bool) error {
	list, err := boundary.Load(filepath.Join(root, boundary.ListPath))
	if err != nil {
		return err
	}
	findings, err := boundary.Check(list, boundary.ProductOptions(root, release))
	if err != nil {
		return err
	}
	for _, f := range findings {
		fmt.Fprintln(os.Stderr, "paidcode:", f)
	}
	page := boundary.Page(list)
	path := filepath.Join(root, boundary.PagePath)
	current, _ := os.ReadFile(path) // #nosec G304 -- developer tool reading the repo paths it is pointed at (CWE-22)
	if !bytes.Equal(current, page) {
		if check {
			return fmt.Errorf("%s is out of date; run go run ./tools/paidcode", boundary.PagePath)
		}
		if err := os.WriteFile(path, page, 0o644); err != nil { // #nosec G306 -- a public documentation file (CWE-276)
			return err
		}
	}
	if len(findings) > 0 {
		return fmt.Errorf("%d findings", len(findings))
	}
	fmt.Println("paidcode: OK")
	return nil
}
