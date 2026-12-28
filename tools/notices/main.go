// SPDX-License-Identifier: BUSL-1.1

// Command notices writes the legal files of one package or image from the
// programs that it holds: trstctl's license texts, the license and notice texts
// of every linked module, of the Go runtime, of copied code and of the console's
// packages, and where the exact source is. A package of the clients/ tree gets
// that tree's terms. With -check it changes nothing and fails when the files do
// not fit the programs.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	var o options
	var binaries list
	out := flag.String("out", "", "folder to write the legal files into")
	verify := flag.String("check", "", "folder whose legal files to check against the programs")
	flag.Var(&binaries, "binary", "a program of the package (repeat)")
	flag.StringVar(&o.root, "root", ".", "repository root")
	flag.BoolVar(&o.console, "console", false, "the package holds the web console")
	flag.BoolVar(&o.client, "client", false, "the package comes from clients/ and is under its terms")
	flag.BoolVar(&o.sourceOnly, "source-only", false, "the package holds files of this repository and no program")
	flag.StringVar(&o.version, "version", "dev", "release version")
	flag.StringVar(&o.commit, "commit", "", "full source commit")
	flag.Parse()
	o.binaries = binaries
	if err := run(o, *out, *verify); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

func run(o options, out, verify string) error {
	if (out == "") == (verify == "") || (len(o.binaries) == 0) != o.sourceOnly {
		return fmt.Errorf("give either -out or -check, and either -binary or -source-only")
	}
	var err error
	if o.modcache, err = goEnv("GOMODCACHE"); err != nil {
		return err
	}
	if o.goroot, err = goEnv("GOROOT"); err != nil {
		return err
	}
	a, err := inspect(o)
	if err != nil {
		return err
	}
	if verify != "" {
		return check(o, a, verify)
	}
	return write(o, a, out)
}
