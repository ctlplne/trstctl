// SPDX-License-Identifier: BUSL-1.1

// Package trustbundlecmd builds and checks the trust bundle every trstctl image
// ships (eMudhra incident, October 2026). It is a thin front for
// internal/crypto/trust: `filter` turns the pinned Alpine ca-certificates
// bundle (an .apk or a PEM file) into the bundle minus the shipped distrust
// list, `probe` performs handshakes with the system roots so a build can
// record which integration endpoints still verify, `list` prints the shipped
// list, and `audit` compares an exported image filesystem with Mozilla's list.
//
// Two programs front it: `trstctl-cli trust-bundle` for people, and
// internal/trustbundlecmd/trustbundle, a build-time program that is not
// shipped. Image builds use the second so a trust stage compiles this package
// and internal/crypto/trust only, never the CLI or the server.
package trustbundlecmd

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/trust"
)

// Name is how the command names itself in messages.
const Name = "trstctl-cli trust-bundle"

// Main runs the command with the process's arguments (without the program name
// or the trust-bundle word) and returns the exit status.
func Main(args []string, name string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		_, _ = fmt.Fprintf(stdout, "Usage: %s filter|probe|list|audit\n", name)
		return 0
	}
	if err := Run(args, name, stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(stderr, name+":", err)
		return 1
	}
	return 0
}

// Run runs one subcommand: filter, probe, list or audit.
func Run(args []string, name string, stdout io.Writer) error {
	if runtime.GOOS == "windows" {
		// It reads Linux image filesystems and runs inside Linux image builds
		// (owner decision 2026-11-02, item 2g i).
		return errors.New("trust-bundle builds and checks Linux images; running it on Windows is what comes next")
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: %s filter|probe|list|audit", name)
	}
	switch args[0] {
	case "filter":
		return runFilter(args[1:], stdout)
	case "probe":
		return runProbe(args[1:], stdout)
	case "list":
		return runList(args[1:], stdout)
	case "audit":
		return runAudit(args[1:], stdout)
	default:
		return fmt.Errorf("unknown command %q (filter, probe, list, audit)", args[0])
	}
}

func runFilter(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("filter", flag.ContinueOnError)
	in := fs.String("in", "", "input bundle: an Alpine ca-certificates-bundle .apk or a PEM file")
	out := fs.String("out", "", "output PEM bundle path")
	report := fs.String("report", "", "optional JSON report path (kept subjects and dropped certificates)")
	expect := fs.Int("expect", 0, "fail unless exactly this many certificates are kept (0 = no check)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" || *out == "" {
		return errors.New("filter needs -in and -out")
	}
	data, err := os.ReadFile(*in) // #nosec G304 -- build-time input named by the image build (CWE-22)
	if err != nil {
		return err
	}
	if strings.HasSuffix(*in, ".apk") {
		if data, err = trust.BundleFromAPK(data); err != nil {
			return err
		}
	}
	res, err := trust.FilterBundle(data, trust.Shipped())
	if err != nil {
		return err
	}
	if *expect > 0 && res.Kept != *expect {
		return fmt.Errorf("kept %d certificates, expected %d (dropped %d)", res.Kept, *expect, len(res.Dropped))
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil { // #nosec G703 G301 -- build-time output path named by the image build (CWE-22)
		return err
	}
	if err := os.WriteFile(*out, res.Bundle, 0o644); err != nil { // #nosec G306 G703 -- a public trust bundle at a build-time path (CWE-276)
		return err
	}
	if *report != "" {
		body, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(*report, append(body, '\n'), 0o644); err != nil { // #nosec G306 G703 -- build evidence at a build-time path, not a secret (CWE-276)
			return err
		}
	}
	_, _ = fmt.Fprintf(stdout, "kept %d certificates, dropped %d (distrust list %s)\n", res.Kept, len(res.Dropped), trust.Shipped().Updated())
	for _, d := range res.Dropped {
		_, _ = fmt.Fprintf(stdout, "  dropped %s (%s)\n", d.Subject, d.Entry)
	}
	return nil
}

func runProbe(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 10*time.Second, "per-endpoint handshake deadline")
	strict := fs.Bool("strict", false, "exit non-zero when any endpoint fails")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("probe needs at least one host[:port]")
	}
	failed := 0
	enc := json.NewEncoder(stdout)
	for _, target := range fs.Args() {
		res := trust.Probe(context.Background(), target, trust.Shipped(), nil, *timeout)
		if !res.OK {
			failed++
		}
		if err := enc.Encode(res); err != nil {
			return err
		}
	}
	if *strict && failed > 0 {
		return fmt.Errorf("%d endpoint(s) failed", failed)
	}
	return nil
}

func runList(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	l := trust.Shipped()
	_, _ = fmt.Fprintf(stdout, "shipped distrust list updated %s, %d entries\n", l.Updated(), l.Len())
	for _, e := range l.Entries() {
		_, _ = fmt.Fprintf(stdout, "%-13s %s spki %s\n", e.Kind, e.Name, e.SPKISHA256)
	}
	return nil
}

// audit (Part 3): the certificates Go would load as system roots from an
// exported image filesystem, compared with Mozilla's websites trust list and
// the distrust list; exit 1 on any failing finding, warnings do not fail.
func runAudit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	root := fs.String("root", "", "exported image filesystem root (docker export / docker cp)")
	mozilla := fs.String("mozilla", "", "Mozilla websites trust list, PEM (CCADB IncludedRootsPEMTxt?TrustBitsInclude=Websites)")
	report := fs.String("report", "", "optional JSON report path")
	label := fs.String("label", "", "image name for the report")
	var env envFlags
	fs.Var(&env, "env", "image environment entry KEY=VALUE (repeat; SSL_CERT_FILE/SSL_CERT_DIR are checked)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *root == "" || *mozilla == "" {
		return errors.New("audit needs -root and -mozilla")
	}
	mozPEM, err := os.ReadFile(*mozilla) // #nosec G304 G703 -- audit input named by the operator (CWE-22)
	if err != nil {
		return err
	}
	roots, err := trust.SystemRootsLike(*root, env.m)
	if err != nil {
		return err
	}
	findings, err := trust.Audit(roots, mozPEM, trust.Shipped())
	if err != nil {
		return err
	}
	out := struct {
		Image    string               `json:"image,omitempty"`
		Roots    int                  `json:"roots"`
		Sources  []string             `json:"sources"`
		Skipped  int                  `json:"skipped_pem_blocks"`
		Findings []trust.AuditFinding `json:"findings"`
	}{Image: *label, Roots: len(roots.Roots), Sources: roots.Sources, Skipped: roots.Skipped, Findings: findings}
	if *report != "" {
		body, _ := json.MarshalIndent(out, "", "  ")
		if err := os.WriteFile(*report, append(body, '\n'), 0o644); err != nil { // #nosec G306 G703 -- audit evidence at an operator path (CWE-276)
			return err
		}
	}
	fails := 0
	_, _ = fmt.Fprintf(stdout, "%s: Go loads %d roots from %s\n", *label, len(roots.Roots), strings.Join(roots.Sources, ", "))
	for _, f := range findings {
		if f.Level == "fail" {
			fails++
		}
		_, _ = fmt.Fprintf(stdout, "  %s %s: %s\n", f.Level, f.Subject, f.Reason)
	}
	if fails > 0 {
		return fmt.Errorf("%d failing finding(s)", fails)
	}
	return nil
}

type envFlags struct{ m map[string]string }

func (e *envFlags) String() string { return "" }
func (e *envFlags) Set(v string) error {
	if e.m == nil {
		e.m = map[string]string{}
	}
	k, val, ok := strings.Cut(v, "=")
	if !ok {
		return fmt.Errorf("env entry %q is not KEY=VALUE", v)
	}
	e.m[k] = val
	return nil
}
