// SPDX-License-Identifier: BUSL-1.1

// Command trstctl-authority is the approval authority: it runs apart from the
// control plane and the signer, holds the signer's authorization secret, and
// approves each privileged signature by its content and a rule file.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	osuser "os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"trstctl.com/trstctl/internal/approvalauthority"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/signing"
)

const defaultDir = "/var/lib/trstctl-authority"

const usage = `trstctl-authority approves each privileged signature of an independent signer.

  trstctl-authority init        make the folder: secret, certificates, a first rule file
  trstctl-authority check       check the folder, and the running authority if asked
  trstctl-authority serve       answer the control plane
  trstctl-authority draft-rules write a rule file from "trstctl-cli profiles list"
  trstctl-authority pending     list requests that wait for a person
  trstctl-authority approve ID  give your word for one of them
  trstctl-authority verify-log  check that the decision log was not changed

Every command takes --dir (default ` + defaultDir + `). See docs/approval-authority.md.`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "trstctl-authority: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("name a command\n%s", strings.TrimSpace(usage))
	}
	command, args := args[0], args[1:]
	flags := flag.NewFlagSet("trstctl-authority "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", defaultDir, "the authority's folder")
	switch command {
	case "--version", "version":
		_, err := fmt.Fprintln(stdout, buildinfo.String("trstctl-authority"))
		return err
	case "help", "--help", "-h":
		_, err := fmt.Fprintln(stdout, usage)
		return err
	case "init":
		return runInit(flags, dir, args, stdout)
	case "check":
		return runCheck(ctx, flags, dir, args, stdout)
	case "serve":
		return runServe(ctx, flags, dir, args, stdout, stderr)
	case "draft-rules":
		from := flags.String("profiles", "-", "file with the output of \"trstctl-cli profiles list\"; - reads it from standard input")
		if err := flags.Parse(args); err != nil {
			return err
		}
		return runDraft(*from, stdin, stdout)
	case "pending":
		return runPending(flags, dir, args, stdout)
	case "approve":
		return runApprove(flags, dir, args, stdin, stdout)
	case "verify-log":
		expect := flags.String("expect", "", "a log position noted earlier (sequence:hash) that must still be there")
		if err := flags.Parse(args); err != nil {
			return err
		}
		head, err := approvalauthority.VerifyLog(filepath.Join(*dir, approvalauthority.StateDir), *expect)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "log is complete and unchanged; %d entries, newest %s\n", head.Sequence, head)
		return err
	}
	return fmt.Errorf("unknown command %q\n%s", command, usage)
}

func runInit(flags *flag.FlagSet, dir *string, args []string, stdout io.Writer) error {
	address := flags.String("address", "", "host:port the control plane will use to reach this authority")
	secretFrom := flags.String("secret-file", "", "the signer's authorization secret, when the signer already has one")
	tlsOnly := flags.Bool("tls-only", false, "make new certificates for both sides and change nothing else")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := approvalauthority.Init(approvalauthority.InitOptions{Dir: *dir, Address: *address, TLSOnly: *tlsOnly, Now: time.Now()}); err != nil {
		return err
	}
	secretPath := filepath.Join(*dir, approvalauthority.SecretFile)
	if *secretFrom != "" {
		if err := copySecret(*secretFrom, secretPath); err != nil {
			return err
		}
	}
	authorizer, err := signing.LoadOrCreateAuthorizer(secretPath)
	if err != nil {
		return err
	}
	authorizer.Destroy()
	client := filepath.Join(*dir, approvalauthority.ControlPlaneDir)
	if *tlsOnly {
		_, err = fmt.Fprintf(stdout, "New certificates. Copy %s to the control plane again, then restart both.\n", client)
		return err
	}
	_, err = fmt.Fprintf(stdout, `The authority is ready in %s. Next:
  1. Give the signer the same secret: copy %s to the signer host as its --auth-secret file.
  2. Move %s to the control plane and apply settings.env there.
  3. Start it: trstctl-authority serve --dir %s
  4. Put your rules in %s. It starts in mode watch.
`, *dir, secretPath, client, *dir, filepath.Join(*dir, approvalauthority.RulesFile))
	return err
}

// copySecret gives the authority the signer's secret. It never replaces a
// different one.
func copySecret(from, to string) error {
	existing, err := secretfile.Load(from)
	if err != nil {
		return fmt.Errorf("--secret-file: %w", err)
	}
	defer secret.Wipe(existing)
	if held, err := secretfile.Load(to); err == nil {
		defer secret.Wipe(held)
		if crypto.ConstantTimeEqual(held, existing) {
			return nil
		}
		return fmt.Errorf("%s already holds another secret; remove it if the signer's is the one to use", to)
	}
	return secretfile.Create(to, existing)
}

func runCheck(ctx context.Context, flags *flag.FlagSet, dir *string, args []string, stdout io.Writer) error {
	address := flags.String("address", "", "also ask the running authority at this host:port")
	client := flags.String("client", "", "the control plane's folder to ask with (default <dir>/control-plane)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	rules, warnings, err := approvalauthority.Check(*dir, time.Now())
	for _, warning := range warnings {
		_, _ = fmt.Fprintln(stdout, "warning:", warning)
	}
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "folder %s is in order: mode %s, %d rules\n", *dir, rules.Mode, len(rules.Rules))
	if *address == "" {
		return nil
	}
	if *client == "" {
		*client = filepath.Join(*dir, approvalauthority.ControlPlaneDir)
	}
	tlsFiles, err := approvalauthority.ControlPlaneTLS(*client)
	if err != nil {
		return fmt.Errorf("the control plane's folder: %w", err)
	}
	asker, err := approvalauthority.NewClient(approvalauthority.ClientConfig{
		Addresses: []string{*address}, ServerName: approvalauthority.DefaultServerName, TLS: tlsFiles,
	})
	if err != nil {
		return err
	}
	defer asker.Close()
	answer := asker.Statuses(ctx)[0]
	if answer.Err != nil {
		return fmt.Errorf("the authority at %s does not answer: %w", *address, answer.Err)
	}
	if answer.Status.RulesError != "" || answer.Status.LogError != "" {
		return fmt.Errorf("the authority at %s reports: %s %s", *address, answer.Status.RulesError, answer.Status.LogError)
	}
	_, err = fmt.Fprintf(stdout, "the authority at %s answers: mode %s, %d requests waiting for a person, log %s\n",
		*address, answer.Status.Mode, answer.Status.Held, answer.Status.Log)
	return err
}

func runServe(ctx context.Context, flags *flag.FlagSet, dir *string, args []string, stdout, stderr io.Writer) error {
	listen := flags.String("listen", ":9450", "address to answer on")
	rules := flags.String("rules", "", "rule file (default <dir>/rules.yaml)")
	secretFile := flags.String("secret", "", "authorization secret (default <dir>/secret/sign-auth.bin)")
	tlsDir := flags.String("tls-dir", "", "folder of the authority's certificates (default <dir>/tls)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := signing.Harden(); err != nil {
		_, _ = fmt.Fprintln(stderr, "trstctl-authority: memory protection:", err)
	}
	secretPath := *secretFile
	if secretPath == "" {
		secretPath = filepath.Join(*dir, approvalauthority.SecretFile)
	}
	// A missing secret must not be replaced by a new one the signer never saw.
	if _, err := os.Stat(secretPath); err != nil { // #nosec G703 -- a file that the operator named (CWE-22)
		return fmt.Errorf("authorization secret: %w (run \"trstctl-authority init\")", err)
	}
	authorizer, err := signing.LoadOrCreateAuthorizer(secretPath)
	if err != nil {
		return err
	}
	defer authorizer.Destroy()
	authority, err := approvalauthority.Open(approvalauthority.Options{Dir: *dir, RulesPath: *rules, Authorizer: authorizer, Mirror: stdout})
	if err != nil {
		return err
	}
	defer func() { _ = authority.Close() }()
	tlsFiles, err := approvalauthority.ServerTLS(*dir)
	if *tlsDir != "" {
		tlsFiles, err = approvalauthority.ServerTLSFrom(*tlsDir)
	}
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	status := authority.Status()
	_, _ = fmt.Fprintf(stderr, "trstctl-authority: answering on %s, mode %s, log at %s\n", listener.Addr(), status.Mode, status.Log)
	return authority.Serve(ctx, listener, tlsFiles)
}

// runDraft prints the draft; the person who reads it puts it into the folder.
func runDraft(from string, stdin io.Reader, stdout io.Writer) error {
	var listed []byte
	var err error
	if from == "-" {
		listed, err = io.ReadAll(io.LimitReader(stdin, 16<<20))
	} else {
		listed, err = os.ReadFile(from) // #nosec G304 G703 -- a file that the operator named (CWE-22)
	}
	if err != nil {
		return err
	}
	draft, err := approvalauthority.DraftRules(listed, time.Now())
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, draft)
	return err
}

func runPending(flags *flag.FlagSet, dir *string, args []string, stdout io.Writer) error {
	if err := flags.Parse(args); err != nil {
		return err
	}
	waiting, err := approvalauthority.ListHeld(*dir)
	if err != nil {
		return err
	}
	if len(waiting) == 0 {
		_, err = fmt.Fprintln(stdout, "nothing is waiting for a person")
		return err
	}
	for _, held := range waiting {
		printHeld(stdout, held)
	}
	return nil
}

func printHeld(stdout io.Writer, held approvalauthority.Held) {
	_, _ = fmt.Fprintf(stdout, "%s  asked %s\n", held.ID, held.Last.Format(time.RFC3339))
	for _, fact := range held.Facts {
		_, _ = fmt.Fprintf(stdout, "    %s\n", fact)
	}
}

func runApprove(flags *flag.FlagSet, dir *string, args []string, stdin io.Reader, stdout io.Writer) error {
	person := flags.String("as", "", "your name for the log (default: your user name)")
	yes := flags.Bool("yes", false, "do not ask again")
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if id == "" {
		id = flags.Arg(0)
	}
	if *person == "" {
		if current, err := osuser.Current(); err == nil {
			*person = current.Username
		}
	}
	waiting, err := approvalauthority.ListHeld(*dir)
	if err != nil {
		return err
	}
	for _, held := range waiting {
		if held.ID != id || *yes {
			continue
		}
		printHeld(stdout, held)
		_, _ = fmt.Fprint(stdout, "Type yes to allow exactly this, once, within an hour: ")
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			return errors.Join(errors.New("not approved"), err)
		}
	}
	held, err := approvalauthority.Approve(*dir, id, *person, time.Now())
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Approved by %s. Try %q again in the console or CLI.\n", *person, held.Facts[0])
	return err
}
