// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"embed"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// sshKRLJobFiles are the timer job for a host that runs no agent: a script that fetches the
// signed revocation list, its settings, and a systemd service and timer.
//
//go:embed sshkrljob/*
var sshKRLJobFiles embed.FS

// sshKRLJobServer is the address in the shipped settings that the operator's own one replaces.
const sshKRLJobServer = "https://trstctl.example.com"

func sshKRLHostJobUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli ssh krl host-job --out <folder>")
	_, _ = fmt.Fprintln(w, "\nWrites the files of a timer job that keeps the SSH revocation list on a Linux host without an agent:")
	_, _ = fmt.Fprintln(w, "a script, its settings, and a systemd service and timer. The job installs a list only when your SSH CA signed it.")
	_, _ = fmt.Fprintln(w, "It contacts nothing. The settings name the server that this command line uses.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli ssh krl host-job --out ./ssh-krl")
}

func runSSHKRLHostJob(args []string, server string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ssh krl host-job", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "the folder for the files")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return 2
	}
	if *out == "" || len(fs.Args()) != 0 {
		sshKRLHostJobUsage(stderr)
		return 2
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return fail(err)
	}
	entries, err := sshKRLJobFiles.ReadDir("sshkrljob")
	if err != nil {
		return fail(err)
	}
	for _, entry := range entries {
		data, err := sshKRLJobFiles.ReadFile("sshkrljob/" + entry.Name())
		if err != nil {
			return fail(err)
		}
		mode := os.FileMode(0o600)
		if entry.Name() == "trstctl-ssh-krl-sync" {
			mode = 0o700
		}
		if server != "" {
			data = bytes.ReplaceAll(data, []byte(sshKRLJobServer), []byte(server))
		}
		// Create only: settings that somebody edited stay.
		f, err := os.OpenFile(filepath.Join(*out, entry.Name()), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 G302 -- fixed names in the folder that the operator names (CWE-22, CWE-276)
		if err != nil {
			return fail(err)
		}
		_, err = f.Write(data)
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return fail(err)
		}
	}
	_, _ = fmt.Fprintf(stdout, "Wrote the job to %s. On the host:\n"+
		"  install -m 0755 trstctl-ssh-krl-sync /usr/local/sbin/\n"+
		"  install -m 0644 trstctl-ssh-krl-sync.service trstctl-ssh-krl-sync.timer /etc/systemd/system/\n"+
		"  install -D -m 0644 ssh-krl.conf /etc/trstctl/ssh-krl.conf\n"+
		"  systemctl daemon-reload && systemctl enable --now trstctl-ssh-krl-sync.timer\n"+
		"The settings name the SSH CA key and sshd's RevokedKeys file; change them there if yours are elsewhere.\n", *out)
	return 0
}
