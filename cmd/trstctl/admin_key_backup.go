// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/term"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/keybackup"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

const keyBackupUsage = "usage: trstctl admin key-backup create|verify|restore|print --kit FILE [--passphrase-file PRIVATE_FILE, or - for standard input (not for print)] [--out NEW_KEY_FILE (restore only)]"

func runKeyBackup(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) == 0 || (args[0] != "create" && args[0] != "verify" && args[0] != "restore" && args[0] != "print") {
		return errors.New(keyBackupUsage)
	}
	fs := flag.NewFlagSet("key-backup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	kit := fs.String("kit", "", "passphrase-wrapped deployment key file")
	out := fs.String("out", "", "new private destination for a restored key")
	passFile := fs.String("passphrase-file", "", "private file containing the backup passphrase; - reads it from standard input")
	action := args[0]
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *kit == "" || (action == "restore") != (*out != "") {
		return errors.New(keyBackupUsage)
	}
	if action == "print" {
		if *passFile != "" {
			return errors.New(keyBackupUsage)
		}
		// The kit is encrypted: it is copied out as it is, with nothing else on standard output.
		raw, err := keybackup.Read(*kit)
		if err != nil {
			return err
		}
		defer secret.Wipe(raw)
		_, err = stdout.Write(raw)
		return err
	}
	var source string
	if action != "restore" {
		cfg, err := config.Load(getenv)
		if err != nil {
			return fmt.Errorf("configuration: %w", err)
		}
		source = cfg.Secrets.KEKFile
	}
	if action == "create" {
		if err := makeKitFolder(*kit); err != nil {
			return err
		}
	}
	pass, err := readKeyBackupPassphrase(*passFile, action == "create", stderr)
	if err != nil {
		return err
	}
	defer pass.Destroy()
	var kitDigest string
	err = pass.Use(func(value []byte) error {
		switch action {
		case "create":
			return keybackup.Create(source, *kit, value)
		case "verify":
			digest, verifyErr := keybackup.Verify(source, *kit, value)
			kitDigest = digest
			return verifyErr
		default:
			return keybackup.Restore(*kit, *out, value)
		}
	})
	if err != nil {
		return err
	}
	switch action {
	case "create":
		_, err = fmt.Fprintf(stdout, "Created encrypted deployment key backup at %s. Verify the saved copy before confirming it in setup.\n", *kit)
	case "verify":
		_, err = fmt.Fprintf(stdout, "The backup decrypts and matches the configured deployment key.\nEncrypted file SHA-256: %s\n", kitDigest)
	default:
		_, err = fmt.Fprintf(stdout, "Recovered the deployment key into the new private file %s.\n", *out)
	}
	return err
}

// makeKitFolder makes the folder of a kit that does not exist yet, owner-only. Where a volume is
// mounted with group write access, as Kubernetes does for a pod with an fsGroup, the command
// still refuses a folder below it: the check of the folder and its parents stays as it is,
// and only a path that passes it works. A folder that exists is left to that check.
func makeKitFolder(kit string) error {
	folder := filepath.Dir(kit)
	if _, err := os.Lstat(folder); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return fmt.Errorf("make the folder for the backup: %w", err)
	}
	return secretfile.SecurePrivateDirectory(folder)
}

func readKeyBackupPassphrase(path string, creating bool, prompt io.Writer) (*secret.Buffer, error) {
	const most = 1026 // the longest passphrase and its line ending
	var raw []byte
	fd := int(os.Stdin.Fd()) // #nosec G115 -- descriptor owned by the process and consumed by the terminal API (CWE-190)
	if path != "" {
		value, err := func() ([]byte, error) {
			if path != "-" {
				return secretfile.LoadBounded(path, most)
			}
			// A container cannot open a private file of the host: it belongs to another user.
			if term.IsTerminal(fd) {
				return nil, errors.New("standard input is a terminal; leave --passphrase-file out to be asked for the passphrase")
			}
			value := make([]byte, most+1)
			n, err := io.ReadFull(os.Stdin, value)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				secret.Wipe(value)
				return nil, fmt.Errorf("read the passphrase from standard input: %w", err)
			}
			return value[:n], nil
		}()
		if err != nil {
			return nil, err
		}
		defer secret.Wipe(value)
		raw = bytes.TrimSuffix(bytes.TrimSuffix(value, []byte("\n")), []byte("\r"))
	} else {
		if !term.IsTerminal(fd) {
			return nil, errors.New("open an interactive terminal, provide an owner-only --passphrase-file, or pass the passphrase on standard input with --passphrase-file -")
		}
		read := func(message string) ([]byte, error) {
			if _, err := fmt.Fprint(prompt, message); err != nil {
				return nil, err
			}
			value, err := term.ReadPassword(fd)
			_, _ = fmt.Fprintln(prompt)
			return value, err
		}
		var err error
		raw, err = read("Backup passphrase: ")
		defer secret.Wipe(raw)
		if err != nil {
			return nil, err
		}
		if creating {
			confirmation, err := read("Repeat backup passphrase: ")
			defer secret.Wipe(confirmation)
			if err != nil {
				return nil, err
			}
			if !crypto.ConstantTimeEqual(raw, confirmation) {
				return nil, errors.New("the two passphrases differ")
			}
		}
	}
	if len(raw) < 16 || len(raw) > 1024 || bytes.ContainsAny(raw, "\r\n") {
		return nil, errors.New("use one line containing a backup passphrase of 16 to 1024 bytes")
	}
	held, err := secret.NewProtected(len(raw))
	if err != nil {
		return nil, err
	}
	if err := held.Use(func(buf []byte) error { copy(buf, raw); return nil }); err != nil {
		held.Destroy()
		return nil, err
	}
	return held, nil
}
