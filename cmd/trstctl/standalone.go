// SPDX-License-Identifier: BUSL-1.1
//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/server"
)

const standaloneUsage = "Usage: trstctl standalone <backup|verify|preflight|restore> --archive FILE --key-file FILE [--home DIRECTORY]\nBackup needs a stopped evaluation directory. Restore needs a new or empty directory. Verify and preflight read the archive only. Keep the private 32-byte key outside the installation.\n"

func runStandalone(ctx context.Context, args []string, out, diagnostic io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		_, err := io.WriteString(out, standaloneUsage)
		return err
	}
	cmd := args[0]
	set := flag.NewFlagSet("standalone "+cmd, flag.ContinueOnError)
	set.SetOutput(diagnostic)
	set.Usage = func() { _, _ = io.WriteString(diagnostic, standaloneUsage) }
	var home string
	switch cmd {
	case "backup", "restore":
		set.StringVar(&home, "home", "", "evaluation directory")
	case "verify", "preflight":
	default:
		return errors.New("standalone: choose backup, verify, preflight or restore")
	}
	archive := set.String("archive", "", "encrypted local archive file")
	key := set.String("key-file", "", "private 32-byte key outside the evaluation directory")
	if err := set.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *archive == "" || *key == "" || ((cmd == "backup" || cmd == "restore") && home == "") {
		set.Usage()
		return errors.New("standalone: missing option or unexpected argument")
	}
	if cmd == "preflight" {
		plan, err := server.PreflightStandalone(ctx, *archive, *key, extraMigrationSources())
		if err != nil {
			return err
		}
		plan.WriteText(out)
		if !plan.Ready {
			return errors.New("standalone: upgrade blocked")
		}
		return nil
	}
	var info backup.StandaloneSummary
	var err error
	switch cmd {
	case "backup":
		info, err = server.BackupStandalone(ctx, home, *archive, *key)
	case "restore":
		info, err = server.RestoreStandalone(ctx, home, *archive, *key)
	case "verify":
		info, err = server.VerifyStandalone(ctx, *archive, *key)
	}
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(out, "Standalone %s complete. Snapshot %s, %d files, %d directories, %d bytes.\n", cmd, info.TakenAt.Format(time.RFC3339), info.Files, info.Directories, info.Bytes); err != nil || cmd != "verify" {
		return err
	}
	_, err = fmt.Fprintln(out, "Checked the archive's encryption and digests. A restore copies these files as they are. To start the database from them as well, run standalone preflight.")
	return err
}
