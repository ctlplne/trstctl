// SPDX-License-Identifier: BUSL-1.1
//go:build linux || darwin

package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// PreflightStandalone reads the schema only from a verified private restore.
// Starting a physical PostgreSQL cluster changes its files even for a read-only
// query. Never perform that work on the operator's original directory.
func PreflightStandalone(ctx context.Context, path, keyFile string, migrations []fs.FS) (out UpgradePreflight, err error) {
	tmp, err := os.MkdirTemp("", "trstctl-preflight-")
	if err != nil {
		return out, err
	}
	home := filepath.Join(tmp, "evaluation")
	pg := filepath.Join(home, "data/postgres")
	defer func() {
		if _, probe := os.Lstat(filepath.Join(pg, "db/postmaster.pid")); !errors.Is(probe, fs.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("standalone: database stop unconfirmed. Preserved private copy at %s", tmp))
			return
		}
		err = errors.Join(err, os.RemoveAll(tmp))
	}()
	summary, err := RestoreStandalone(ctx, home, path, keyFile)
	if err != nil {
		return out, err
	}
	dsn, _, stop, err := startBundledPostgresForCache(config.Postgres{Mode: config.PostgresBundled, DataDir: pg}, nil, home, true)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, stop()) }()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		return out, err
	}
	defer st.Close()
	registerExtraMigrations(st, migrations)
	plan, err := st.UpgradePlan(ctx)
	if err != nil {
		return out, err
	}
	return standaloneUpgradePlan(plan, summary.TakenAt, time.Now()), nil
}

func standaloneUpgradePlan(plan store.UpgradePlan, taken, now time.Time) UpgradePreflight {
	fresh := !taken.After(now) && now.Sub(taken) <= backup.FreshFor
	bk := UpgradeBackup{Configured: true, Verified: true, Fresh: fresh, TakenAt: taken.UTC().Format(time.RFC3339), Detail: "Authenticated standalone backup. PostgreSQL started in a private copy."}
	out := EvaluateUpgradePreflight(plan, bk, now)
	out.Rollback = UpgradeRollback{Method: "restore_backup", Detail: "Stop the new service. Restore this backup into a new evaluation home with trstctl standalone restore and run the previous version. Do not run two copies."}
	if plan.SchemaVersion == 0 {
		out.Blockers = append(out.Blockers, UpgradeFinding{Code: "uninitialized", Detail: "The restored database has no installed schema."})
	}
	if !fresh {
		detail := "Take a new standalone backup of the stopped installation. Its timestamp must be within the previous 26 hours."
		found := false
		for i, b := range out.Blockers {
			if b.Code == "backup_required" {
				out.Blockers[i].Detail = detail
				found = true
			}
		}
		if !found {
			out.Blockers = append(out.Blockers, UpgradeFinding{Code: "backup_required", Detail: detail})
		}
		for i, w := range out.Warnings {
			if w.Code == "no_fresh_backup" {
				out.Warnings = append(out.Warnings[:i], out.Warnings[i+1:]...)
				break
			}
		}
	}
	out.Ready = len(out.Blockers) == 0
	return out
}
