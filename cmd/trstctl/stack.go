// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/stacksettings"
)

// stackKeysDir is the folder of a stack backup that holds the keys the full
// backup deliberately leaves out. Each file is encrypted under the operator's
// backup key and bound to its own name.
const stackKeysDir = "stack-keys"

// stackKeyFile is one file that makes a Compose stack the same installation
// again but is not part of a full backup.
type stackKeyFile struct {
	role     string
	path     string
	required bool
	// replaceable marks a file that a fresh stack makes for itself at its first
	// start and that nothing has used yet, so the restore may put the backed-up one in its place.
	replaceable bool
}

// stackOptions are the two places that the stack's own settings do not name.
type stackOptions struct {
	// signerKEK is the signer's own key-encryption key, in a volume that only the signer mounts.
	signerKEK string
	// backups is the folder that holds the backups.
	backups string
}

const stackSignerBinary = "/usr/local/bin/trstctl-signer"

// stackKeyFiles lists the files by role. Their places come from the same settings the stack
// runs with, so a restore writes where the services read.
func stackKeyFiles(cfg *config.Config, opts stackOptions) []stackKeyFile {
	return []stackKeyFile{
		{role: "deployment-kek", path: cfg.Secrets.KEKFile, required: true},
		{role: "signer-kek", path: opts.signerKEK, required: true},
		{role: "event-auth-key", path: cfg.NATS.EventAuthKeyFile, required: true, replaceable: true},
		{role: "session-secret", path: cfg.Auth.SessionSecretFile},
	}
}

// runStack serves `trstctl stack backup`, `trstctl stack preflight` and `trstctl stack
// restore`: the backup of the Compose stack, the check before an upgrade, which also tries
// to restore that backup, and the restore, each in one command. The key that encrypts the
// backup arrives on standard input, so it never has to sit in the stack's folder.
func runStack(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) error {
	const usage = "usage: trstctl stack backup|preflight|restore [--signer-kek-file FILE] [--backups FOLDER] [name]  (the backup key file goes in on standard input)"
	if len(args) == 0 || !slices.Contains([]string{"backup", "preflight", "restore"}, args[0]) {
		return errors.New(usage)
	}
	verb := args[0]
	fs := flag.NewFlagSet("stack "+verb, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	opts := stackOptions{backups: "/backups"}
	fs.StringVar(&opts.signerKEK, "signer-kek-file", "", "the signer's own KEK file")
	fs.StringVar(&opts.backups, "backups", opts.backups, "the folder that holds the backups")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 1 || opts.signerKEK == "" {
		return errors.New(usage)
	}
	name := ""
	if fs.NArg() == 1 {
		name = fs.Arg(0)
		if name == "" || name != filepath.Base(name) || strings.HasPrefix(name, ".") {
			return errors.New("name the backup by its folder name only, for example stack-20261224T101500Z")
		}
	}
	keyPath, cleanup, err := stackKeyFromStdin(stdin, verb == "backup")
	if err != nil {
		return err
	}
	defer cleanup()
	env := stackEnv(getenv, "TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE", keyPath)
	if verb == "preflight" {
		if name == "" {
			if name, err = newestStackBackup(opts.backups); err != nil {
				return err
			}
		}
		env = stackEnv(env, "TRSTCTL_BACKUP_DIRECTORY", filepath.Join(opts.backups, name))
	}
	cfg, err := config.Load(env)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	if verb == "preflight" {
		_, _ = fmt.Fprintf(stdout, "Checking the upgrade to this release, and the backup %s. Nothing is changed.\n", name)
		return printUpgradePreflight(ctx, cfg, "text", stdout)
	}
	key, err := os.ReadFile(keyPath) // #nosec G304 -- the private copy of the key that this process just wrote
	if err != nil {
		return err
	}
	defer secret.Wipe(key)
	if verb == "backup" {
		return runStackBackup(ctx, cfg, opts, key, name, stdout)
	}
	return runStackRestore(ctx, cfg, opts, key, name, stdout, stderr)
}

// stackEnv is env with one setting that the command itself decides.
func stackEnv(env func(string) string, name, value string) func(string) string {
	return func(k string) string {
		if k == name {
			return value
		}
		return env(k)
	}
}

// stackKeyFromStdin copies the backup key from standard input into a private
// file of the container's memory-backed folder, the form the backup code reads.
func stackKeyFromStdin(stdin io.Reader, forBackup bool) (string, func(), error) {
	if f, ok := stdin.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			return "", nil, errors.New("give the backup key file on standard input: add -T and < /path/to/backup.key to the command")
		}
	}
	key, err := io.ReadAll(io.LimitReader(stdin, 1<<16))
	if err != nil {
		return "", nil, fmt.Errorf("read the backup key: %w", err)
	}
	defer secret.Wipe(key)
	if len(key) == 0 {
		return "", nil, errors.New("the backup key on standard input is empty: add -T and < /path/to/backup.key to the command")
	}
	if forBackup && len(key) < 32 {
		return "", nil, fmt.Errorf("the backup key holds %d bytes; make a new one with: openssl rand -out backup.key 32", len(key))
	}
	file, err := os.CreateTemp("", "backup-key-")
	if err != nil {
		return "", nil, fmt.Errorf("keep the backup key for this run: %w", err)
	}
	cleanup := func() {
		if raw, err := os.ReadFile(file.Name()); err == nil { // #nosec G304 -- the file created above
			secret.Wipe(raw)
		}
		_ = os.Remove(file.Name())
	}
	if _, err := file.Write(key); err != nil {
		_ = file.Close()
		cleanup()
		return "", nil, err
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return file.Name(), cleanup, nil
}

// stackWriteError says what to do when the backup folder cannot be written,
// the usual case of a folder that belongs to the person who runs Docker.
func stackWriteError(root string, err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("the backup folder is not writable by the container's user (uid 65532): %w. On Linux run: sudo chown 65532 <the folder that is mounted at %s>", err, root)
	}
	return err
}

func runStackBackup(ctx context.Context, cfg *config.Config, opts stackOptions, key []byte, name string, stdout io.Writer) error {
	root := opts.backups
	if name == "" {
		name = "stack-" + time.Now().UTC().Format("20060102T150405Z")
	}
	dir := filepath.Join(root, name)
	if _, err := os.Lstat(dir); err == nil { // #nosec G703 -- a folder that the operator names; a backup name is one path element, checked in runStack (CWE-22)
		return fmt.Errorf("%s already exists; every backup needs a new name", name)
	}
	files := stackKeyFiles(cfg, opts)
	for _, f := range files {
		if f.required && f.path == "" {
			return fmt.Errorf("this stack does not say where its %s file is", f.role)
		}
	}
	var manifest backup.FullManifest
	var err error
	withPrivateUmask(func() { manifest, err = server.RunFullBackup(ctx, cfg, dir) })
	tightenBackupMode(dir, 0o700)
	if err != nil {
		return stackWriteError(root, fmt.Errorf("full backup: %w", err))
	}
	// A set without the stack's keys cannot be restored as this installation, so a
	// failure from here on takes the folder away again. It did not exist before.
	saved := false
	defer func() {
		if !saved {
			_ = os.RemoveAll(dir) // #nosec G703 -- the folder that this run made under the backup folder (CWE-22)
		}
	}()
	for _, f := range files {
		if f.path == "" {
			continue
		}
		dst := filepath.Join(dir, stackKeysDir, f.role)
		if _, err := os.Stat(f.path); errors.Is(err, fs.ErrNotExist) && !f.required {
			continue
		}
		var werr error
		withPrivateUmask(func() {
			if werr = os.MkdirAll(filepath.Dir(dst), 0o700); werr != nil { // #nosec G703 -- a folder that the operator names; a backup name is one path element, checked in runStack (CWE-22)
				return
			}
			_, _, _, _, werr = backup.WriteEncryptedFile(f.path, dst, key, stackKeyAAD(f.role), 0o600)
		})
		if werr != nil {
			return fmt.Errorf("save the %s file: %w", f.role, werr)
		}
	}
	if err := saveStackSettings(cfg, dir); err != nil {
		return fmt.Errorf("save the settings of the stack: %w", err)
	}
	saved = true
	_, _ = fmt.Fprintf(stdout, "wrote stack backup %s with %d artifacts and the stack's keys, encrypted with your backup key\n", name, listedArtifacts(manifest))
	printOlderForm(stdout, manifest)
	_, _ = fmt.Fprintf(stdout, "Keep this folder and your backup key in different places: together they open every key of this installation.\n")
	return nil
}

// saveStackSettings puts the record of what the running stack switched on into the backup.
// It holds no secret, so it is not encrypted; a stack that has not recorded one has none.
func saveStackSettings(cfg *config.Config, dir string) error {
	folder := stacksettings.Dir(cfg)
	if folder == "" {
		return nil
	}
	snapshot, ok, err := stacksettings.Read(filepath.Join(folder, stacksettings.FileName))
	if err != nil || !ok {
		return err
	}
	var werr error
	withPrivateUmask(func() { werr = stacksettings.Write(filepath.Join(dir, stacksettings.FileName), snapshot) })
	return werr
}

// restoreStackSettings leaves the backup's record for the control plane's first start and says
// now what the old installation had switched on. The new stack gets its settings from compose
// files that no backup holds, so the person has to start it with the same ones.
func restoreStackSettings(cfg *config.Config, dir string, stdout io.Writer) error {
	folder := stacksettings.Dir(cfg)
	old, ok, err := stacksettings.Read(filepath.Join(dir, stacksettings.FileName))
	if folder == "" || err != nil || !ok {
		return err
	}
	if err := stacksettings.Write(filepath.Join(folder, stacksettings.RestoredFileName), old); err != nil {
		return stackWriteError(folder, err)
	}
	lines := old.Summary()
	if len(lines) == 0 {
		return nil
	}
	_, _ = fmt.Fprintln(stdout, "The old installation had these settings switched on. The backup does not hold your compose files, so start the new stack with the same files as before (for example docker compose -f compose.yaml -f host-jobs.yaml up --detach --wait):")
	for _, line := range lines {
		_, _ = fmt.Fprintf(stdout, "  - %s\n", line)
	}
	_, _ = fmt.Fprintln(stdout, "The control plane checks this at its first start and warns in its log about each one that is missing.")
	return nil
}

func stackKeyAAD(role string) string {
	return backup.FullBackupArtifactAAD(stackKeysDir + "/" + role)
}

// newestStackBackup finds the most recent complete stack backup in root.
func newestStackBackup(root string) (string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", fmt.Errorf("read the backup folder: %w", err)
	}
	var names []string
	for _, e := range entries {
		if complete(filepath.Join(root, e.Name())) {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("no complete stack backup in %s; a complete one holds %s and a %s folder", root, backup.FullManifestName, stackKeysDir)
	}
	sort.Slice(names, func(i, j int) bool {
		a, _ := os.Stat(filepath.Join(root, names[i], backup.FullManifestName))
		b, _ := os.Stat(filepath.Join(root, names[j], backup.FullManifestName))
		if a == nil || b == nil {
			return names[i] < names[j]
		}
		return a.ModTime().Before(b.ModTime())
	})
	return names[len(names)-1], nil
}

func complete(dir string) bool {
	for _, p := range []string{backup.FullManifestName, stackKeysDir} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil { // #nosec G703 -- a folder that the operator names; a backup name is one path element, checked in runStack (CWE-22)
			return false
		}
	}
	return true
}

func runStackRestore(ctx context.Context, cfg *config.Config, opts stackOptions, key []byte, name string, stdout, stderr io.Writer) error {
	root := opts.backups
	if name == "" {
		newest, err := newestStackBackup(root)
		if err != nil {
			return err
		}
		name = newest
	}
	dir := filepath.Join(root, name)
	if !complete(dir) {
		return fmt.Errorf("%s in %s is not a complete stack backup: it needs %s and a %s folder", name, root, backup.FullManifestName, stackKeysDir)
	}
	_, _ = fmt.Fprintf(stdout, "Restoring %s.\n", name)
	if err := installStackKeys(cfg, opts, dir, key, stdout); err != nil {
		return err
	}
	receipt, err := server.RunFullRestoreReceipt(ctx, cfg, dir, extraMigrationSources(), attachEEProjectionOptions)
	var needsSigner *server.RestoreNeedsSignerError
	if errors.As(err, &needsSigner) {
		stop, serr := startRestoreSigner(ctx, cfg, opts, stderr)
		if serr != nil {
			return serr
		}
		defer stop()
		receipt, err = server.RunFullRestoreReceipt(ctx, cfg, dir, extraMigrationSources(), attachEEProjectionOptions)
	}
	if err != nil {
		return fmt.Errorf("full restore: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "restored %s (%d independent PostgreSQL rows)\n", name, receipt.Postgres.Records)
	if err := restoreStackSettings(cfg, dir, stdout); err != nil {
		return fmt.Errorf("restore the settings of the stack: %w", err)
	}
	for _, note := range receipt.Notes {
		_, _ = fmt.Fprintf(stdout, "Note: %s.\n", note)
	}
	_, _ = fmt.Fprintf(stdout, "Restored to %s. Whatever was revoked, removed or changed after that time is undone: a revoked certificate is active again, and a person or token that you removed can sign in again.\n"+
		"Next: start the stack with docker compose up --detach --wait, then check, in this order, revocations, people and tokens, certificates issued after that time, settings.\n"+
		"The checklist is at https://docs.trstctl.com/disaster-recovery/#after-a-restore\n", receipt.CutAt.UTC().Format(time.RFC3339))
	return nil
}

// installStackKeys decrypts the stack's keys and puts each where its service reads
// it. A file that is there already with other content is a stack that was used:
// the restore stops rather than replace it, except for a file that a new stack
// makes for itself before anything has used it.
func installStackKeys(cfg *config.Config, opts stackOptions, dir string, key []byte, stdout io.Writer) error {
	scratch, err := os.MkdirTemp("", "stack-keys-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	for _, f := range stackKeyFiles(cfg, opts) {
		src := filepath.Join(dir, stackKeysDir, f.role)
		if _, err := os.Stat(src); errors.Is(err, fs.ErrNotExist) && !f.required { // #nosec G703 -- a folder that the operator names; a backup name is one path element, checked in runStack (CWE-22)
			continue
		}
		if f.path == "" {
			return fmt.Errorf("this stack does not say where its %s file is", f.role)
		}
		plain := filepath.Join(scratch, f.role)
		if _, _, err := backup.RestoreEncryptedFile(src, plain, key, stackKeyAAD(f.role), 0o600); err != nil {
			return fmt.Errorf("open the %s file of the backup (is this the key that made it?): %w", f.role, err)
		}
		data, err := os.ReadFile(plain) // #nosec G304 -- the private scratch file just written
		if err != nil {
			return err
		}
		err = placeStackKey(f, data)
		secret.Wipe(data)
		if err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintln(stdout, "The stack's keys are in place.")
	return nil
}

func placeStackKey(f stackKeyFile, data []byte) error {
	existing, err := os.ReadFile(f.path) // #nosec G304 -- operator-configured path of the stack's own volume
	switch {
	case err == nil && bytes.Equal(existing, data):
		secret.Wipe(existing)
		return nil
	case err == nil && !f.replaceable:
		secret.Wipe(existing)
		return fmt.Errorf("this project already has its own %s file at %s. Restore into an empty project: docker compose down --volumes, then run the restore again", f.role, f.path)
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return stackWriteError(filepath.Dir(f.path), err)
	}
	secret.Wipe(existing)
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		return stackWriteError(filepath.Dir(f.path), err)
	}
	tmp := f.path + ".restore"
	if err := os.WriteFile(tmp, data, 0o600); err != nil { // #nosec G703 -- a fixed file name in the stack folder that the operator names on the command line (CWE-22)
		return stackWriteError(filepath.Dir(f.path), err)
	}
	if err := os.Rename(tmp, f.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// startRestoreSigner runs the signer of this stack's own image on the restored
// key store for the second step of the restore, with the options the stack's
// signer service uses, and returns the function that stops it.
func startRestoreSigner(ctx context.Context, cfg *config.Config, opts stackOptions, stderr io.Writer) (func(), error) {
	custody := cfg.Backup.SignerKeyStoreDir
	if custody == "" {
		custody = cfg.Signer.KeyStoreDir
	}
	cmd := exec.CommandContext(ctx, stackSignerBinary, // #nosec G204 -- the signer binary of this image, with paths from the stack's own settings
		"--socket="+cfg.Signer.Socket,
		"--keystore="+custody,
		"--kek="+opts.signerKEK,
		"--kek-migrate-from="+cfg.Secrets.KEKFile,
		"--auth-secret="+cfg.Signer.AuthSecretFile,
	)
	cmd.Stdout, cmd.Stderr = stderr, stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start the signer for the restore: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	stop := func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
	}
	deadline := time.After(time.Minute)
	for {
		conn, err := net.DialTimeout("unix", cfg.Signer.Socket, time.Second)
		if err == nil {
			_ = conn.Close()
			return stop, nil
		}
		select {
		case werr := <-exited:
			return nil, fmt.Errorf("the signer stopped while the restore waited for it: %v. Its message is above. A key store that opens under neither KEK means the signer-kek file of the backup is not the one that sealed it", werr)
		case <-deadline:
			stop()
			return nil, errors.New("the signer did not start within a minute")
		case <-ctx.Done():
			stop()
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}
