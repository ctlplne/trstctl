// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/kmswrap"
	"trstctl.com/trstctl/internal/signing"
)

// runRewrapKeystore is --rewrap-keystore: it moves a key store off the local
// KEK that sealed it, keeping the original as the rollback copy, then exits.
// The destination is the external KMS/HSM adapter (A200-L2) or, with
// --rewrap-to-kek, another local KEK file (C0032: the signer's own KEK in
// place of one the control plane can also read). The destination is probed
// first, so a disabled or unreachable key stops the run with its reason
// before anything is copied.
func runRewrapKeystore(keystore, kekFile, toKEK, provider, keyRef, wrapCommand string, timeout time.Duration, out io.Writer) error {
	external := provider != "" || keyRef != "" || wrapCommand != ""
	if toKEK != "" && external {
		return runRewrapKeystoreFromKMS(keystore, kekFile, toKEK, provider, keyRef, wrapCommand, timeout, out)
	}
	if toKEK != "" {
		if keystore == "" || kekFile == "" {
			return errors.New("--rewrap-keystore needs --keystore, the --kek that sealed it, and --rewrap-to-kek for the KEK file it moves to")
		}
		report, err := rewrapKeystoreToKEK(keystore, kekFile, toKEK, time.Now(), false)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(out, "re-wrapped %d sealed files onto the KEK at %s (%d signer keys open under it); carried %d other files unchanged\n",
			report.Rewrapped, toKEK, report.Keys, report.Copied)
		_, _ = fmt.Fprintf(out, "the key store sealed under %s is kept at %s for rollback; start the signer with --kek=%s\n", kekFile, report.Backup, toKEK)
		return nil
	}
	// --kms-wrap-command is optional, as when serving: without it the signer's
	// built-in adapter for --kms-provider wraps the key store.
	if keystore == "" || kekFile == "" || provider == "" || keyRef == "" {
		return errors.New("--rewrap-keystore needs --keystore, the --kek that sealed it, and --kms-provider and --kms-key-ref (with --kms-wrap-command only for a custom adapter) for the custody it moves to")
	}
	source, err := kek.Load(kekFile)
	if err != nil {
		return fmt.Errorf("load the key store's KEK: %w", err)
	}
	defer source.Destroy()
	destination, err := kmswrap.NewExternalKMSWrapper(kmswrap.ExternalKMSConfig{
		Provider: provider, KeyRef: keyRef, WrapCommand: wrapCommand, SelfAdapter: true, Timeout: timeout,
	})
	if err != nil {
		return err
	}
	if err := probeKeystoreWrapper(destination); err != nil {
		return err
	}
	report, err := signing.RewrapKeyStore(keystore, source, destination, time.Now())
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "re-wrapped %d sealed files onto %s %s (%d signer keys open under it); carried %d other files unchanged\n",
		report.Rewrapped, provider, keyRef, report.Keys, report.Copied)
	custody := "--kms-provider and --kms-key-ref"
	if wrapCommand != "" {
		custody = "--kms-provider, --kms-key-ref and --kms-wrap-command"
	}
	_, _ = fmt.Fprintf(out, "the local-KEK key store is kept at %s for rollback; start the signer with %s and without --kek\n", report.Backup, custody)
	return nil
}

// rewrapFromKMSOnly reports whether the flags ask for exactly the one
// --rewrap-keystore direction that needs no license: out of KMS/HSM custody
// onto a local KEK file. It names a key store sealed by --kms-*, no --kek that
// sealed it, and --rewrap-to-kek as the destination. The move only takes keys
// out of Enterprise custody; it cannot serve or wrap new material under KMS.
func rewrapFromKMSOnly(rewrapKeystore bool, kekFile, toKEK, provider, keyRef string) bool {
	return rewrapKeystore && kekFile == "" && toKEK != "" && provider != "" && keyRef != ""
}

// runRewrapKeystoreFromKMS moves a key store sealed under the KMS/HSM adapter
// onto the local KEK file toKEK (created 0600 if absent), keeping the original
// as a rollback copy. The source adapter is probed first, so an unreachable or
// disabled key stops the run before anything is copied.
func runRewrapKeystoreFromKMS(keystore, kekFile, toKEK, provider, keyRef, wrapCommand string, timeout time.Duration, out io.Writer) error {
	if kekFile != "" {
		return errors.New("--rewrap-to-kek with --kms-* moves a key store out of KMS/HSM custody: drop --kek, the key store is sealed by the --kms-* adapter")
	}
	if keystore == "" || provider == "" || keyRef == "" {
		return errors.New("--rewrap-keystore from KMS needs --keystore, --kms-provider and --kms-key-ref for the adapter that sealed it, and --rewrap-to-kek for the KEK file it moves to")
	}
	source, err := kmswrap.NewExternalKMSWrapper(kmswrap.ExternalKMSConfig{
		Provider: provider, KeyRef: keyRef, WrapCommand: wrapCommand, SelfAdapter: true, Timeout: timeout,
	})
	if err != nil {
		return err
	}
	if err := probeKeystoreWrapper(source); err != nil {
		return err
	}
	destination, err := kek.LoadOrCreate(toKEK)
	if err != nil {
		return fmt.Errorf("load or create the KEK the key store moves to: %w", err)
	}
	defer destination.Destroy()
	report, err := signing.RewrapKeyStore(keystore, source, destination, time.Now())
	if err != nil {
		return err
	}
	if err := markKeystoreKEKSettled(keystore); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "re-wrapped %d sealed files from %s %s onto the KEK at %s (%d signer keys open under it); carried %d other files unchanged\n",
		report.Rewrapped, provider, keyRef, toKEK, report.Keys, report.Copied)
	_, _ = fmt.Fprintf(out, "the KMS-wrapped key store is kept at %s for rollback; start the signer with --kek=%s and without --kms-*\n", report.Backup, toKEK)
	return nil
}

// rewrapKeystoreToKEK moves the key store from the KEK at fromKEK to the KEK
// at toKEK, creating toKEK (random, 0600) when it does not exist. The two
// must be different files holding different keys. A resuming move also accepts
// files that toKEK opens already.
func rewrapKeystoreToKEK(keystore, fromKEK, toKEK string, now time.Time, resuming bool) (signing.RewrapReport, error) {
	var none signing.RewrapReport
	if sameFile(fromKEK, toKEK) {
		return none, errors.New("the key store's KEK and the KEK it moves to are the same file")
	}
	source, err := kek.Load(fromKEK)
	if err != nil {
		return none, fmt.Errorf("load the key store's KEK: %w", err)
	}
	defer source.Destroy()
	destination, err := kek.LoadOrCreate(toKEK)
	if err != nil {
		return none, fmt.Errorf("load or create the KEK the key store moves to: %w", err)
	}
	defer destination.Destroy()
	move := signing.RewrapKeyStore
	if resuming {
		move = signing.RewrapKeyStoreResuming
	}
	report, err := move(keystore, source, destination, now)
	if err != nil {
		return none, err
	}
	if err := markKeystoreKEKSettled(keystore); err != nil {
		return report, err
	}
	return report, nil
}

func sameFile(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

// keystoreKEKMarker is the file beside the key store that records that the
// store is sealed under the signer's current --kek, so --kek-migrate-from has
// nothing left to do.
func keystoreKEKMarker(keystore string) string {
	return filepath.Clean(keystore) + ".kek-settled"
}

func markKeystoreKEKSettled(keystore string) error {
	if err := os.MkdirAll(filepath.Dir(filepath.Clean(keystore)), 0o700); err != nil {
		return fmt.Errorf("record the key store's KEK state: %w", err)
	}
	f, err := os.OpenFile(keystoreKEKMarker(keystore), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- operator-configured key store path
	if err != nil {
		return fmt.Errorf("record the key store's KEK state: %w", err)
	}
	if _, err := f.WriteString("sealed under the signer's own --kek\n"); err != nil {
		_ = f.Close()
		return fmt.Errorf("record the key store's KEK state: %w", err)
	}
	return f.Close()
}

// keystoreHoldsFiles reports whether the key store directory holds anything.
func keystoreHoldsFiles(keystore string) (bool, error) {
	entries, err := os.ReadDir(keystore)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return len(entries) != 0, nil
}

// migrateKeystoreKEK is --kek-migrate-from (C0032): the one-time move of a
// key store from a KEK the control plane can also read (the deployment KEK
// older installs shared) onto the signer's own --kek, done before the signer
// serves. It runs once: a marker beside the key store records that the store
// is under --kek, and a signer that starts with an empty key store writes
// the marker without migrating. A store that is sealed under --kek already,
// wholly or in part (a restored one), keeps those files and moves the rest.
// It reports whether it re-wrapped.
func migrateKeystoreKEK(keystore, kekFile, migrateFrom string, now time.Time, out io.Writer) (bool, error) {
	if migrateFrom == "" {
		return false, nil
	}
	if keystore == "" || kekFile == "" {
		return false, errors.New("--kek-migrate-from needs --keystore and --kek")
	}
	if _, err := os.Stat(keystoreKEKMarker(keystore)); err == nil {
		return false, nil
	}
	populated, err := keystoreHoldsFiles(keystore)
	if err != nil {
		return false, fmt.Errorf("read the key store: %w", err)
	}
	if !populated {
		return false, markKeystoreKEKSettled(keystore)
	}
	if _, err := os.Stat(migrateFrom); errors.Is(err, os.ErrNotExist) {
		// Nothing to migrate from: the store is under --kek or cannot be
		// opened at all, which the key load reports.
		return false, nil
	}
	report, err := rewrapKeystoreToKEK(keystore, migrateFrom, kekFile, now, true)
	if err != nil {
		return false, fmt.Errorf("move the key store from %s onto the signer's own KEK: %w (a store that opens under neither KEK was sealed by another one: restore the KEK file it was sealed under)", migrateFrom, err)
	}
	if report.Rewrapped == 0 {
		_, _ = fmt.Fprintf(out, "trstctl-signer: the key store is sealed under the signer's own KEK at %s already; nothing to move\n", kekFile)
		return false, nil
	}
	_, _ = fmt.Fprintf(out, "trstctl-signer: moved the key store onto the signer's own KEK at %s (%d sealed files, %d signer keys); the store sealed under %s is kept at %s for rollback\n",
		kekFile, report.Rewrapped, report.Keys, migrateFrom, report.Backup)
	return true, nil
}

// ensureDeploymentKEK is --create-deployment-kek: it creates the control
// plane's credential KEK when the file is absent. A deployment whose control
// plane mounts that file read-only (the Compose stacks) needs someone to
// create it; the signer did so when the two shared one KEK. It must not be
// the signer's own --kek.
func ensureDeploymentKEK(path, signerKEK string) error {
	if path == "" {
		return nil
	}
	if signerKEK != "" && sameFile(path, signerKEK) {
		return errors.New("--create-deployment-kek names the signer's own --kek; the control plane must not read the key that seals CA keys")
	}
	created, err := kek.LoadOrCreate(path)
	if err != nil {
		return fmt.Errorf("create the deployment KEK: %w", err)
	}
	created.Destroy()
	return nil
}
