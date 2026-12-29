// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// restoreSignerProbe (a variable only so a test can shorten it) is how long a full restore waits for an external signer to
// answer before it takes the signer for stopped.
var restoreSignerProbe = 3 * time.Second

// restoreFile is one captured file or tree that a full restore puts on this host.
type restoreFile struct {
	name string
	dst  string
	tree bool
}

// restoreFileTargets lists, in the order they are written, what a full restore
// puts on this host: the signer's files first, then the control plane's own.
func restoreFileTargets(manifest backup.FullManifest, cfg *config.Config) []restoreFile {
	var files []restoreFile
	// Version-1 backups carried a separate plaintext audit PEM; only those have it.
	if _, ok := manifestArtifact(manifest, "audit-signing-key"); ok {
		files = append(files, restoreFile{name: "audit-signing-key", dst: cfg.Audit.SigningKeyFile})
	}
	files = append(files,
		restoreFile{name: "signer-auth-secret", dst: cfg.Signer.AuthSecretFile},
		restoreFile{name: "ca-certificate", dst: cfg.CA.CertFile},
		restoreFile{name: "signer-keystore", dst: signerCustodyDir(cfg), tree: true},
	)
	if dst := serverTLSIdentityFile(cfg); dst != "" {
		if a, ok := manifestArtifact(manifest, serverTLSIdentityArtifact); ok && a.Captured {
			files = append(files, restoreFile{name: serverTLSIdentityArtifact, dst: dst})
		}
	}
	if replicaDir, split := controlPlaneKeysDir(cfg); split {
		if _, ok := manifestArtifact(manifest, controlPlaneKeysArtifact); ok {
			files = append(files, restoreFile{name: controlPlaneKeysArtifact, dst: replicaDir, tree: true})
		}
	}
	return files
}

// artifactInPlace reports whether dst already holds exactly the bytes that the
// backup captured, so a restore that is run again leaves it alone, and never
// rewrites a key store under a signer that runs on it.
func artifactInPlace(a backup.Artifact, dst string, tree bool) bool {
	want := a.SHA256
	if a.Encryption != nil {
		want = a.PlaintextSHA256
	}
	var got string
	var err error
	if tree {
		got, _, err = backup.HashTree(dst)
	} else {
		got, _, err = backup.HashFile(dst)
	}
	return err == nil && got == want
}

// restoreFilesToWrite splits the files into those that differ from the backup
// and those that already match it.
func restoreFilesToWrite(manifest backup.FullManifest, files []restoreFile) (write, inPlace []restoreFile) {
	for _, f := range files {
		if a, ok := manifestArtifact(manifest, f.name); ok && artifactInPlace(a, f.dst, f.tree) {
			inPlace = append(inPlace, f)
			continue
		}
		write = append(write, f)
	}
	return write, inPlace
}

// RestoreNeedsSignerError reports a full restore that put its files on this
// host and then found the external signer stopped. The rest of the restore needs
// the signer to hold the restored key store, so the operator starts it and runs
// the same command again.
type RestoreNeedsSignerError struct {
	Signer       string
	Written      []string
	AlreadyThere []string
	Facts        []string
	KeyStoreDir  string
	AuthFile     string
}

func (e *RestoreNeedsSignerError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "step 1 of 2 is done; the signer at %s is not running, and step 2 needs it to hold the restored key store.\n", e.Signer)
	if len(e.Written) > 0 {
		fmt.Fprintf(&b, "  Wrote: %s.\n", strings.Join(e.Written, "; "))
	}
	if len(e.AlreadyThere) > 0 {
		fmt.Fprintf(&b, "  Already in place and left alone: %s.\n", strings.Join(e.AlreadyThere, "; "))
	}
	for _, fact := range e.Facts {
		fmt.Fprintf(&b, "  Checked without the signer: %s.\n", fact)
	}
	fmt.Fprintf(&b, "Next:\n"+
		"  1. Start the signer on the restored key store (--keystore=%s, --auth-secret=%s, with the signer's own KEK or KMS key).\n"+
		"  2. Run this same command again. It writes nothing that is already in place, restores the event log and the database, and ends with what to do next.\n"+
		"  3. Then start one replica and wait until it is ready, then the others.", e.KeyStoreDir, e.AuthFile)
	return b.String()
}

// restoredFileFacts checks what the staged files can prove without the signer:
// the CA certificate parses, and its identity is printed for the operator to
// compare once the signer runs.
func restoredFileFacts(cfg *config.Config) []string {
	pemText, err := os.ReadFile(cfg.CA.CertFile) // #nosec G304 -- operator-configured path the restore has just written (CWE-22)
	if err != nil {
		return nil
	}
	facts, err := crypto.CertificateFactsFromPEM(pemText)
	if err != nil {
		return []string{fmt.Sprintf("the CA certificate at %s does not parse (%v)", cfg.CA.CertFile, err)}
	}
	return []string{fmt.Sprintf("CA certificate %q, serial %s, valid until %s, file SHA-256 %s",
		facts.SubjectDN, facts.SerialHex, facts.NotAfter.Format(time.RFC3339), crypto.SHA256Hex(pemText))}
}

func restoreFileLabel(f restoreFile) string {
	return fmt.Sprintf("%s (%s)", f.name, filepath.Clean(f.dst))
}

func restoreFileLabels(files []restoreFile) []string {
	labels := make([]string, 0, len(files))
	for _, f := range files {
		labels = append(labels, restoreFileLabel(f))
	}
	return labels
}

// externalSignerTarget names where an external signer is expected.
func externalSignerTarget(cfg config.Signer) string {
	if cfg.MTLSEnabled() {
		return cfg.MTLSAddress
	}
	return cfg.Socket
}

// externalSignerAnswers reports whether the configured external signer is
// running and ready, waiting a few seconds for it.
func externalSignerAnswers(ctx context.Context, cfg config.Signer) bool {
	c, err := dialExternalSigner(ctx, cfg, restoreSignerProbe)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// refuseRestoreOverRunningSigner stops a restore that would change the key
// store of a signer that is running. Nothing has been written when it answers.
func refuseRestoreOverRunningSigner(ctx context.Context, cfg *config.Config, write []restoreFile) error {
	// The signer does not read the control plane's HTTPS identity.
	write = slices.DeleteFunc(slices.Clone(write), func(f restoreFile) bool { return f.name == serverTLSIdentityArtifact })
	if cfg.Signer.Mode != config.SignerExternal || len(write) == 0 || !externalSignerAnswers(ctx, cfg.Signer) {
		return nil
	}
	return fmt.Errorf("the signer at %s is running, and this restore would change %s; stop the signer first (it keeps its keys in memory and would not see the change), "+
		"then run the same command again and start the signer afterwards on the restored key store",
		externalSignerTarget(cfg.Signer), strings.Join(restoreFileLabels(write), "; "))
}

// olderBackupNote says what to expect from a backup that lacks the control
// plane's sealed verdict key although this layout keeps it outside the signer's store.
func olderBackupNote(manifest backup.FullManifest, cfg *config.Config) []string {
	if _, split := controlPlaneKeysDir(cfg); !split {
		return nil
	}
	if _, ok := manifestArtifact(manifest, controlPlaneKeysArtifact); ok {
		return nil
	}
	return []string{"this backup does not hold the control plane keys, because it is older than that part of the backup. The first replica will stop with " +
		"\"the signer trusts the verdict key of another control plane\", and that message names the three steps that give the signer the replica's new key"}
}

// httpsIdentityNote says what to do about the built-in HTTPS certificate when the backup does not
// hold it (one made before it was part of a backup, or taken where the server had not made it yet).
// The restored server then makes a new one at its first start, and whatever pins the old one fails.
func httpsIdentityNote(manifest backup.FullManifest, cfg *config.Config) []string {
	if serverTLSIdentityFile(cfg) == "" {
		return nil
	}
	if a, ok := manifestArtifact(manifest, serverTLSIdentityArtifact); ok && a.Captured {
		return nil
	}
	return []string{"this backup does not hold the control plane's HTTPS certificate, so the first start makes a new one. Whatever trusts the old one fails " +
		"until it has the new one: once a replica is ready, run `trstctl server-certificate` for the browsers and the command line, and `trstctl agent-trust-bundle` " +
		"for the agents, and put its output where they read their CA bundle (in Kubernetes the ConfigMap trstctl-ca-bundle; the controller and the agents read it again within two minutes). " +
		"https://docs.trstctl.com/disaster-recovery/#after-a-restore has the commands"}
}
