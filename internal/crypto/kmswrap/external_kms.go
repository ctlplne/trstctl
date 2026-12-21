// SPDX-License-Identifier: BUSL-1.1

package kmswrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/seal"
)

const (
	defaultExternalKMSTimeout = 10 * time.Second
	maxExternalKMSOutput      = 1 << 20
)

const (
	// AdapterSubcommand is the first argument that runs trstctl-signer as the
	// KMS/HSM wrap adapter instead of as a signer: `trstctl-signer kms-wrap
	// wrap|unwrap <provider> <keyRef>`. The signer starts itself this way as a
	// separate child process, so the cloud KMS and HSM client code never runs in
	// the process that holds signing keys.
	AdapterSubcommand = "kms-wrap"
	// legacyAdapterName is the helper program earlier releases shipped beside
	// the signer. A configured path to it is honored for one release.
	legacyAdapterName = "trstctl-kms-wrap"
)

var (
	// executable is os.Executable; tests replace it.
	executable = os.Executable
	// ErrExternalKMSConfig is returned when the external KMS/HSM wrapper config is
	// incomplete. It is deliberately generic so callers do not log key identifiers
	// or command details as secrets.
	ErrExternalKMSConfig = errors.New("kmswrap: invalid external KMS config")
)

// ExternalKMSConfig configures a signer-local KMS/HSM envelope wrapper. The
// command is invoked without a shell as:
//
//	<wrap-command> wrap|unwrap <provider> <key-ref>
//
// DEK bytes travel only on stdin/stdout; provider and keyRef are identifiers, not
// secrets. This keeps cloud/HSM SDKs out of the sacred signer process while still
// allowing the shipped signer keystore to custody its wrapping operation in a
// production KMS/HSM adapter.
//
// WrapCommand may be left empty when SelfAdapter is set: the wrapper then runs
// this executable again as `<this executable> kms-wrap wrap|unwrap ...` (see
// AdapterSubcommand). A WrapCommand that names the retired trstctl-kms-wrap
// helper is honored with a deprecation warning while that file exists, and
// otherwise falls back to the same self re-exec.
type ExternalKMSConfig struct {
	Provider    string
	KeyRef      string
	WrapCommand string
	// SelfAdapter allows an empty WrapCommand and lets a missing legacy helper
	// path fall back to this executable.
	SelfAdapter bool
	Timeout     time.Duration
	// Warn receives deprecation and fallback notices; nil writes them to stderr.
	Warn func(message string)
}

// ValidateExternalKMSConfig rejects incomplete or unsafe external KMS/HSM wrapper
// values before the signer starts.
func ValidateExternalKMSConfig(cfg ExternalKMSConfig) error {
	if strings.TrimSpace(cfg.Provider) == "" {
		return fmt.Errorf("%w: provider is required", ErrExternalKMSConfig)
	}
	if strings.TrimSpace(cfg.KeyRef) == "" {
		return fmt.Errorf("%w: keyRef is required", ErrExternalKMSConfig)
	}
	if strings.TrimSpace(cfg.WrapCommand) == "" && !cfg.SelfAdapter {
		return fmt.Errorf("%w: wrapCommand is required", ErrExternalKMSConfig)
	}
	if cfg.Timeout < 0 {
		return fmt.Errorf("%w: timeout must not be negative", ErrExternalKMSConfig)
	}
	return nil
}

// ExternalKMSWrapper wraps/unwraps DEKs through an operator-supplied KMS/HSM
// adapter command. It implements seal.KeyWrapper, so the existing sealed-container
// format and signing.KeyStore use it without learning provider SDK details.
type ExternalKMSWrapper struct {
	provider string
	keyRef   string
	command  []string
	self     os.FileInfo // set when command re-runs this executable
	timeout  time.Duration
}

var _ seal.KeyWrapper = (*ExternalKMSWrapper)(nil)

// NewExternalKMSWrapper returns a KeyWrapper that delegates DEK custody to a
// signer-local KMS/HSM adapter command.
func NewExternalKMSWrapper(cfg ExternalKMSConfig) (*ExternalKMSWrapper, error) {
	if err := ValidateExternalKMSConfig(cfg); err != nil {
		return nil, err
	}
	command, self, err := resolveCommand(cfg)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultExternalKMSTimeout
	}
	return &ExternalKMSWrapper{
		provider: strings.TrimSpace(cfg.Provider),
		keyRef:   strings.TrimSpace(cfg.KeyRef),
		command:  command,
		self:     self,
		timeout:  timeout,
	}, nil
}

// resolveCommand turns the configured command into the argv prefix to run. The
// second result is the identity of this executable when the prefix re-runs it,
// so run can refuse a replaced file.
func resolveCommand(cfg ExternalKMSConfig) ([]string, os.FileInfo, error) {
	warn := cfg.Warn
	if warn == nil {
		warn = func(message string) { _, _ = fmt.Fprintln(os.Stderr, message) }
	}
	command := strings.Fields(cfg.WrapCommand)
	if len(command) >= 2 && command[1] == AdapterSubcommand && isSignerExecutableName(filepath.Base(command[0])) {
		// The signer's own adapter named by a signer binary that is not there
		// (the chart's default names trstctl-signer, which the HSM image does not
		// ship) means this executable's own adapter. A named signer binary that
		// exists runs as named: it may be the cgo build that loads PKCS#11.
		if fi, err := os.Stat(command[0]); err != nil || !fi.Mode().IsRegular() {
			exe, self, err := selfExecutable()
			if err != nil {
				return nil, nil, err
			}
			return append([]string{exe, AdapterSubcommand}, command[2:]...), self, nil
		}
	}
	if len(command) > 0 {
		if filepath.Base(command[0]) != legacyAdapterName {
			return command, nil, nil
		}
		if fi, err := os.Stat(command[0]); err == nil && fi.Mode().IsRegular() {
			warn("trstctl-signer: WARNING: --kms-wrap-command " + command[0] + " names the retired trstctl-kms-wrap helper; it still works in this release, but the signer now runs the adapter from its own executable, so drop the setting (the next release ignores it)")
			return command, nil, nil
		}
		if !cfg.SelfAdapter {
			return command, nil, nil
		}
		warn("trstctl-signer: WARNING: --kms-wrap-command " + command[0] + " does not exist; using the signer's built-in KMS wrap adapter (drop the setting)")
	}
	exe, fi, err := selfExecutable()
	if err != nil {
		return nil, nil, err
	}
	return append([]string{exe, AdapterSubcommand}, command[min(1, len(command)):]...), fi, nil
}

// selfExecutable returns the absolute path of this executable and its file
// identity. The path comes from the operating system, never from PATH, and
// must be a regular file that other users cannot write.
func selfExecutable() (string, os.FileInfo, error) {
	exe, err := executable()
	if err != nil {
		return "", nil, fmt.Errorf("%w: cannot find this executable to run the KMS wrap adapter: %v", ErrExternalKMSConfig, err)
	}
	if !filepath.IsAbs(exe) {
		return "", nil, fmt.Errorf("%w: this executable's path %q is not absolute", ErrExternalKMSConfig, exe)
	}
	fi, err := os.Stat(exe)
	if err != nil {
		return "", nil, fmt.Errorf("%w: cannot use this executable for the KMS wrap adapter: %v", ErrExternalKMSConfig, err)
	}
	// Windows reports synthetic permission bits (0666 for any writable file)
	// that say nothing about who may write it; access there is decided by the
	// file's ACL, which the installer sets. The signer ships for Unix hosts,
	// where the bits are real and are enforced.
	if !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o002 != 0) {
		return "", nil, fmt.Errorf("%w: %s is not a regular file closed to other writers", ErrExternalKMSConfig, exe)
	}
	return exe, fi, nil
}

// Provider reports the configured external KMS/HSM provider identifier.
func (w *ExternalKMSWrapper) Provider() string { return w.provider }

// KeyRef reports the configured backend key identifier.
func (w *ExternalKMSWrapper) KeyRef() string { return w.keyRef }

// WrapDEK wraps a DEK using the external adapter.
func (w *ExternalKMSWrapper) WrapDEK(dek []byte) ([]byte, error) {
	return w.run(context.Background(), "wrap", dek)
}

// UnwrapDEK unwraps a DEK using the external adapter.
func (w *ExternalKMSWrapper) UnwrapDEK(wrapped []byte) ([]byte, error) {
	return w.run(context.Background(), "unwrap", wrapped)
}

// UnwrapDEKContext is UnwrapDEK that also ends, killing the adapter process,
// when ctx does, so an RPC deadline reaches the subprocess it is waiting on.
func (w *ExternalKMSWrapper) UnwrapDEKContext(ctx context.Context, wrapped []byte) ([]byte, error) {
	return w.run(ctx, "unwrap", wrapped)
}

func (w *ExternalKMSWrapper) run(parent context.Context, operation string, input []byte) ([]byte, error) {
	if w == nil || len(w.command) == 0 {
		return nil, ErrExternalKMSConfig
	}
	if w.self != nil {
		if now, err := os.Stat(w.command[0]); err != nil || !os.SameFile(now, w.self) {
			return nil, fmt.Errorf("%w: this executable was replaced since the signer started", ErrExternalKMSConfig)
		}
	}
	ctx, cancel := context.WithTimeout(parent, w.timeout)
	defer cancel()

	args := append([]string{}, w.command[1:]...)
	args = append(args, operation, w.provider, w.keyRef)
	cmd := exec.CommandContext(ctx, w.command[0], args...) // #nosec G204 -- operator-configured external KMS helper command (CWE-78)
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("kmswrap: external KMS %s timed out: %w", operation, ctx.Err())
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("kmswrap: external KMS %s failed: %w: %s", operation, err, msg)
		}
		return nil, fmt.Errorf("kmswrap: external KMS %s failed: %w", operation, err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("kmswrap: external KMS %s returned empty output", operation)
	}
	if len(out) > maxExternalKMSOutput {
		return nil, fmt.Errorf("kmswrap: external KMS %s returned too much output", operation)
	}
	return out, nil
}

// isSignerExecutableName reports whether name is one of the shipped signer
// binaries, whose kms-wrap subcommand is the built-in adapter.
func isSignerExecutableName(name string) bool {
	return name == "trstctl-signer" || name == "trstctl-signer-hsm"
}
