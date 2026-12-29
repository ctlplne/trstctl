// SPDX-License-Identifier: BUSL-1.1

// Package secretscli is the developer secrets CLI core (S19.1, F64): it injects
// secrets into a child process's environment at runtime — never writing them to
// disk (AN-8) — plus fetch/set over the secrets client. Requests and fetches are
// audited (AN-2). (The interactive self-service portal is the UI shell's job; this
// is the command-line injection/fetch core it and developers share.)
package secretscli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/secrettext"
)

// Client is the secrets backend the CLI talks to.
type Client interface {
	Fetch(ctx context.Context, path string) ([]byte, error)
	Set(ctx context.Context, path string, value []byte) error
}

// CLI is the secrets command-line core.
type CLI struct {
	tenantID string
	client   Client
	audit    auditsink.Auditor
	dropEnv  func(name string) bool
	// command adjusts the command before it starts (A257-L2: its
	// namespaces).
	command func(*exec.Cmd) error
}

// New constructs a CLI.
func New(tenantID string, client Client, audit auditsink.Auditor) *CLI {
	if audit == nil {
		audit = auditsink.Nop{}
	}
	return &CLI{tenantID: tenantID, client: client, audit: audit}
}

// DropsTokenEnv reports whether an inherited variable would hand a launched
// command a control-plane token or the file that holds one (TRSTCTL_TOKEN,
// TRSTCTL_TOKEN_FILE, TRSTCTL_ADMIN_TOKEN, ...). Every launcher drops these:
// the command gets the credentials it was granted, not the caller's own.
func DropsTokenEnv(name string) bool {
	upper := strings.ToUpper(name)
	return strings.HasPrefix(upper, "TRSTCTL_") && strings.Contains(upper, "TOKEN")
}

// WithoutEnv returns a copy of c whose children also lose every inherited
// environment variable drop names, beside the variables DropsTokenEnv names,
// which they always lose. The agent launcher (A257) drops host-socket variables
// this way.
func (c *CLI) WithoutEnv(drop func(name string) bool) *CLI {
	out := *c
	out.dropEnv = drop
	return &out
}

// WithCommand returns a copy whose injected command is adjusted by f before it
// starts; an error from f stops it.
func (c *CLI) WithCommand(f func(*exec.Cmd) error) *CLI {
	out := *c
	out.command = f
	return &out
}

// Fetch retrieves a secret (audited).
func (c *CLI) Fetch(ctx context.Context, path string) ([]byte, error) {
	v, err := c.client.Fetch(ctx, path)
	_ = auditsink.Emit(ctx, c.audit, nil, "secretscli.fetch", c.tenantID, []byte(fmt.Sprintf(`{"path":%q}`, path)))
	return v, err
}

// Set writes a secret (audited).
func (c *CLI) Set(ctx context.Context, path string, value []byte) error {
	err := c.client.Set(ctx, path, value)
	_ = auditsink.Emit(ctx, c.audit, nil, "secretscli.set", c.tenantID, []byte(fmt.Sprintf(`{"path":%q}`, path)))
	return err
}

// Inject runs argv with the given secrets added to the process environment at
// runtime, never writing them to disk (AN-8). It returns the child's combined
// output. Only secret *names* are audited, never values.
func (c *CLI) Inject(ctx context.Context, secrets map[string]string, argv []string) ([]byte, error) {
	byteSecrets := make(map[string][]byte, len(secrets))
	for k, v := range secrets {
		byteSecrets[k] = []byte(v)
	}
	return c.InjectBytes(ctx, byteSecrets, argv)
}

// InjectBytes runs argv with byte-backed secrets added to the process
// environment. It returns the child's combined output for library callers that
// need a compact result.
func (c *CLI) InjectBytes(ctx context.Context, secrets map[string][]byte, argv []string) ([]byte, error) {
	var out bytes.Buffer
	err := c.InjectIO(ctx, secrets, argv, nil, &out, &out)
	return out.Bytes(), err
}

// InjectIO runs argv with byte-backed secrets added to the process environment,
// wiring the child process to caller-provided streams. Secret bytes stay as
// []byte until the final exec environment boundary; only variable names are
// audited, never values.
func (c *CLI) InjectIO(ctx context.Context, secrets map[string][]byte, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(argv) == 0 {
		return fmt.Errorf("secretscli: no command to run")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- runs the operator's own command line verbatim; injecting secrets into their process is the feature (CWE-78)
	// The CLI bearer authenticates the fetch, but is not part of the requested
	// secret mapping. Keep it out of the child unless the caller explicitly maps
	// a stored secret to TRSTCTL_TOKEN below.
	parentEnv := os.Environ()
	env := make([]string, 0, len(parentEnv)+len(secrets))
	for _, entry := range parentEnv {
		name, _, _ := strings.Cut(entry, "=")
		if DropsTokenEnv(name) || (c.dropEnv != nil && c.dropEnv(name)) {
			continue
		}
		env = append(env, entry)
	}
	names := make([]string, 0, len(secrets))
	for k, v := range secrets {
		env = append(env, secrettext.Prefixed(k+"=", v))
		names = append(names, k)
	}
	cmd.Env = env
	cmd.Stdin = stdin
	if c.command != nil {
		if err := c.command(cmd); err != nil {
			return err
		}
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	sort.Strings(names)
	_ = auditsink.Emit(ctx, c.audit, nil, "secretscli.inject", c.tenantID, []byte(fmt.Sprintf(`{"vars":[%q]}`, strings.Join(names, `","`))))
	return err
}
