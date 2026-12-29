// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// certificates take-back reads the files that an operator still holds after a loss and sends
// them in one request. With -f it sends a request file instead, like every other command.

const maxTakeBackFileBytes = 8 << 20

type fileList []string

func (f *fileList) String() string     { return strings.Join(*f, ",") }
func (f *fileList) Set(v string) error { *f = append(*f, v); return nil }

// takesBackFromFiles holds for a take-back that names files instead of a request body.
func takesBackFromFiles(rest []string) bool {
	if len(rest) < 2 || rest[0] != "certificates" || rest[1] != "take-back" {
		return false
	}
	for _, arg := range rest[2:] {
		name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		if strings.HasPrefix(arg, "-") && (name == "cert" || name == "audit-export") {
			return true
		}
	}
	return false
}

func certificateTakeBackUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli certificates take-back [--cert <file.pem>]... [--audit-export <file>]...")
	_, _ = fmt.Fprintln(w, "       trstctl-cli certificates take-back -f <request.json>")
	_, _ = fmt.Fprintln(w, "\nRecords again the certificates that this installation signed and no longer knows, for example after a restore")
	_, _ = fmt.Fprintln(w, "from a backup, so that OCSP answers for them and you can revoke them. It says what happened to each one.")
	_, _ = fmt.Fprintln(w, "Running it again changes nothing.")
	_, _ = fmt.Fprintln(w, "A certificate that the answer gives no owner_id is nobody's: nobody renews it until you assign an owner")
	_, _ = fmt.Fprintln(w, "and create its identity. List them with: trstctl-cli certificates list --needs-action true")
	_, _ = fmt.Fprintln(w, "\n  --cert FILE          one or many PEM certificates; repeat for more files")
	_, _ = fmt.Fprintln(w, "  --audit-export FILE  a signed audit export (jws) from before the loss; repeat for each part")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli certificates take-back --audit-export audit.json --cert lost.pem")
}

func runCertificateTakeBack(ctx context.Context, args []string, env Env, stdout, stderr io.Writer, server, token, tenant, caFile, requestedKey string) int {
	var certs, exports fileList
	fs := flag.NewFlagSet("trstctl-cli certificates take-back", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Var(&certs, "cert", "a PEM certificate file (repeatable)")
	fs.Var(&exports, "audit-export", "a signed audit export (repeatable)")
	fs.Usage = func() { certificateTakeBackUsage(stderr) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		certificateTakeBackUsage(stderr)
		return 2
	}
	if server == "" {
		_, _ = fmt.Fprintln(stderr, "error: --server (or TRSTCTL_SERVER) is required")
		return 2
	}
	body, err := takeBackBody(certs, exports)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	client, err := httpClientForEnv(env, caFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: CA file: %v\n", err)
		return 2
	}
	status, out, err := do(ctx, client, server, http.MethodPost, "/api/v1/certificates/take-back", nil, body, token, tenant, mutationIdempotencyKey(requestedKey), "")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if status != http.StatusOK {
		_, _ = fmt.Fprintf(stderr, "error: HTTP %d\n", status)
		writeJSON(stderr, out)
		return 1
	}
	writeJSON(stdout, out)
	return 0
}

func takeBackBody(certs, exports fileList) ([]byte, error) {
	read := func(path string) (string, error) {
		data, err := os.ReadFile(path) // #nosec G304 -- operator-named local file (CWE-22)
		if err != nil {
			return "", err
		}
		if len(data) > maxTakeBackFileBytes {
			return "", fmt.Errorf("%s is larger than %d MiB", path, maxTakeBackFileBytes>>20)
		}
		return string(data), nil
	}
	request := struct {
		CertificatesPEM string   `json:"certificates_pem,omitempty"`
		AuditExports    []string `json:"audit_exports,omitempty"`
	}{}
	for _, path := range certs {
		pemText, err := read(path)
		if err != nil {
			return nil, err
		}
		request.CertificatesPEM += pemText + "\n"
	}
	for _, path := range exports {
		export, err := read(path)
		if err != nil {
			return nil, err
		}
		request.AuditExports = append(request.AuditExports, export)
	}
	return json.Marshal(request)
}
