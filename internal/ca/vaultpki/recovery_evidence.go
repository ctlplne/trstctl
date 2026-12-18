// SPDX-License-Identifier: BUSL-1.1

package vaultpki

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"regexp"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/enrollmentdiag"
)

// RecoveryConfig is operator policy. The directory must be populated only
// by the issuer administrator. Vault authenticates individual audit values,
// not entire records. Never accept an audit file from an issuance caller.
type RecoveryConfig config.VaultRecoveryConfig

var (
	ErrUnverified      = errors.New("vaultpki: could not verify the original signing result")
	vaultMountAccessor = regexp.MustCompile(`^pki_[a-zA-Z0-9_-]{1,128}$`)
	vaultAuditHash     = regexp.MustCompile(`^hmac-sha256:[0-9a-f]{64}$`)
	vaultAuditRef      = regexp.MustCompile(`^trstctl-v1-[a-f0-9]{64}$`)
	vaultRequestID     = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
)

// RecoveryEvidence pins what the issuer administrator staged. It is still
// provisional until the outbox worker checks the hashes at the original Vault.
type RecoveryEvidence struct {
	Digest, Outcome string
	denied          bool
	serial          string
	request         auditRequest
	result          auditResult
}

// MatchesRefusal prevents an unconfirmed delivery from becoming eligible
// for re-signing solely because a refusal file was supplied.
func (e RecoveryEvidence) MatchesRefusal(diagnosis string) bool {
	return e.Outcome == "refused" && ((e.denied && diagnosis == enrollmentdiag.VaultSigningDenied) || (!e.denied && diagnosis == enrollmentdiag.VaultSigningRefused))
}

type auditRequest struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	Operation string `json:"operation"`
	Mount     string `json:"mount_point"`
	Type      string `json:"mount_type"`
	Accessor  string `json:"mount_accessor"`
	Client    string `json:"client_token_accessor"`
	Namespace struct {
		ID string `json:"id"`
	} `json:"namespace"`
	Headers map[string][]string `json:"headers"`
	Data    map[string]string   `json:"data"`
}

type auditResult struct {
	Serial      string `json:"serial_number,omitempty"`
	Certificate string `json:"certificate,omitempty"`
	Issuer      string `json:"issuing_ca,omitempty"`
	Expiration  int64  `json:"expiration,omitempty"`
	Error       string `json:"error"`
}

type auditLine struct {
	Type  string    `json:"type"`
	Time  time.Time `json:"time"`
	Error string    `json:"error"`
	Auth  struct {
		Accessor string `json:"accessor"`
		Policy   struct {
			Allowed *bool `json:"allowed"`
		} `json:"policy_results"`
	} `json:"auth"`
	Request  auditRequest `json:"request"`
	Response *struct {
		Type     string      `json:"mount_type"`
		Accessor string      `json:"mount_accessor"`
		Data     auditResult `json:"data"`
	} `json:"response"`
}

// Inspect performs only bounded local reads. A status page or an approval
// transaction must never contact Vault. The first line is a serial lookup hint,
// followed by exactly one request and one response from the same audit device.
func (c RecoveryConfig) Inspect(endpoint, mount, role, ref string) (RecoveryEvidence, error) {
	var zero RecoveryEvidence
	if !config.VaultRecoveryConfig(c).ValidFor(endpoint, mount, role) || !vaultAuditRef.MatchString(ref) {
		return zero, ErrUnverified
	}
	if dir, err := os.Lstat(c.Directory); err != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
		return zero, ErrUnverified
	}
	root, err := os.OpenRoot(c.Directory)
	if err != nil {
		return zero, ErrUnverified
	}
	defer func() { _ = root.Close() }()
	name := ref + ".jsonl"
	info, err := root.Lstat(name)
	const limit = 128 << 10
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() <= 0 || info.Size() > limit {
		return zero, ErrUnverified
	}
	f, err := root.Open(name)
	if err != nil {
		return zero, ErrUnverified
	}
	defer func() { _ = f.Close() }()
	if now, e := f.Stat(); e != nil || !os.SameFile(info, now) {
		return zero, ErrUnverified
	}
	raw, err := secret.ReadBounded(f, limit)
	defer secret.Wipe(raw)
	if err != nil || int64(len(raw)) != info.Size() {
		return zero, ErrUnverified
	}
	evidence, err := parseAuditPair(raw, mount, role, ref, c.AccessorHMAC)
	if err != nil {
		return zero, err
	}
	binding, err := json.Marshal([]string{"vault-recovery-v1", endpoint, mount, role, ref, c.Device, c.AccessorHMAC, crypto.SHA256Hex(raw)})
	if err != nil {
		return zero, ErrUnverified
	}
	evidence.Digest = crypto.SHA256Hex(binding)
	return evidence, nil
}

func parseAuditPair(raw []byte, mount, role, ref, accessor string) (RecoveryEvidence, error) {
	var zero RecoveryEvidence
	rows := bytes.SplitN(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"), 4)
	if len(rows) != 3 {
		return zero, ErrUnverified
	}
	var a, b auditLine
	if !auditJSON(rows[1], &a) || !auditJSON(rows[2], &b) || a.Type != "request" || b.Type != "response" || a.Response != nil || b.Response == nil ||
		a.Time.IsZero() || b.Time.Before(a.Time) || !reflect.DeepEqual(a.Request, b.Request) {
		return zero, ErrUnverified
	}
	r := a.Request
	headers := r.Headers["x-correlation-id"]
	if len(headers) != 1 || headers[0] != ref || r.Client != accessor || a.Auth.Accessor != r.Client || b.Auth.Accessor != r.Client ||
		a.Auth.Policy.Allowed == nil || b.Auth.Policy.Allowed == nil || *a.Auth.Policy.Allowed != *b.Auth.Policy.Allowed ||
		!vaultRequestID.MatchString(r.ID) || r.Namespace.ID != "root" || r.Operation != "update" || r.Path != mount+"/sign/"+role || r.Mount != mount+"/" ||
		r.Type != "pki" || b.Response.Type != "pki" || !vaultMountAccessor.MatchString(r.Accessor) || r.Accessor != b.Response.Accessor {
		return zero, ErrUnverified
	}
	for _, k := range []string{"csr", "common_name", "alt_names", "ttl"} {
		if !vaultAuditHash.MatchString(r.Data[k]) {
			return zero, ErrUnverified
		}
	}
	if len(r.Data) != 4 {
		return zero, ErrUnverified
	}
	res := b.Response.Data
	serial := string(rows[0])
	if len(serial) > 60 {
		return zero, ErrUnverified
	}
	if serial == refusalMarker {
		if !vaultAuditHash.MatchString(res.Error) || res.Serial != "" || res.Certificate != "" || res.Issuer != "" || res.Expiration != 0 || !onlyError(rows[2]) {
			return zero, ErrUnverified
		}
		if *a.Auth.Policy.Allowed {
			if a.Error != "" || b.Error != "" {
				return zero, ErrUnverified
			}
		} else if a.Error != deniedByPolicy || b.Error != deniedByPolicy {
			return zero, ErrUnverified
		}
		return RecoveryEvidence{Outcome: "refused", request: r, result: res, denied: !*a.Auth.Policy.Allowed}, nil
	}
	parsed, err := vaultSerial(serial)
	if err != nil || serial != parsed || a.Error != "" || !*a.Auth.Policy.Allowed || b.Error != "" || res.Error != "" ||
		!vaultAuditHash.MatchString(res.Serial) || !vaultAuditHash.MatchString(res.Certificate) || !vaultAuditHash.MatchString(res.Issuer) || res.Expiration <= 0 {
		return zero, ErrUnverified
	}
	return RecoveryEvidence{Outcome: "signed", serial: serial, request: r, result: res}, nil
}

// encoding/json otherwise merges duplicate keys, including case variants.
// Reject ambiguous audit entries before decoding the fields we consume.
func auditJSON(raw []byte, dst any) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if !auditValue(d, 0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF && json.Unmarshal(raw, dst) == nil
}

func auditValue(d *json.Decoder, depth int) bool {
	if depth > 20 {
		return false
	}
	token, err := d.Token()
	if err != nil {
		return false
	}
	delim, container := token.(json.Delim)
	if !container {
		return true
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			t, e := d.Token()
			name, ok := t.(string)
			k := strings.ToLower(name)
			if e != nil || !ok || seen[k] {
				return false
			}
			seen[k] = true
		}
		if !auditValue(d, depth+1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}

const refusalMarker = "vault-refusal-v1"
const deniedByPolicy = "1 error occurred:\n\t* permission denied\n\n"

// A result with extra fields might include a certificate. Check the raw
// response data before narrowing it to the fields used by the worker.
func onlyError(line []byte) bool {
	var row struct {
		Response struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"response"`
	}
	if json.Unmarshal(line, &row) != nil || len(row.Response.Data) != 1 {
		return false
	}
	_, ok := row.Response.Data["error"]
	return ok
}
