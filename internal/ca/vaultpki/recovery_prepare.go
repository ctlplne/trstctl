// SPDX-License-Identifier: BUSL-1.1

package vaultpki

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// AuditSnapshot names exactly one signing operation from a protected,
// complete, closed log window. This offline tool has no Vault credentials.
type AuditSnapshot struct {
	Directory, Reference, Mount, Role, AccessorHMAC, Serial string
	Refusal                                                 bool
}

var errSnapshot = errors.New("vault recovery needs a complete, private JSONL snapshot with one matching request and response")

// Prepare selects the original request by its header. Only after reading
// the entire window and verifying an unambiguous pair do we publish a
// minimal receipt. The outbox worker still has to verify it with Vault.
func (s AuditSnapshot) Prepare(path string) error {
	if !vaultAuditRef.MatchString(s.Reference) || !vaultAuditHash.MatchString(s.AccessorHMAC) || !config.ValidVaultSigningPath(s.Mount, s.Role) {
		return errors.New("check the reference, original accessor HMAC, mount and role")
	}
	if s.Refusal {
		if s.Serial != "" {
			return errors.New("choose either a signed serial or a refusal")
		}
	} else if serial, err := vaultSerial(s.Serial); err != nil || s.Serial != serial || len(serial) > 60 {
		return errors.New("use the original lowercase serial in colon-separated bytes")
	}
	dir, err := os.Lstat(s.Directory)
	if err != nil || !filepath.IsAbs(s.Directory) || filepath.Clean(s.Directory) != s.Directory || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
		return errors.New("choose an absolute administrator-controlled directory with no group or public write access")
	}
	if path == "" || filepath.Clean(path) != path || !filepath.IsLocal(filepath.Base(path)) {
		return errSnapshot
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() <= 0 || info.Size() > 1<<30 {
		return errSnapshot
	}
	file, err := os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return errSnapshot
	}
	defer func() { _ = file.Close() }()
	unchanged := func() bool {
		now, e := file.Stat()
		return e == nil && os.SameFile(info, now) && now.Size() == info.Size() && now.ModTime().Equal(info.ModTime()) && now.Mode() == info.Mode()
	}
	if !unchanged() {
		return errSnapshot
	}
	data, err := s.extract(io.LimitReader(file, info.Size()+1))
	defer secret.Wipe(data)
	if err != nil {
		return err
	}
	if !unchanged() {
		return errSnapshot
	}
	// Link only a complete, flushed file. A new attempt cannot replace
	// evidence that an operator has already inspected or authorized.
	tmp, err := os.CreateTemp(s.Directory, ".receipt-*")
	if err != nil {
		return errors.New("cannot create a private receipt in this directory")
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); e != nil || err != nil {
		return errors.New("cannot save a complete receipt")
	}
	if err := os.Link(tmp.Name(), filepath.Join(s.Directory, s.Reference+".jsonl")); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("receipt already exists, compare the original evidence before proceeding")
		}
		return errors.New("cannot publish the receipt in this directory")
	}
	return nil
}

func (s AuditSnapshot) extract(source io.Reader) ([]byte, error) {
	var rows [2]auditLine
	n := 0
	reader := bufio.NewReaderSize(source, 1<<20)
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, io.EOF) && len(line) == 0 {
			break
		}
		if err != nil {
			secret.Wipe(line)
			return nil, errSnapshot
		}
		var header struct {
			Request struct {
				Headers map[string][]string `json:"headers"`
			} `json:"request"`
		}
		if !auditJSON(line, &header) {
			secret.Wipe(line)
			return nil, errSnapshot
		}
		values := header.Request.Headers["x-correlation-id"]
		if slices.Contains(values, s.Reference) {
			if len(values) != 1 || n >= len(rows) || json.Unmarshal(line, &rows[n]) != nil {
				secret.Wipe(line)
				return nil, errSnapshot
			}
			if s.Refusal && rows[n].Type == "response" && !onlyError(line) {
				secret.Wipe(line)
				return nil, errSnapshot
			}
			n++
		}
		secret.Wipe(line)
	}
	if n != 2 {
		return nil, errSnapshot
	}
	var body bytes.Buffer
	if s.Refusal {
		body.WriteString(refusalMarker + "\n")
	} else {
		body.WriteString(s.Serial + "\n")
	}
	encoder := json.NewEncoder(&body)
	for i := range rows {
		rows[i].Request.Headers = map[string][]string{"x-correlation-id": {s.Reference}}
		if encoder.Encode(rows[i]) != nil {
			return nil, errSnapshot
		}
	}
	if body.Len() > 128<<10 {
		return nil, errSnapshot
	}
	if _, err := parseAuditPair(body.Bytes(), s.Mount, s.Role, s.Reference, s.AccessorHMAC); err != nil {
		secret.Wipe(body.Bytes())
		return nil, errors.New("the request and response must match the selected Vault caller, signing route and reference")
	}
	return body.Bytes(), nil
}
