// SPDX-License-Identifier: BUSL-1.1

// Package fileaccess decides who may read and write a file that the agent puts
// in place of another one, so that a renewal never takes a file away from the
// service that reads it.
package fileaccess

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

const (
	// PublicMode and SecretMode are what a file that did not exist gets.
	PublicMode os.FileMode = 0o644
	SecretMode os.FileMode = 0o600

	// secretNever are the permissions a file with a private key never has: no
	// access for others and no group write.
	secretNever os.FileMode = 0o027
)

// ErrOwner marks a file that the running account may not hand back to the owner
// or group of the file it replaces.
var ErrOwner = errors.New("fileaccess: the new file cannot keep the owner of the old one")

// Public reports whether data holds only PEM certificates, revocation lists or
// public keys. Anything else, including a binary key store, is treated as if it
// held a private key.
func Public(data []byte) bool {
	rest, blocks := data, 0
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			return blocks > 0 && len(bytes.TrimSpace(rest)) == 0
		}
		switch block.Type {
		case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CRL", "PUBLIC KEY":
		default:
			return false
		}
		rest, blocks = next, blocks+1
	}
}

// Access is what a replacement file gets. The zero value is not usable; make
// one with For.
type Access struct {
	path     string
	mode     os.FileMode
	owner    owner
	narrowed os.FileMode
}

// For decides the access of the new content of path. priorInfo describes the
// file that is there now, or is nil when there is none; prior is that file
// opened for reading, or nil when it cannot be opened. secret says that the new
// content holds a private key or anything else that is not for everybody.
func For(path string, prior *os.File, priorInfo os.FileInfo, secret bool) (Access, error) {
	access := Access{path: path, mode: PublicMode}
	if secret {
		access.mode = SecretMode
	}
	if priorInfo == nil {
		return access, nil
	}
	access.mode = priorInfo.Mode().Perm()
	if secret {
		access.narrowed = access.mode & secretNever
		access.mode &^= secretNever
	}
	var err error
	access.owner, err = ownerOf(prior, priorInfo)
	if err != nil {
		return Access{}, fmt.Errorf("fileaccess: read who may use %q: %w", path, err)
	}
	return access, nil
}

// Narrowed says what the replacement takes away from the old file, or "".
func (a Access) Narrowed() string {
	if a.narrowed == 0 {
		return ""
	}
	return fmt.Sprintf("%q holds a private key, so the new file has mode %04o instead of %04o: nobody but its owner and group may read it, and only its owner may write it",
		a.path, a.mode, a.mode|a.narrowed)
}

// Mode is the permission the new file gets.
func (a Access) Mode() os.FileMode { return a.mode }
