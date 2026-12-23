// SPDX-License-Identifier: BUSL-1.1

// Package keybackup makes a host-only portable copy of the file-backed
// deployment encryption key. It does not open a database or a signer.
package keybackup

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/fsatomic"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

const (
	kitType     = "trstctl-deployment-kek-v1+jwe"
	keySize     = 32
	iterations  = 220_000 // PBKDF2-HMAC-SHA512 for this version of the kit.
	maxKitBytes = 4096
)

// Create reads only an existing key. All kit fields, including its purpose,
// algorithms and work factor, are authenticated by compact JWE (RFC 7516).
func Create(source, kit string, passphrase []byte) error {
	if len(passphrase) < 16 || len(passphrase) > 1024 {
		return errors.New("use a backup passphrase of 16 to 1024 bytes")
	}
	key, err := secretfile.LoadProtectedExact(source, keySize)
	if err != nil {
		return fmt.Errorf("read the existing deployment key: %w", err)
	}
	defer key.Destroy()
	headers := jwe.NewHeaders()
	if err := headers.Set(jwe.TypeKey, kitType); err != nil {
		return err
	}
	return key.Use(func(material []byte) error {
		wrapped, err := jwe.Encrypt(material, jwe.WithKey(jwa.PBES2_HS512_A256KW(), passphrase),
			jwe.WithContentEncryption(jwa.A256GCM()), jwe.WithPBES2Count(iterations), jwe.WithProtectedHeaders(headers))
		if err != nil {
			return errors.New("could not encrypt the deployment key")
		}
		return publishNew(kit, wrapped)
	})
}

// Verify authenticates the kit and compares it with the configured host key.
func Verify(source, kit string, passphrase []byte) (string, error) {
	key, err := secretfile.LoadProtectedExact(source, keySize)
	if err != nil {
		return "", fmt.Errorf("read the existing deployment key: %w", err)
	}
	defer key.Destroy()
	raw, err := secretfile.LoadBounded(kit, maxKitBytes)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(raw)
	err = openKit(raw, passphrase, func(material []byte) error {
		return key.Use(func(original []byte) error {
			if !crypto.ConstantTimeEqual(original, material) {
				return errors.New("backup belongs to a different deployment key")
			}
			return nil
		})
	})
	if err != nil {
		return "", err
	}
	return crypto.SHA256Hex(raw), nil
}

// Read returns the bytes of a kit after the check that Verify makes before it asks for the
// passphrase. The kit is encrypted, so reading it needs no passphrase. The caller wipes it.
func Read(kit string) ([]byte, error) {
	raw, err := secretfile.LoadBounded(kit, maxKitBytes)
	if err != nil {
		return nil, err
	}
	if err := validateKit(raw); err != nil {
		secret.Wipe(raw)
		return nil, err
	}
	return raw, nil
}

// Restore writes the decrypted key only to a new owner-only destination.
func Restore(kit, destination string, passphrase []byte) error {
	raw, err := secretfile.LoadBounded(kit, maxKitBytes)
	if err != nil {
		return err
	}
	defer secret.Wipe(raw)
	return openKit(raw, passphrase, func(material []byte) error { return publishNew(destination, material) })
}

func validateKit(raw []byte) error {
	// Compact JWE carries every header in one authenticated segment. Check the
	// fixed profile before deriving any keys or permitting decompression.
	if len(raw) == 0 || len(raw) > maxKitBytes || bytes.Count(raw, []byte(".")) != 4 || raw[0] == '{' || bytes.ContainsAny(raw, " \t\r\n") {
		return errors.New("invalid compact key backup")
	}
	message, err := jwe.Parse(raw)
	if err != nil {
		return errors.New("invalid key backup")
	}
	headers := message.ProtectedHeaders()
	if headers == nil {
		return errors.New("missing protected key backup header")
	}
	kind, _ := headers.Type()
	alg, _ := headers.Algorithm()
	enc, _ := headers.ContentEncryption()
	if kind != kitType || alg != jwa.PBES2_HS512_A256KW() || enc != jwa.A256GCM() || len(headers.Keys()) != 5 ||
		len(message.CipherText()) != keySize || len(message.InitializationVector()) != 12 || len(message.Tag()) != 16 {
		return errors.New("unsupported deployment key backup profile")
	}
	if _, compressed := headers.Compression(); compressed {
		return errors.New("compressed key backups are unsupported")
	}
	return nil
}

func openKit(raw, passphrase []byte, use func([]byte) error) error {
	if err := validateKit(raw); err != nil {
		return err
	}
	material, err := jwe.Decrypt(raw, jwe.WithKey(jwa.PBES2_HS512_A256KW(), passphrase),
		jwe.WithMinPBES2Count(iterations), jwe.WithMaxPBES2Count(iterations))
	if err != nil {
		return errors.New("could not authenticate key backup with this passphrase")
	}
	defer secret.Wipe(material)
	if len(material) != keySize {
		return errors.New("key backup contained an unexpected key size")
	}
	held, err := secret.NewProtected(keySize)
	if err != nil {
		return err
	}
	defer held.Destroy()
	return held.Use(func(buf []byte) error {
		copy(buf, material)
		secret.Wipe(material)
		return use(buf)
	})
}

// Publish only a finished file. A concurrent or retried operation cannot
// truncate a prior kit or an installed deployment key.
func publishNew(destination string, content []byte) (result error) {
	parent := filepath.Dir(destination)
	dir, err := os.MkdirTemp(parent, ".trstctl-key-backup-")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			result = errors.Join(result, fmt.Errorf("clean private backup staging directory: %w", err))
		}
	}()
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		return err
	}
	staged := filepath.Join(dir, "material")
	if err := secretfile.Create(staged, content); err != nil {
		return err
	}
	file, err := os.OpenFile(staged, os.O_RDWR, 0) // #nosec G304 -- fixed filename in the command's newly created private directory (CWE-22)
	if err != nil {
		return err
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Link(staged, destination); err != nil {
		return fmt.Errorf("publish new file %s: %w", destination, err)
	}
	return fsatomic.SyncDirectory(parent)
}
