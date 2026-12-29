// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secrettext"
)

// The two categories of a certificate import that the vendor documents.
const (
	categoryCertificate = "certificate"
	categoryKeypair     = "keypair"
)

// importTarget is where an import lands: the object name, and the virtual system
// it belongs to (empty for a shared object).
type importTarget struct {
	Name string
	Vsys string
	// Template and TemplateVsys name where on a Panorama the object lands.
	Template     string
	TemplateVsys string
}

// importCertificate sends certPEM (the leaf first, then its issuers in order) as
// one file, with keyPEM behind it when the key comes along. The order is checked
// before anything is sent, because a firewall that gets a chain out of order
// breaks the sessions it inspects rather than refusing the file.
func (c *Connector) importCertificate(ctx context.Context, sb connector.Sandbox, to importTarget, certPEM, keyPEM []byte) error {
	file, err := orderedChain(certPEM, time.Now())
	if err != nil {
		return err
	}
	defer func() { secret.Wipe(file) }()
	category := categoryCertificate
	var passphrase []byte
	if len(keyPEM) > 0 {
		category = categoryKeypair
		if err := crypto.PrivateKeyMatchesCertificate(keyPEM, file); err != nil {
			return err
		}
		if passphrase, err = crypto.NewTransferPassphrase(); err != nil {
			return err
		}
		defer secret.Wipe(passphrase)
		protected, err := crypto.EncryptPrivateKeyPEM(keyPEM, passphrase)
		if err != nil {
			return err
		}
		file = append(file, protected...)
	}
	return c.importFile(ctx, sb, category, to, file, passphrase)
}

// checkMaterial is what importCertificate asks of the material, without
// sending anything.
func checkMaterial(certPEM, keyPEM []byte) error {
	file, err := orderedChain(certPEM, time.Now())
	defer secret.Wipe(file)
	if err != nil || len(keyPEM) == 0 {
		return err
	}
	return crypto.PrivateKeyMatchesCertificate(keyPEM, file)
}

// orderedChain returns the certificates of certPEM as PEM blocks, leaf first,
// and refuses one that is not signed by the certificate after it.
func orderedChain(certPEM []byte, now time.Time) ([]byte, error) {
	var ders [][]byte
	var out []byte
	for rest := certPEM; len(bytes.TrimSpace(rest)) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != pemCertificate {
			return nil, errors.New("the certificate file holds something other than certificates")
		}
		ders = append(ders, block.Bytes)
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: block.Bytes})...)
	}
	if err := crypto.VerifyCertificateChainLinks(ders, now); err != nil {
		return nil, fmt.Errorf("the certificate chain must hold the certificate first and then each issuer in order: %w", err)
	}
	return out, nil
}

// importFile posts one certificate import as a multipart form. Every parameter
// is a form field, so the passphrase is in no address and no log of one.
func (c *Connector) importFile(ctx context.Context, sb connector.Sandbox, category string, to importTarget, file, passphrase []byte) error {
	body := new(bytes.Buffer)
	defer func() { secret.Wipe(body.Bytes()) }()
	form := multipart.NewWriter(body)
	fields := [][2]string{
		{"type", "import"}, {"category", category}, {"certificate-name", to.Name}, {"format", "pem"},
	}
	for _, field := range [][2]string{{"vsys", to.Vsys}, {"target-tpl", to.Template}, {"target-tpl-vsys", to.TemplateVsys}} {
		if field[1] != "" {
			fields = append(fields, field)
		}
	}
	for _, field := range fields {
		if err := form.WriteField(field[0], field[1]); err != nil {
			return err
		}
	}
	// All variable-length metadata is now in the buffer. Reserve the rest
	// before writing either secret, so growth cannot abandon a copy.
	space, err := importBodySpace(body.Len(), len(file), len(passphrase))
	if err != nil {
		return err
	}
	body.Grow(space)
	if len(passphrase) > 0 {
		if err := writePart(form.CreateFormField, "passphrase", passphrase); err != nil {
			return err
		}
	}
	// The certificate name is held to the object alphabet by its callers, and
	// the multipart writer escapes it.
	if err := writePart(func(field string) (io.Writer, error) {
		return form.CreateFormFile(field, "certificate.pem")
	}, "file", file); err != nil {
		return err
	}
	if err := form.Close(); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/", bytes.NewReader(body.Bytes()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", form.FormDataContentType())
	// PAN-OS API key. Never logged, never placed in an error.
	req.Header.Set("X-PAN-KEY", secrettext.String(c.apiKey))
	reply, err := c.send(sb, req, 1<<20)
	secret.Wipe(reply)
	return err
}

func importBodySpace(written, file, passphrase int) (int, error) {
	// Two fixed part headers, the filename and three boundary lines.
	const framing = 4 << 10
	if file > math.MaxInt-framing-passphrase || written > math.MaxInt-framing-passphrase-file {
		return 0, bytes.ErrTooLarge
	}
	return file + passphrase + framing, nil
}

func writePart(create func(string) (io.Writer, error), name string, value []byte) error {
	part, err := create(name)
	if err != nil {
		return err
	}
	_, err = part.Write(value)
	return err
}
