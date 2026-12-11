// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pqc"
)

// certificates new-request makes a post-quantum subject key and its
// certificate request on this machine. The private key never leaves it: the
// control plane receives only the request, whose signature proves the
// requester holds the key. It exists because stock tools cannot yet create an
// RFC 10073 composite ML-DSA request.

func certificateNewRequestUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli certificates new-request --key-out <file> --csr-out <file> [--key-algorithm <name>]")
	_, _ = fmt.Fprintln(w, "         [--common-name <name>] [--dns <name>]... [--ip <address>]... [--uri <uri>]... [--email <address>]...")
	_, _ = fmt.Fprintln(w, "\nCreates a post-quantum key and a certificate request (PKCS#10) for it on this machine. The private key is")
	_, _ = fmt.Fprintln(w, "written to --key-out (PKCS#8 PEM, mode 0600) and is never sent anywhere; send only --csr-out to the control")
	_, _ = fmt.Fprintln(w, "plane. Neither file is overwritten if it exists.")
	_, _ = fmt.Fprintln(w, "\n--key-algorithm is 'hybrid' (the default), a composite ML-DSA name, or a pure ML-DSA name:")
	_, _ = fmt.Fprintf(w, "  hybrid  = %s (RFC 10073: an ML-DSA key joined to an ECDSA key; valid only if both verify)\n", pqc.DefaultHybrid)
	for _, algorithm := range crypto.CompositeAlgorithms() {
		_, _ = fmt.Fprintf(w, "  %s\n", algorithm)
	}
	_, _ = fmt.Fprintln(w, "  ML-DSA-44, ML-DSA-65, ML-DSA-87 (RFC 9881)")
	_, _ = fmt.Fprintln(w, "\nA composite certificate needs software that understands composite keys; TLS servers and browsers do not yet.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli certificates new-request --dns signer.example.com --key-out key.pem --csr-out request.pem")
}

type repeatedFlag []string

func (r *repeatedFlag) String() string { return strings.Join(*r, ",") }
func (r *repeatedFlag) Set(value string) error {
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			*r = append(*r, item)
		}
	}
	return nil
}

func runCertificateNewRequest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("certificates new-request", flag.ContinueOnError)
	fs.SetOutput(stderr)
	algorithmName := fs.String("key-algorithm", "hybrid", "hybrid, a composite ML-DSA name, or ML-DSA-44/65/87")
	commonName := fs.String("common-name", "", "subject common name")
	keyOut := fs.String("key-out", "", "file to write the private key to (PKCS#8 PEM, mode 0600)")
	csrOut := fs.String("csr-out", "", "file to write the certificate request to (PEM)")
	var dnsNames, ips, uris, emails repeatedFlag
	fs.Var(&dnsNames, "dns", "DNS name (repeatable)")
	fs.Var(&ips, "ip", "IP address (repeatable)")
	fs.Var(&uris, "uri", "URI (repeatable)")
	fs.Var(&emails, "email", "mail address (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keyOut == "" || *csrOut == "" {
		_, _ = fmt.Fprintln(stderr, "error: --key-out and --csr-out are required")
		return 2
	}
	algorithm := crypto.Algorithm(strings.TrimSpace(*algorithmName))
	if strings.EqualFold(string(algorithm), "hybrid") {
		algorithm = pqc.DefaultHybrid
	}
	addresses := make([]net.IP, 0, len(ips))
	for _, text := range ips {
		ip := net.ParseIP(text)
		if ip == nil {
			_, _ = fmt.Fprintf(stderr, "error: %q is not an IP address\n", text)
			return 2
		}
		addresses = append(addresses, ip)
	}
	key, err := pqc.GenerateHostMLDSASubjectKey(crypto.CertificateRequestTemplate{
		CommonName: strings.TrimSpace(*commonName), DNSNames: dnsNames, IPAddresses: addresses, URIs: uris, EmailAddresses: emails,
	}, algorithm)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer key.Destroy()
	privatePEM, err := key.PrivateKeyPEM()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer secret.Wipe(privatePEM)
	if err := writeNewFile(*keyOut, privatePEM, 0o600); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: write the private key: %v\n", err)
		return 1
	}
	request := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: key.CSRDER})
	if err := writeNewFile(*csrOut, request, 0o644); err != nil {
		// The key is useless without its request: do not leave it behind.
		_ = os.Remove(*keyOut)
		_, _ = fmt.Fprintf(stderr, "error: write the request: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "created a %s key in %s and its request in %s\n", algorithm, *keyOut, *csrOut)
	_, _ = fmt.Fprintln(stdout, "the private key stays on this machine; submit only the request")
	return 0
}

// writeNewFile creates path with the given mode and refuses to replace a file.
func writeNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 -- operator-selected output path, created exclusively and never followed to an existing file (CWE-22)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; it was not overwritten", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}
