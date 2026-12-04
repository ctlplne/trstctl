// SPDX-License-Identifier: BUSL-1.1

package crypto

// Panic-safe CMS/PKCS#7 parsing, kept inside the AN-3 boundary.
//
// trstctl decodes CMS/PKCS#7 on UNTRUSTED input at three boundaries — the SCEP
// pkiMessage (ParseSCEPRequest), the SCEP CertRep (ParseSCEPResponse), and the
// AWS/Azure cloud instance-identity document (VerifyCMSSignature) — all of which
// route through github.com/smallstep/pkcs7. That library's BER decoder
// (ber.go readObject) indexes out of range on some malformed long-form length
// encodings: a 2-byte input 0x30 0x84 (SEQUENCE, long-form length claiming 4
// length octets, none present) panics with "index out of range [2] with length 2"
// (FUZZ-001). Because the panic is in a dependency we cannot fix in place, we
// guard the trstctl entry points: every untrusted pkcs7.Parse goes through
// safeParsePKCS7, which recovers any panic and converts it into a bounded error.
//
// This is the same fail-closed contract gcmOpen already gives for AEAD.Open's
// wrong-nonce panic (envelope.go): malformed or hostile input returns a clean
// error instead of crashing the process. The parser must not panic on any input.

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/smallstep/pkcs7"
)

// errPKCS7Panic is returned (wrapped) when the underlying CMS decoder panics on
// malformed untrusted input. It is a distinct sentinel so callers/tests can
// assert that the boundary caught a decoder panic rather than a normal parse
// error, and so the failure mode is greppable.
var errPKCS7Panic = errors.New("crypto: CMS/PKCS7 decoder panicked on malformed input")

// safeParsePKCS7 parses CMS/PKCS#7 DER, recovering any panic from the underlying
// BER decoder (smallstep/pkcs7) and returning it as an error. It is the ONLY way
// untrusted bytes should reach pkcs7.Parse inside this boundary: a malformed or
// hostile message must fail closed with an error, never panic the goroutine /
// process (FUZZ-001). It adds no behavior for well-formed input — on success it
// returns exactly what pkcs7.Parse returns.
func safeParsePKCS7(der []byte) (p7 *pkcs7.PKCS7, err error) {
	defer func() {
		if r := recover(); r != nil {
			// N0143: the error carries the sentinel only. The panic value and
			// stack can name library internals and travel to API problem
			// details and audit events, so neither is put in the error.
			// The stack goes to the server log only, so a parser crash stays
			// diagnosable (FUZZ-011).
			slog.Error("crypto: PKCS#7 parser panic", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			p7 = nil
			err = errPKCS7Panic
		}
	}()
	return pkcs7.Parse(der)
}

// cmsVerifyNow is the time a CMS signer chain is verified at (M0037); tests
// replace it.
var cmsVerifyNow = time.Now

// safeVerifyWithChain verifies p7 against pool at the current time, never at
// the signer-chosen signingTime (M0037), converting a panic in the CMS
// verifier into the same sentinel (N0143).
func safeVerifyWithChain(p7 *pkcs7.PKCS7, pool *x509.CertPool) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errPKCS7Panic
		}
	}()
	return p7.VerifyWithChainAtTime(pool, cmsVerifyNow())
}

// safeVerifyPKCS7 runs p7.Verify and converts a decoder panic into the
// sentinel, so a hostile CMS cannot panic a worker (C0149, C0478).
func safeVerifyPKCS7(p7 *pkcs7.PKCS7) (err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("crypto: PKCS#7 verify panic", "panic", fmt.Sprint(r))
			err = errPKCS7Panic
		}
	}()
	return p7.Verify()
}

// safeDecryptPKCS7 runs env.Decrypt and converts a panic into the sentinel
// (C0149, C0478).
func safeDecryptPKCS7(env *pkcs7.PKCS7, cert *x509.Certificate, key crypto.PrivateKey) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("crypto: PKCS#7 decrypt panic", "panic", fmt.Sprint(r))
			out, err = nil, errPKCS7Panic
		}
	}()
	return env.Decrypt(cert, key)
}

// safeEncryptPKCS7 runs the library encrypt (reply to a requester certificate
// chosen by the peer) and converts a panic into the sentinel (C0149).
func safeEncryptPKCS7(content []byte, recipients []*x509.Certificate) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("crypto: PKCS#7 encrypt panic", "panic", fmt.Sprint(r))
			out, err = nil, errPKCS7Panic
		}
	}()
	return pkcs7.Encrypt(content, recipients)
}
