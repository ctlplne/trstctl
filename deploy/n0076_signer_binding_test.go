// SPDX-License-Identifier: BUSL-1.1

package deploy

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// n0076PE builds a minimal PE32+ image with one raw section. A signed image gets
// a certificate table appended, its directory entry set and its checksum changed,
// which is all a real signer does to the image.
func n0076PE(section byte, signed bool) []byte {
	img := make([]byte, 0x400)
	img[0], img[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(img[0x3c:], 0x40)
	copy(img[0x40:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(img[0x46:], 1)    // NumberOfSections
	binary.LittleEndian.PutUint16(img[0x54:], 0xf0) // SizeOfOptionalHeader
	opt := 0x58
	binary.LittleEndian.PutUint16(img[opt:], 0x20b)
	binary.LittleEndian.PutUint32(img[opt+60:], 0x200)   // SizeOfHeaders
	binary.LittleEndian.PutUint32(img[opt+108:], 16)     // NumberOfRvaAndSizes
	table := opt + 0xf0                                  // section table
	binary.LittleEndian.PutUint32(img[table+16:], 0x200) // SizeOfRawData
	binary.LittleEndian.PutUint32(img[table+20:], 0x200) // PointerToRawData
	for i := 0x200; i < 0x400; i++ {
		img[i] = section
	}
	if signed {
		binary.LittleEndian.PutUint32(img[opt+64:], 0xdeadbeef) // CheckSum
		binary.LittleEndian.PutUint32(img[opt+112+8*4:], 0x400) // certificate table offset
		binary.LittleEndian.PutUint32(img[opt+112+8*4+4:], 64)  // and size
		img = append(img, make([]byte, 64)...)
		for i := 0x400; i < len(img); i++ {
			img[i] = 0x5a
		}
	}
	return img
}

// n0076Fixture is a fake signing environment: stub curl/jq/osslsigncode on PATH, a
// real openssl-made signer certificate, and a pin file naming it.
type n0076Fixture struct {
	dir, artifact, signed, pinFile string
	thumbprint, subject            string
}

func n0076Setup(t *testing.T) *n0076Fixture {
	t.Helper()
	for _, tool := range []string{"bash", "python3", "openssl", "awk", "sed"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is required")
		}
	}
	dir := t.TempDir()
	f := &n0076Fixture{dir: dir, artifact: filepath.Join(dir, "agent.exe"), signed: filepath.Join(dir, "signed.exe"), pinFile: filepath.Join(dir, "pin.env")}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, data []byte, mode os.FileMode) {
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin, "jq"), []byte("#!/usr/bin/env bash\nif [[ \"$1\" == -rn ]]; then echo audience; else cat >/dev/null; echo token; fi\n"), 0o700)
	write(filepath.Join(bin, "curl"), []byte("#!/usr/bin/env bash\nout=\"\"\nwhile (($#)); do [[ \"$1\" == -o ]] && out=\"$2\"; shift; done\nif [[ -n \"$out\" ]]; then cp \"$FAKE_SIGNED\" \"$out\"; else echo '{\"value\":\"token\"}'; fi\n"), 0o700)
	// The fake verifier prints the block osslsigncode prints; FAKE_VERIFY picks the outcome.
	write(filepath.Join(bin, "osslsigncode"), []byte(`#!/usr/bin/env bash
case "$1" in
verify)
	[[ "${FAKE_VERIFY:-ok}" == unsigned ]] && { echo "Signature verification: failed" ; exit 1; }
	echo "Message digest algorithm  : SHA256"
	echo "Current message digest    : AABB"
	echo "Calculated message digest : AABB"
	echo "Signature verification: ok"
	echo "Number of signers: 1"
	echo "	Signer #0:"
	echo "		Subject: ${FAKE_SIGNER_SUBJECT}"
	echo "		Serial : ${FAKE_SIGNER_SERIAL}"
	;;
extract-signature)
	while (($#)); do [[ "$1" == -out ]] && cp "$FAKE_SIG_DER" "$2"; shift; done
	;;
esac
`), 0o700)

	key, cert, der := filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem"), filepath.Join(dir, "sig.der")
	f.subject = "/CN=trstctl-test-signer"
	run := func(args ...string) string {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput() // #nosec G204 -- fixed test tooling with temp paths (CWE-78)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-out", cert, "-subj", f.subject, "-days", "2")
	run("openssl", "crl2pkcs7", "-nocrl", "-certfile", cert, "-outform", "DER", "-out", der)
	fp := run("openssl", "x509", "-in", cert, "-noout", "-fingerprint", "-sha256")
	f.thumbprint = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fp[strings.Index(fp, "=")+1:]), ":", ""))
	write(f.pinFile, []byte("SIGNER_SUBJECT="+f.subject+"\nSIGNER_SHA256="+f.thumbprint+"\nCA_FILE="+cert+"\n"), 0o600)
	write(f.artifact, n0076PE(0x11, false), 0o600)
	write(f.signed, n0076PE(0x11, true), 0o600)
	return f
}

// run executes the signer script for the fixture. override replaces environment entries.
func (f *n0076Fixture) run(t *testing.T, override map[string]string) (string, error) {
	t.Helper()
	serial := strings.TrimSpace(func() string {
		out, err := exec.Command("openssl", "x509", "-in", filepath.Join(f.dir, "c.pem"), "-noout", "-serial").CombinedOutput() // #nosec G204 -- fixed tool, temp path (CWE-78)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(strings.TrimSpace(string(out)), "serial=")
	}())
	env := map[string]string{ // #nosec G101 -- placeholder values for stub tools, no credential (CWE-798)
		"PATH":                           filepath.Join(f.dir, "bin") + string(os.PathListSeparator) + os.Getenv("PATH"),
		"WINDOWS_CODESIGN_URL":           "https://signer.example.invalid/sign",
		"ACTIONS_ID_TOKEN_REQUEST_URL":   "https://token.example.invalid/?x=1",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "unused",
		"WINDOWS_CODESIGN_PIN_FILE":      f.pinFile,
		"FAKE_SIGNED":                    f.signed,
		"FAKE_SIG_DER":                   filepath.Join(f.dir, "sig.der"),
		"FAKE_SIGNER_SUBJECT":            f.subject,
		"FAKE_SIGNER_SERIAL":             serial,
	}
	for k, v := range override {
		env[k] = v
	}
	cmd := exec.Command("bash", filepath.Join("..", "scripts", "ci", "sign-windows-artifact-oidc.sh"), f.artifact) // #nosec G204 -- fixed repo script and a temp artifact (CWE-78)
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (f *n0076Fixture) artifactIs(t *testing.T, want []byte) bool {
	t.Helper()
	got, err := os.ReadFile(f.artifact)
	if err != nil {
		t.Fatal(err)
	}
	return string(got) == string(want)
}

// N0076: a response that carries the built payload and a valid signature from the
// pinned signer replaces the artifact.
func TestN0076SignerScriptAcceptsTheBuiltPayloadSignedByThePinnedSigner(t *testing.T) {
	f := n0076Setup(t)
	if out, err := f.run(t, nil); err != nil || !f.artifactIs(t, n0076PE(0x11, true)) {
		t.Fatalf("valid signed response refused: %v\n%s", err, out)
	}
}

// N0076: the response must carry the payload that was built; the signer cannot swap it.
func TestN0076SignerScriptRefusesAWrongPayloadDigest(t *testing.T) {
	f := n0076Setup(t)
	if err := os.WriteFile(f.signed, n0076PE(0x22, true), 0o600); err != nil { // other section content, validly "signed"
		t.Fatal(err)
	}
	out, err := f.run(t, nil)
	if err == nil || !strings.Contains(out, "does not carry the payload that was built") || !f.artifactIs(t, n0076PE(0x11, false)) {
		t.Fatalf("a different payload was accepted: err=%v out=%s", err, out)
	}
}

// N0076: a response with no signature at all is refused even though its payload matches.
func TestN0076SignerScriptRefusesAnUnsignedResponse(t *testing.T) {
	f := n0076Setup(t)
	out, err := f.run(t, map[string]string{"FAKE_VERIFY": "unsigned"})
	if err == nil || !strings.Contains(out, "unsigned, or its signature is invalid") || !f.artifactIs(t, n0076PE(0x11, false)) {
		t.Fatalf("an unsigned response was accepted: err=%v out=%s", err, out)
	}
}

// N0076: a valid signature from any other signer is refused: by subject, and by
// certificate when the subject is the pinned one but the certificate is not.
func TestN0076SignerScriptRefusesAValidSignatureFromAnUnexpectedSigner(t *testing.T) {
	f := n0076Setup(t)
	out, err := f.run(t, map[string]string{"FAKE_SIGNER_SUBJECT": "/CN=someone-else"})
	if err == nil || !strings.Contains(out, "unexpected signer") || !f.artifactIs(t, n0076PE(0x11, false)) {
		t.Fatalf("an unexpected signer subject was accepted: err=%v out=%s", err, out)
	}
	out, err = f.run(t, map[string]string{"FAKE_SIGNER_SERIAL": "0DEADBEEF"})
	if err == nil || !strings.Contains(out, "signer certificate is not the pinned one") || !f.artifactIs(t, n0076PE(0x11, false)) {
		t.Fatalf("a signer with the pinned subject but another certificate was accepted: err=%v out=%s", err, out)
	}
	// The pinned thumbprint must be a certificate in the signature, not just text.
	if err := os.WriteFile(f.pinFile, []byte("SIGNER_SUBJECT="+f.subject+"\nSIGNER_SHA256="+strings.Repeat("0", 64)+"\nCA_FILE="+filepath.Join(f.dir, "c.pem")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = f.run(t, nil)
	if err == nil || !strings.Contains(out, "signer certificate is not the pinned one") {
		t.Fatalf("a wrong pinned thumbprint was accepted: err=%v out=%s", err, out)
	}
}

// N0076: with no signer pinned, a release is not held up: the payload binding
// and a valid signature are still required, and the script says the signer's
// identity was not checked.
func TestN0076SignerScriptAcceptsAValidSignatureWhenNoSignerIsPinned(t *testing.T) {
	f := n0076Setup(t)
	if err := os.WriteFile(f.pinFile, []byte("SIGNER_SUBJECT=\nSIGNER_SHA256=\nCA_FILE=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := f.run(t, nil)
	if err != nil || !strings.Contains(out, "no signer is pinned") {
		t.Fatalf("a valid signature with no pinned signer: err=%v out=%s", err, out)
	}
}

// N0076: a pin that is only partly filled in is a mistake, not a choice.
func TestN0076SignerScriptRefusesAPartlyFilledPin(t *testing.T) {
	f := n0076Setup(t)
	if err := os.WriteFile(f.pinFile, []byte("SIGNER_SUBJECT="+f.subject+"\nSIGNER_SHA256=\nCA_FILE=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := f.run(t, nil)
	if err == nil || !strings.Contains(out, "is incomplete") || !f.artifactIs(t, n0076PE(0x11, false)) {
		t.Fatalf("a partly filled pin was accepted: err=%v out=%s", err, out)
	}
}

// N0076: the checked-in pin is what the release uses; shipping it filled in is the
// owner's act, but its shape (fields present) is pinned here.
func TestN0076ShippedPinFileDeclaresTheIdentityFields(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "scripts", "ci", "windows-signer-pin.env"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"SIGNER_SUBJECT=", "SIGNER_SHA256=", "CA_FILE="} {
		if !strings.Contains(string(raw), "\n"+key) {
			t.Errorf("windows-signer-pin.env lacks %s", key)
		}
	}
}
