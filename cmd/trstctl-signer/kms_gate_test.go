// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/license/licensetest"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/testutil/repotree"
)

const gateKeyRef = "arn:aws:kms:us-east-1:111122223333:key/signer-ca"

// buildGateSigner builds the real signer, optionally core-only, trusting the
// test license key and installation ID.
func buildGateSigner(t *testing.T, key *licensetest.SignerLicenseKey, tags string) string {
	t.Helper()
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "trstctl-signer")
	args := []string{"build", "-ldflags", key.LDFlags}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args, "-o", bin, "./cmd/trstctl-signer")
	command := exec.Command("go", args...) // #nosec G204 -- fixed local go tool building this repository's signer (CWE-78)
	command.Dir = repo
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build signer: %v\n%s", err, output)
	}
	return bin
}

// gateKMSHelper is a --kms-wrap-command that wraps by reversing the bytes.
func gateKMSHelper(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kmswrap.py")
	body := `#!/usr/bin/env python3
import sys
op, provider, key_ref = sys.argv[1:4]
data = sys.stdin.buffer.read()
if op == "wrap":
    sys.stdout.buffer.write(b"kmswrap:" + data[::-1])
elif op == "unwrap" and data.startswith(b"kmswrap:"):
    sys.stdout.buffer.write(data[len(b"kmswrap:"):][::-1])
else:
    sys.stderr.write("bad operation")
    sys.exit(4)
`
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil { // #nosec G306 -- fixture script in a test tempdir, executable by design (CWE-276)
		t.Fatal(err)
	}
	return path
}

func gateArgs(extra ...string) []string {
	if runtime.GOOS == "linux" {
		return extra
	}
	return append([]string{"--allow-insecure-dev-nonlinux"}, extra...)
}

func runGate(t *testing.T, bin string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, gateArgs(args...)...).CombinedOutput() // #nosec G204 -- the test's own freshly built signer binary (CWE-78)
	return string(out), err
}

// Key-store custody under a cloud KMS or HSM is Enterprise (BYOK). Without a
// license every mode that would open the key store that way is refused and
// names the feature; --kek alone never needs one; a licensed signer serves
// from the KMS-wrapped store; and a license past its read-only date still
// opens a store that is already wrapped.
func TestKeystoreWrapUnderKMSRequiresBYOKLicense(t *testing.T) {
	repotree.NeedPaidCode(t)
	key := licensetest.NewSignerLicenseKey(t)
	bin := buildGateSigner(t, key, "")
	helper := gateKMSHelper(t)
	dir := t.TempDir()
	now := time.Now().UTC()
	active, expired := filepath.Join(dir, "active.json"), filepath.Join(dir, "expired.json")
	key.Write(t, active, license.TierEnterprise, now.Add(-time.Hour), now.Add(24*time.Hour))
	// Past expiry and the 30-day grace window: read-only state.
	key.Write(t, expired, license.TierEnterprise, now.Add(-120*24*time.Hour), now.Add(-90*24*time.Hour))
	kms := []string{"--kms-provider", "awskms", "--kms-key-ref", gateKeyRef, "--kms-wrap-command", helper, "--kms-timeout", "5s"}
	short, err := os.MkdirTemp("", "gate")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })

	refusals := map[string][]string{
		"serving":                 {"--socket", filepath.Join(short, "s.sock"), "--keystore", filepath.Join(short, "ks1")},
		"rewrap from a local KEK": {"--rewrap-keystore", "--keystore", filepath.Join(short, "ks2"), "--kek", filepath.Join(short, "kek")},
		"import offer identity":   {"--init-import-offer-identity", "--keystore", filepath.Join(short, "ks3")},
		"successor attestation":   {"--pcas-successor-attestation-key", "--keystore", filepath.Join(short, "ks4")},
		"offline signer":          {"--offline-generate-custodian", "alice", "--keystore", filepath.Join(short, "ks5")},
	}
	for name, base := range refusals {
		{
			t.Run(name, func(t *testing.T) {
				args := append(append([]string{}, base...), kms...)
				out, err := runGate(t, bin, args...)
				var exit *exec.ExitError
				if err == nil || !errors.As(err, &exit) || exit.ExitCode() != 1 {
					t.Fatalf("unlicensed KMS custody (%s) = %v, want exit 1\n%s", name, err, out)
				}
				if !strings.Contains(out, "--kms-provider") || !strings.Contains(out, string(license.FeatureBYOK)) {
					t.Fatalf("refusal does not name the feature: %s", out)
				}
			})
		}
	}
	// Each flag alone is gated, not only the full set.
	for _, only := range [][]string{{"--kms-provider", "awskms"}, {"--kms-key-ref", gateKeyRef}, {"--kms-wrap-command", helper}} {
		out, err := runGate(t, bin, append([]string{"--socket", filepath.Join(short, "s.sock"), "--keystore", filepath.Join(short, "ks6")}, only...)...)
		if err == nil || !strings.Contains(out, "require an active license") {
			t.Fatalf("%v alone = %v, want the license refusal\n%s", only, err, out)
		}
	}

	t.Run("a local KEK never needs a license", func(t *testing.T) {
		ctx := context.Background()
		client, stop, err := signing.StartChild(ctx, bin, filepath.Join(short, "kek.sock"),
			gateArgs("--keystore", filepath.Join(short, "ks-kek"), "--kek", filepath.Join(short, "kek-free"))...)
		if err != nil {
			t.Fatalf("local-KEK signer without a license: %v", err)
		}
		_ = client.Close()
		stop()
	})

	t.Run("licensed BYOK serves and an expired license still opens the store", func(t *testing.T) {
		ctx := context.Background()
		keystore := filepath.Join(short, "ks-kms")
		client, stop, err := signing.StartChild(ctx, bin, filepath.Join(short, "a.sock"),
			gateArgs(append([]string{"--keystore", keystore, "--license", active}, kms...)...)...)
		if err != nil {
			t.Fatalf("licensed KMS-backed signer: %v", err)
		}
		signer, err := client.GenerateKeyHandle(ctx, crypto.ECDSAP256, "gate-ca")
		if err != nil {
			t.Fatal(err)
		}
		public := signer.Public()
		_ = client.Close()
		stop()

		client, stop, err = signing.StartChild(ctx, bin, filepath.Join(short, "b.sock"),
			gateArgs(append([]string{"--keystore", keystore, "--license", expired}, kms...)...)...)
		if err != nil {
			t.Fatalf("an expired (read-only) license no longer opens the KMS-wrapped key store: %v", err)
		}
		defer stop()
		defer func() { _ = client.Close() }()
		reopened, err := client.SignerForHandle(ctx, "gate-ca")
		if err != nil || !bytes.Equal(reopened.Public().DER, public.DER) {
			t.Fatalf("gate-ca under the expired license = %v", err)
		}
	})

	t.Run("a lapsed license puts nothing new under KMS", func(t *testing.T) {
		for name, args := range map[string][]string{
			"an empty key store": {"--init-import-offer-identity", "--keystore", filepath.Join(short, "ks-new")},
			"a rewrap onto KMS":  {"--rewrap-keystore", "--keystore", filepath.Join(short, "ks-rw"), "--kek", filepath.Join(short, "kek-rw")},
		} {
			out, err := runGate(t, bin, append(append(args, "--license", expired), kms...)...)
			if err == nil || !strings.Contains(out, "license has lapsed") {
				t.Fatalf("%s under a lapsed license = %v, want the refusal\n%s", name, err, out)
			}
		}
	})

	t.Run("one-shots succeed with the license", func(t *testing.T) {
		keystore := filepath.Join(short, "ks-oneshot")
		if err := os.Mkdir(keystore, 0o700); err != nil {
			t.Fatal(err)
		}
		out, err := runGate(t, bin, append([]string{"--init-import-offer-identity", "--keystore", keystore, "--license", active}, kms...)...)
		if err != nil {
			t.Fatalf("licensed import offer identity: %v\n%s", err, out)
		}
	})

	t.Run("moving a key store out of KMS custody needs no license", func(t *testing.T) {
		keystore := filepath.Join(short, "ks-out")
		if err := os.Mkdir(keystore, 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := runGate(t, bin, append([]string{"--init-import-offer-identity", "--keystore", keystore, "--license", active}, kms...)...); err != nil {
			t.Fatalf("seed the KMS-wrapped store: %v\n%s", err, out)
		}
		// Not the one exempt shape: --kek present, or no destination KEK.
		for name, args := range map[string][]string{
			"with --kek":              {"--rewrap-keystore", "--keystore", keystore, "--kek", filepath.Join(short, "src-kek"), "--rewrap-to-kek", filepath.Join(short, "dst-kek")},
			"without --rewrap-to-kek": {"--rewrap-keystore", "--keystore", keystore},
		} {
			out, err := runGate(t, bin, append(args, kms...)...)
			if err == nil || !strings.Contains(out, "require an active license") {
				t.Fatalf("%s = %v, want the license refusal\n%s", name, err, out)
			}
		}
		lapsedStore := filepath.Join(short, "ks-out-lapsed")
		if err := os.Mkdir(lapsedStore, 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := runGate(t, bin, append([]string{"--init-import-offer-identity", "--keystore", lapsedStore, "--license", active}, kms...)...); err != nil {
			t.Fatalf("seed the second store: %v\n%s", err, out)
		}
		if out, err := runGate(t, bin, append([]string{"--rewrap-keystore", "--keystore", lapsedStore, "--license", expired,
			"--rewrap-to-kek", filepath.Join(short, "dst-lapsed")}, kms...)...); err != nil {
			t.Fatalf("lapsed KMS -> KEK rewrap = %v\n%s", err, out)
		}
		dst := filepath.Join(short, "dst-kek")
		out, err := runGate(t, bin, append([]string{"--rewrap-keystore", "--keystore", keystore, "--rewrap-to-kek", dst}, kms...)...)
		if err != nil || !strings.Contains(out, "onto the KEK at "+dst) {
			t.Fatalf("unlicensed KMS -> KEK rewrap = %v\n%s", err, out)
		}
		// The store is under the local KEK now: it opens with --kek and no license.
		if out, err := runGate(t, bin, "--import-offer-fingerprint", "--keystore", keystore, "--kek", dst); err != nil {
			t.Fatalf("the moved key store does not open under the local KEK: %v\n%s", err, out)
		}
		// And the KMS adapter no longer opens it.
		if out, err := runGate(t, bin, append([]string{"--import-offer-fingerprint", "--keystore", keystore, "--license", active}, kms...)...); err == nil {
			t.Fatalf("the KMS adapter still opens the moved key store\n%s", out)
		}
	})
}

// The core-only artifact refuses --kms-* outright, licensed or not, and keeps
// serving under a local KEK.
func TestCoreOnlySignerRefusesKeystoreKMSCustody(t *testing.T) {
	key := licensetest.NewSignerLicenseKey(t)
	bin := buildGateSigner(t, key, "trstctl_core")
	short, err := os.MkdirTemp("", "gatecore")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	active := filepath.Join(short, "active.json")
	now := time.Now().UTC()
	key.Write(t, active, license.TierEnterprise, now.Add(-time.Hour), now.Add(24*time.Hour))
	for name, extra := range map[string][]string{"no license": nil, "enterprise license": {"--license", active}} {
		out, err := runGate(t, bin, append([]string{"--socket", filepath.Join(short, "s.sock"), "--keystore", filepath.Join(short, "ks"),
			"--kms-provider", "awskms", "--kms-key-ref", gateKeyRef}, extra...)...)
		if err == nil || !strings.Contains(out, "unavailable in the trstctl_core signer") {
			t.Fatalf("core signer with --kms-* (%s) = %v\n%s", name, err, out)
		}
	}
	client, stop, err := signing.StartChild(context.Background(), bin, filepath.Join(short, "k.sock"),
		gateArgs("--keystore", filepath.Join(short, "ks-kek"), "--kek", filepath.Join(short, "kek"))...)
	if err != nil {
		t.Fatalf("core signer under a local KEK: %v", err)
	}
	_ = client.Close()
	stop()
}

func TestRewrapFromKMSOnlyIsTheOneUnlicensedShape(t *testing.T) {
	for name, test := range map[string]struct {
		rewrap                    bool
		kek, toKEK, provider, ref string
		want                      bool
	}{
		"kms to kek":            {true, "", "dst", "awskms", "ref", true},
		"not a rewrap":          {false, "", "dst", "awskms", "ref", false},
		"a source kek is named": {true, "src", "dst", "awskms", "ref", false},
		"no destination":        {true, "", "", "awskms", "ref", false},
		"no provider":           {true, "", "dst", "", "ref", false},
		"no key reference":      {true, "", "dst", "awskms", "", false},
	} {
		if got := rewrapFromKMSOnly(test.rewrap, test.kek, test.toKEK, test.provider, test.ref); got != test.want {
			t.Errorf("%s: rewrapFromKMSOnly = %v, want %v", name, got, test.want)
		}
	}
}
