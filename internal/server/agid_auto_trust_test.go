// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

type fakeReachabilityKeys struct {
	provisionErrs []error
	provisionCall int
}

func (f *fakeReachabilityKeys) ProvisionAgentReachabilityKey(context.Context, string, []byte) error {
	i := f.provisionCall
	f.provisionCall++
	if i < len(f.provisionErrs) {
		return f.provisionErrs[i]
	}
	return nil
}

func (f *fakeReachabilityKeys) ReadAgentReachabilityKey(context.Context, string) ([]byte, error) {
	return nil, errors.New("not used")
}

var errUnprovisioned = status.Error(codes.PermissionDenied, "AGID verdict key must be provisioned locally by the signer operator")

func newAutoTrustFixture(t *testing.T, inner *fakeReachabilityKeys, run func(context.Context, string, []byte) error) (*autoTrustReachabilityKeys, string) {
	t.Helper()
	floor := t.TempDir()
	keys := newAutoTrustReachabilityKeys(inner, &signerTrustOneShot{}, floor, nil).(*autoTrustReachabilityKeys)
	keys.run = run
	return keys, floor
}

func TestAutoTrustProvisionsOnlyWhenTheSignerHoldsNoTrust(t *testing.T) {
	der := []byte("public-key-der")
	t.Run("first provisioning runs the one-shot once and retries", func(t *testing.T) {
		inner := &fakeReachabilityKeys{provisionErrs: []error{errUnprovisioned}}
		ran := 0
		keys, floor := newAutoTrustFixture(t, inner, func(_ context.Context, keyID string, got []byte) error {
			ran++
			if keyID != "k1" || string(got) != string(der) {
				t.Fatalf("one-shot got %q %q", keyID, got)
			}
			return nil
		})
		if err := keys.ProvisionAgentReachabilityKey(t.Context(), "k1", der); err != nil {
			t.Fatal(err)
		}
		if ran != 1 || inner.provisionCall != 2 {
			t.Fatalf("one-shot ran %d times, signer asked %d times", ran, inner.provisionCall)
		}
		receipt, found, err := readAutoTrustReceipt(floor)
		if err != nil || !found || receipt.KeyID != "k1" || receipt.Fingerprint != crypto.SHA256Hex(der) {
			t.Fatalf("receipt = %+v found=%v err=%v", receipt, found, err)
		}
		raw, _ := os.ReadFile(filepath.Join(floor, autoTrustReceiptFile)) // #nosec G304 -- test fixture path in a private temp directory (CWE-22)
		if strings.Contains(string(raw), "public-key-der") {
			t.Fatalf("receipt carries key bytes: %s", raw)
		}
	})
	t.Run("trust already present passes through", func(t *testing.T) {
		inner := &fakeReachabilityKeys{}
		keys, floor := newAutoTrustFixture(t, inner, func(context.Context, string, []byte) error { t.Fatal("one-shot ran for provisioned trust"); return nil })
		if err := keys.ProvisionAgentReachabilityKey(t.Context(), "k1", der); err != nil {
			t.Fatal(err)
		}
		if _, found, _ := readAutoTrustReceipt(floor); found {
			t.Fatal("a second start wrote a receipt")
		}
	})
	t.Run("a different key already bound fails closed and never re-provisions", func(t *testing.T) {
		conflict := status.Error(codes.AlreadyExists, "signer AGID verdict key is bound to another authority")
		inner := &fakeReachabilityKeys{provisionErrs: []error{conflict}}
		keys, floor := newAutoTrustFixture(t, inner, func(context.Context, string, []byte) error {
			t.Fatal("one-shot ran against existing, different trust")
			return nil
		})
		err := keys.ProvisionAgentReachabilityKey(t.Context(), "k1", der)
		if !errors.Is(err, conflict) && status.Code(err) != codes.AlreadyExists {
			t.Fatalf("err = %v, want the signer's conflict", err)
		}
		if _, found, _ := readAutoTrustReceipt(floor); found {
			t.Fatal("receipt written for a refused key")
		}
	})
	t.Run("other signer failures pass through", func(t *testing.T) {
		for _, failure := range []error{errors.New("connection refused"), status.Error(codes.FailedPrecondition, "signer AGID reachability trust floor is unavailable"), status.Error(codes.PermissionDenied, "something else")} {
			inner := &fakeReachabilityKeys{provisionErrs: []error{failure}}
			keys, _ := newAutoTrustFixture(t, inner, func(context.Context, string, []byte) error { t.Fatal("one-shot ran for", failure); return nil })
			if err := keys.ProvisionAgentReachabilityKey(t.Context(), "k1", der); err == nil {
				t.Fatalf("%v was swallowed", failure)
			}
		}
	})
	t.Run("a failed one-shot keeps the original refusal and names the switch", func(t *testing.T) {
		inner := &fakeReachabilityKeys{provisionErrs: []error{errUnprovisioned}}
		keys, floor := newAutoTrustFixture(t, inner, func(context.Context, string, []byte) error { return errors.New("signer said no") })
		err := keys.ProvisionAgentReachabilityKey(t.Context(), "k1", der)
		if err == nil || !strings.Contains(err.Error(), "must be provisioned locally by the signer operator") || !strings.Contains(err.Error(), "signer said no") || !strings.Contains(err.Error(), "signer.auto_trust") {
			t.Fatalf("err = %v", err)
		}
		if _, found, _ := readAutoTrustReceipt(floor); found {
			t.Fatal("receipt written after a failed one-shot")
		}
	})
}

func TestAutoTrustIsOnlyForChildSignerAndHonorsTheSwitch(t *testing.T) {
	cfg := config.Default()
	if cfg.Signer.AutoTrust != config.SignerAutoTrustAuto {
		t.Fatalf("default signer.auto_trust = %q, want auto", cfg.Signer.AutoTrust)
	}
	if oneShot, err := newChildSignerTrustOneShot(cfg); err != nil || oneShot == nil {
		t.Fatalf("child default: %v %v", oneShot, err)
	}
	cfg.Signer.AutoTrust = config.SignerAutoTrustOff
	if oneShot, err := newChildSignerTrustOneShot(cfg); err != nil || oneShot != nil {
		t.Fatalf("auto_trust=off: %v %v", oneShot, err)
	}
	cfg = config.Default()
	cfg.Signer.Mode = config.SignerExternal
	if oneShot, err := newChildSignerTrustOneShot(cfg); err != nil || oneShot != nil {
		t.Fatalf("external mode: %v %v", oneShot, err)
	}
}

// fakeSigner writes a shell script that records its argv and acts as given.
func fakeSigner(t *testing.T, body string) (bin, argvFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	dir := t.TempDir()
	argvFile = filepath.Join(dir, "argv")
	bin = filepath.Join(dir, "trstctl-signer")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argvFile + "\n" + body + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- test fixture executable in a private temp directory (CWE-732)
		t.Fatal(err)
	}
	return bin, argvFile
}

func TestAutoTrustOneShotInvocation(t *testing.T) {
	bin, argvFile := fakeSigner(t, `cat "${3#--agid-provision-trust=}" > "$(dirname "$0")/binding-seen"; exit 0`)
	_ = bin
	der, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	oneShot := &signerTrustOneShot{signerBin: bin, keyStoreDir: "/keys", allowInsecure: true, timeout: 10 * time.Second}
	if err := oneShot.Provision(t.Context(), "agentid-reach-verdict", der); err != nil {
		t.Fatal(err)
	}
	argv, _ := os.ReadFile(argvFile) // #nosec G304 -- test fixture path in a private temp directory (CWE-22)
	want := "--keystore\n/keys\n--agid-provision-trust="
	if !strings.HasPrefix(string(argv), want) || !strings.HasSuffix(strings.TrimSpace(string(argv)), "--allow-insecure-dev-nonlinux") {
		t.Fatalf("argv = %q", argv)
	}
	seen, err := os.ReadFile(filepath.Join(filepath.Dir(bin), "binding-seen"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(seen), `"kind":"reachability_key"`) || !strings.Contains(string(seen), `"key_id":"agentid-reach-verdict"`) ||
		!strings.Contains(string(seen), "BEGIN PUBLIC KEY") || strings.Contains(string(seen), "PRIVATE") {
		t.Fatalf("binding = %s", seen)
	}
	// The staged binding is removed once the one-shot returns.
	path := strings.TrimPrefix(strings.Split(string(argv), "\n")[2], "--agid-provision-trust=")
	_, statErr := os.Stat(path) // #nosec G703 -- test inspects the staged binding path it was handed (CWE-22)
	if !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("staged binding %s was left behind: %v", path, statErr)
	}
}

func TestAutoTrustOneShotSurfacesStderrAndTimesOut(t *testing.T) {
	bin, _ := fakeSigner(t, `echo "trstctl-signer: AGID trust provisioning: delegation: reachability trust conflict" >&2; exit 1`)
	err := runSignerTrustOneShot(t.Context(), bin, "/keys", "/binding.json", false, 10*time.Second)
	if err == nil || !strings.Contains(err.Error(), "reachability trust conflict") {
		t.Fatalf("stderr not surfaced: %v", err)
	}
	slow, _ := fakeSigner(t, `exec sleep 30`)
	start := time.Now()
	err = runSignerTrustOneShot(t.Context(), slow, "/keys", "/binding.json", false, 300*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") || time.Since(start) > 10*time.Second {
		t.Fatalf("timeout: %v after %s", err, time.Since(start))
	}
}
