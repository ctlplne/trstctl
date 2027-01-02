// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// The probe intercepts deployment so a missed refusal cannot write or reload a
// service. Close still reaches the real constructor's one-shot connector.
type hostCloseProbe struct {
	connector.Connector
	closes  int
	deploys int
}

func (p *hostCloseProbe) Close() {
	p.closes++
	if closer, ok := p.Connector.(interface{ Close() }); ok {
		closer.Close()
	}
}

func (p *hostCloseProbe) Deploy(context.Context, connector.Sandbox, connector.Deployment) error {
	p.deploys++
	return errors.New("test: refused host deployment reached Deploy")
}

func hostCloseBuilder(t *testing.T, probe **hostCloseProbe) func(string, HostTargetConfig, Material) (connector.Connector, error) {
	t.Helper()
	return func(name string, target HostTargetConfig, material Material) (connector.Connector, error) {
		if *probe != nil {
			t.Fatal("host connector was built more than once")
		}
		built, err := buildHostConnector(name, target, material)
		if err != nil {
			return nil, err
		}
		*probe = &hostCloseProbe{Connector: built}
		return *probe, nil
	}
}

func hostCloseMaterial(t *testing.T) (Material, string) {
	t.Helper()
	key, cert, err := crypto.GenerateUploadableRSAKeypair(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secret.Wipe(key) })
	return Material{"credential.cert_pem": cert, "credential.key_pem": key}, connector.CertificateFingerprint(cert)
}

func hostCloseIntent(t *testing.T, name, fingerprint string, target HostTargetConfig) DeployIntent {
	t.Helper()
	body, err := json.Marshal(target)
	if err != nil {
		t.Fatal(err)
	}
	return DeployIntent{Connector: name, Target: "host", TargetConfig: body, Fingerprint: fingerprint}
}

func requireHostConnectorClosed(t *testing.T, probe *hostCloseProbe) {
	t.Helper()
	if probe == nil {
		t.Fatal("refusal occurred before connector construction")
	}
	if probe.closes != 1 || probe.deploys != 0 {
		t.Fatalf("Close calls = %d, Deploy calls = %d; want 1 and 0", probe.closes, probe.deploys)
	}
}

func TestExecuteOnHostClosesAfterServiceFilesRefusal(t *testing.T) {
	approved, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files, err := os.OpenRoot(outside)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := files.Close(); err != nil {
			t.Error(err)
		}
	})
	certPath, keyPath := filepath.Join(outside, "server.crt"), filepath.Join(outside, "server.key")
	before := []byte("existing-public-test-marker")
	for _, name := range []string{"server.crt", "server.key"} {
		if err := files.WriteFile(name, before, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	material, fingerprint := hostCloseMaterial(t)
	intent := hostCloseIntent(t, "files", fingerprint, HostTargetConfig{CertPath: certPath, KeyPath: keyPath})
	var probe *hostCloseProbe
	_, err = executeOnHostWithBuilder(context.Background(), connector.LocalOpsConfig{AllowedRoots: []string{approved}}, intent, material, hostCloseBuilder(t, &probe))
	if detail := connector.LocalPathDetail(err); !errors.Is(err, connector.ErrLocalPathRefused) || !strings.Contains(detail, "outside operator-approved roots") || !strings.Contains(detail, strconv.Quote(certPath)) {
		t.Fatalf("service-file refusal changed: %v", err)
	}
	requireHostConnectorClosed(t, probe)
	for _, name := range []string{"server.crt", "server.key"} {
		got, err := files.ReadFile(name)
		if err != nil || string(got) != string(before) {
			t.Fatalf("refused target changed: %v", err)
		}
	}
}

// This is a local action double, invoked only by the operator-owned test
// profile. It records its one invocation and produces a public refusal line.
func TestHostCloseActionHelper(t *testing.T) {
	rootPath := os.Getenv("TRSTCTL_HOST_CLOSE_ROOT")
	if rootPath == "" {
		return
	}
	if err := writeHostCloseActionMarker(rootPath); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(os.Stdout, "HTTP 401 Unauthorized"); err != nil {
		t.Fatal(err)
	}
	os.Exit(3)
}

func writeHostCloseActionMarker(path string) (err error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	file, err := root.OpenFile("action-marker", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	_, err = file.WriteString("called\n")
	return err
}

func TestExecuteOnHostClosesAfterHeldSignInRefusal(t *testing.T) {
	root := t.TempDir()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err = filepath.EvalSymlinks(program)
	if err != nil {
		t.Fatal(err)
	}
	files, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := files.Close(); err != nil {
			t.Error(err)
		}
	})
	keystore := filepath.Join(root, "server.p12")
	profile := connector.LocalOpsConfig{AllowedRoots: []string{root}, Actions: []connector.LocalAction{{
		LogicalName: "reload-test", Command: program, Args: []string{"-test.run=^TestHostCloseActionHelper$"},
		Env: map[string]string{"TRSTCTL_HOST_CLOSE_ROOT": root}, Timeout: 10 * time.Second,
	}}}
	ops, err := connector.NewLocalOps(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.Exec("reload-test", nil); !errors.Is(err, connector.ErrSignInRefused) {
		t.Fatalf("action did not establish a sign-in hold: %v", err)
	}
	if err := connector.SignInHeld(profile, []string{"reload-test"}); !errors.Is(err, connector.ErrSignInRefused) {
		t.Fatalf("sign-in hold is not active: %v", err)
	}
	material, fingerprint := hostCloseMaterial(t)
	password := []byte("public-fixture-password")
	t.Cleanup(func() { secret.Wipe(password) })
	reference := "secret://" + t.Name()
	material[reference] = password
	intent := hostCloseIntent(t, "java-keystore", fingerprint, HostTargetConfig{
		KeystorePath: keystore, KeystorePasswordRef: reference, Alias: "server", ReloadAction: "reload-test",
	})
	var probe *hostCloseProbe
	_, err = executeOnHostWithBuilder(context.Background(), profile, intent, material, hostCloseBuilder(t, &probe))
	if !errors.Is(err, connector.ErrSignInRefused) || !strings.Contains(connector.LocalActivationOutput(err), "not run again before") {
		t.Fatalf("held sign-in refusal changed: %v", err)
	}
	requireHostConnectorClosed(t, probe)
	if got, err := files.ReadFile("action-marker"); err != nil || string(got) != "called\n" {
		t.Fatalf("unexpected action marker: %v", err)
	}
	if _, err := files.Stat("server.p12"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("held action wrote a keystore: %v", err)
	}
}

func TestExecuteOnHostStillClosesAfterLaterProfileRefusal(t *testing.T) {
	material, fingerprint := hostCloseMaterial(t)
	password := []byte("public-fixture-password")
	t.Cleanup(func() { secret.Wipe(password) })
	reference := "secret://" + t.Name()
	material[reference] = password
	intent := hostCloseIntent(t, "java-keystore", fingerprint, HostTargetConfig{
		KeystorePath: filepath.Join(t.TempDir(), "server.p12"), KeystorePasswordRef: reference, Alias: "server",
	})
	var probe *hostCloseProbe
	_, err := executeOnHostWithBuilder(context.Background(), connector.LocalOpsConfig{}, intent, material, hostCloseBuilder(t, &probe))
	if err == nil || !strings.Contains(err.Error(), "host exec profile is not usable") {
		t.Fatalf("later profile refusal changed: %v", err)
	}
	requireHostConnectorClosed(t, probe)
}
