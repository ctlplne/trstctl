// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	boundarycrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/pqc"
)

// pqcHostTarget is an nginx target below a new folder, with an action that does nothing.
func pqcHostTarget(t *testing.T) (connector.LocalOpsConfig, DeployIntent, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	command, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no command that does nothing")
	}
	// Some systems make it a link, which a host profile refuses.
	if command, err = filepath.EvalSymlinks(command); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"allowed_roots": []string{root},
		"actions": []map[string]any{{"logical_name": "nginx", "command": command, "pass_args": true}}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	profile, err := LoadHostProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	target, err := json.Marshal(map[string]string{"cert_path": filepath.Join(root, "service.crt"), "key_path": filepath.Join(root, "service.key")})
	if err != nil {
		t.Fatal(err)
	}
	return profile, DeployIntent{Connector: "nginx", Target: "host", TargetConfig: target, VerifyServerName: "api.example.test"}, root
}

// pqcHostMaterial is a certificate for a new key of the algorithm, and the key as the host keeps it.
func pqcHostMaterial(t *testing.T, algorithm boundarycrypto.Algorithm) (Material, string) {
	t.Helper()
	ca, err := boundarycrypto.GenerateLockedKey(boundarycrypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.Destroy)
	caDER, err := boundarycrypto.SelfSignedCACert(ca, "host installation test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pqc.GenerateHostMLDSASubjectKey(boundarycrypto.CertificateRequestTemplate{CommonName: "api.example.test", DNSNames: []string{"api.example.test"}}, algorithm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	prepared, err := boundarycrypto.NewLeafPreparation()
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pqc.SignPQCLeafFromCSRWithPreparation(caDER, ca, key.CSRDER, 10*time.Minute, boundarycrypto.LeafProfile{ClampTTLToIssuer: true}, prepared)
	if err != nil {
		t.Fatal(err)
	}
	private, err := key.PrivateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	return Material{
		"credential.cert_pem":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.DER}),
		"credential.chain_pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		"credential.key_pem":   private,
	}, boundarycrypto.SHA256Hex(leaf.DER)
}

// A host generates post-quantum keys itself, so it has to be able to install them. The check
// of the key before the installation knew only the keys of the standard library.
func TestHostInstallsAPostQuantumKeyAndCertificate(t *testing.T) {
	for _, algorithm := range []boundarycrypto.Algorithm{pqc.MLDSA44, pqc.MLDSA65, pqc.MLDSA87, boundarycrypto.CompositeMLDSA65ECDSAP256} {
		t.Run(string(algorithm), func(t *testing.T) {
			profile, intent, root := pqcHostTarget(t)
			material, fingerprint := pqcHostMaterial(t, algorithm)
			intent.Fingerprint = fingerprint
			if _, err := ExecuteOnHost(t.Context(), profile, intent, material, http.DefaultClient); err != nil {
				t.Fatal(err)
			}
			installed, err := fs.ReadFile(os.DirFS(root), "service.key")
			if err != nil || !bytes.Equal(bytes.TrimSpace(installed), bytes.TrimSpace(material["credential.key_pem"])) {
				t.Errorf("the installed key is not the host's key: %v", err)
			}
		})
	}
}

// Whatever the agent refuses before it changes a file says so, with the reason.
func TestRefusedHostMaterialNamesItsReason(t *testing.T) {
	profile, intent, root := pqcHostTarget(t)
	material, fingerprint := pqcHostMaterial(t, pqc.MLDSA44)
	other, otherFingerprint := pqcHostMaterial(t, pqc.MLDSA44)
	for _, tc := range []struct {
		name, fingerprint, reason string
		material                  Material
	}{
		{"the key of another certificate", fingerprint, "does not belong to the certificate",
			Material{"credential.cert_pem": material["credential.cert_pem"], "credential.key_pem": other["credential.key_pem"]}},
		{"a key that nobody can read", fingerprint, "cannot be read",
			Material{"credential.cert_pem": material["credential.cert_pem"], "credential.key_pem": []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")}},
		{"another certificate", otherFingerprint, "not the certificate of this job", material},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent := intent
			intent.Fingerprint = tc.fingerprint
			_, err := ExecuteOnHost(t.Context(), profile, intent, tc.material, http.DefaultClient)
			var refused *hostMaterialError
			if !errors.As(err, &refused) || !strings.Contains(refused.reason, tc.reason) {
				t.Fatalf("refusal %v; want the reason %q", err, tc.reason)
			}
			step, reason := hostInstallFailureReason(intent, err)
			if step != DeployStepMaterial || !strings.Contains(reason, tc.reason) {
				t.Errorf("the agent reports step %q and %q", step, reason)
			}
			if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
				t.Errorf("the refusal left %d files, %v", len(entries), err)
			}
		})
	}
}
