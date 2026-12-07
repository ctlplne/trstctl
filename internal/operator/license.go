// SPDX-License-Identifier: BUSL-1.1

package operator

import (
	"errors"
	"strings"
)

// The signed license (Enterprise and Provider features). The operator mounts
// the Secret read-only in the control plane and in the signer and points both
// at it, as the Helm chart's license block does. The signer has no database,
// so it is also told the installation ID.
const licenseMountPath = "/etc/trstctl/license"

// LicenseSpec names the Secret holding the signed license file and the
// installation ID the signer verifies it against.
type LicenseSpec struct {
	Secret      string `json:"secret,omitempty"`
	SecretKey   string `json:"secretKey,omitempty"`
	InstallID   string `json:"installID,omitempty"`
	Environment string `json:"environment,omitempty"`
}

func (l LicenseSpec) enabled() bool { return strings.TrimSpace(l.Secret) != "" }

// hashed is the spec the config hash covers: nil when none is set.
func (l LicenseSpec) hashed() *LicenseSpec {
	if l == (LicenseSpec{}) {
		return nil
	}
	return &l
}

func (l LicenseSpec) key() string { return firstSet(l.SecretKey, "license.json") }

// licenseError refuses KMS/HSM custody of the signer's key store without a
// license: that custody is Enterprise (BYOK), and a signer without the license
// would refuse to start.
func (s ControlPlaneSpec) licenseError() error {
	if !s.ExternalKMS.Enabled {
		return nil
	}
	if !s.License.enabled() || strings.TrimSpace(s.License.InstallID) == "" {
		return errors.New("operator: spec.externalKMS.enabled keeps the signer's key store under a cloud KMS or HSM key, an Enterprise (BYOK) capability: set spec.license.secret (a Secret holding the signed license file) and spec.license.installID (as `trstctl license install-id` prints it), or keep the key store under a local KEK")
	}
	return nil
}

// signerLicenseArgs gives the signer the license, its installation ID and the
// optional environment.
func signerLicenseArgs(cr controlPlaneObject) []string {
	l := cr.Spec.License
	if !l.enabled() {
		return nil
	}
	args := []string{"--license=" + licenseMountPath + "/license.json"}
	if id := strings.TrimSpace(l.InstallID); id != "" {
		args = append(args, "--license-install-id="+id)
	}
	if e := strings.TrimSpace(l.Environment); e != "" {
		args = append(args, "--license-environment="+e)
	}
	return args
}

func licenseMounts(cr controlPlaneObject) []map[string]any {
	if !cr.Spec.License.enabled() {
		return nil
	}
	return []map[string]any{{"name": "license", "mountPath": licenseMountPath, "readOnly": true}}
}

func licenseVolume(cr controlPlaneObject) []map[string]any {
	l := cr.Spec.License
	if !l.enabled() {
		return nil
	}
	return []map[string]any{{"name": "license", "secret": map[string]any{
		"secretName":  strings.TrimSpace(l.Secret),
		"defaultMode": 288,
		"items":       []map[string]any{{"key": l.key(), "path": "license.json"}},
	}}}
}
