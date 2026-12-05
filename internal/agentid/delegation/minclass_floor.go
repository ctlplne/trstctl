// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// MinClassPolicyFile is the operator-provisioned minimum-attestation-class
// policy in the signer's floor directory. It is a JSON object that maps a
// designated authority class to "none", "software", "virtual-tpm",
// "hardware-tpm" or "hsm".
const MinClassPolicyFile = "agid-min-attestation-class.json"

const maxMinClassPolicyBytes = 64 << 10

// LoadMinClassPolicy reads the signer-local minimum-attestation-class policy
// (C0055). The signer, not the control plane, owns this file: a designated
// class it names is issued only with attestation of at least that class, and
// a class it does not name cannot be requested without a signed chain. A
// missing file is no policy; a present file that is unreadable, oversized or
// names an unknown class is an error so the signer does not start with a
// weaker policy than the operator wrote.
func LoadMinClassPolicy(floorDir string) (MinClassPolicy, error) {
	if floorDir == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(floorDir, MinClassPolicyFile)) // #nosec G304 -- fixed file name under the operator-configured signer floor directory (CWE-22)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("delegation: read %s: %w", MinClassPolicyFile, err)
	}
	if len(raw) > maxMinClassPolicyBytes {
		return nil, fmt.Errorf("delegation: %s exceeds %d bytes", MinClassPolicyFile, maxMinClassPolicyBytes)
	}
	var entries map[string]string
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("delegation: parse %s: %w", MinClassPolicyFile, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("delegation: %s has trailing content", MinClassPolicyFile)
	}
	names := map[string]AttestationClass{}
	for _, class := range []AttestationClass{ClassNone, ClassSoftware, ClassVirtualTPM, ClassHardwareTPM, ClassHSM} {
		names[class.String()] = class
	}
	policy := MinClassPolicy{}
	for designated, minimum := range entries {
		class := normToken(designated)
		if class == "" || class != designated {
			return nil, fmt.Errorf("delegation: %s: authority class %q is not a normalized token", MinClassPolicyFile, designated)
		}
		floor, ok := names[minimum]
		if !ok {
			return nil, fmt.Errorf("delegation: %s: class %q names unknown attestation class %q", MinClassPolicyFile, designated, minimum)
		}
		policy[class] = floor
	}
	return policy, nil
}
