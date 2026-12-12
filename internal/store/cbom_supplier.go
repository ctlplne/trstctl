// SPDX-License-Identifier: BUSL-1.1

package store

// CBOMSupplierObservation is a selection of public fields from one supplied
// component. References use one-based component positions in this input only.
// The source label and digest keep reused bom-refs from joining across files.
// No raw components, key values or arbitrary properties are carried into events.
type CBOMSupplierObservation struct {
	Source        string                   `json:"source"`
	Digest        string                   `json:"digest"`
	Position      int                      `json:"position"`
	KeyRefs       []int                    `json:"key_refs,omitempty"`
	AlgorithmRefs []int                    `json:"algorithm_refs,omitempty"`
	DependsOn     []int                    `json:"depends_on,omitempty"`
	Provides      []int                    `json:"provides,omitempty"`
	Unresolved    int                      `json:"unresolved,omitempty"`
	MaterialType  string                   `json:"material_type,omitempty"`
	Certificate   *CBOMSupplierCertificate `json:"certificate,omitempty"`
}

// CBOMSupplierCertificate describes a claim. It cannot populate an observed
// certificate-key fingerprint or assert that a service presented a certificate.
type CBOMSupplierCertificate struct {
	Subject           string `json:"subject,omitempty"`
	Issuer            string `json:"issuer,omitempty"`
	Serial            string `json:"serial,omitempty"`
	NotBefore         string `json:"not_before,omitempty"`
	NotAfter          string `json:"not_after,omitempty"`
	Format            string `json:"format,omitempty"`
	ComponentSHA256   string `json:"component_sha256,omitempty"`
	FingerprintSHA256 string `json:"fingerprint_sha256,omitempty"`
}
