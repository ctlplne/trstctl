// SPDX-License-Identifier: BUSL-1.1

package cbom

// Post-quantum posture seam. This package classifies classical cryptography
// and names only placeholder migration targets; it does not name post-quantum
// algorithms. The core attach seam installs one resolver
// pair that (a) names the concrete replacement algorithm for a classical
// finding and (b) recognizes the post-quantum algorithm families. The Licensed* names
// below need no license. Installation happens exactly once, from the tagged attach seam
// (cmd/trstctl/attach_families.go, one named stage per family), before the server begins
// serving. Nothing else may install.

// LicensedTargetResolver names a concrete migration target for a finding.
// ok=false hands the finding back to the core placeholder mapping.
type LicensedTargetResolver func(Finding) (MigrationTarget, bool)

// LicensedKeyClassifier classifies an algorithm label the core does not
// recognize. ok=false hands classification back to the core rules.
type LicensedKeyClassifier func(algorithm string, keyBits int) (Classification, bool)

var (
	licensedTargetFor   LicensedTargetResolver
	licensedClassifyKey LicensedKeyClassifier
)

// InstallLicensedPosture registers the licensed migration-target resolver and
// key classifier. Call it once at process attach time, never per request.
func InstallLicensedPosture(targets LicensedTargetResolver, keys LicensedKeyClassifier) {
	licensedTargetFor = targets
	licensedClassifyKey = keys
}
