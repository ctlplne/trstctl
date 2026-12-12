// SPDX-License-Identifier: BUSL-1.1

package connector

// Qualification is how far a connector or integration is proven, on one
// ladder (A242). Each rung implies the ones below it.
type Qualification string

const (
	// QualificationDiscovered: known (listed in the integration catalog or
	// seen in an estate), with no implementation in this build.
	QualificationDiscovered Qualification = "discovered"
	// QualificationImplemented: the code ships, but nothing in this estate
	// executes it.
	QualificationImplemented Qualification = "implemented"
	// QualificationServed: the running product executes it, proven through
	// its served path against a stand-in of the vendor's API or service.
	QualificationServed Qualification = "served"
	// QualificationLocallyProven: also proven against the vendor's own
	// software, run locally or on a CI runner.
	QualificationLocallyProven Qualification = "locally-proven"
	// QualificationVendorQualified: also proven against the vendor's live
	// service or hardware.
	QualificationVendorQualified Qualification = "vendor-qualified"
)

// Each entry names the checkout command that exercises a host connector against
// a pinned stock server and independently verifies the live listener.
var locallyProvenFamilies = map[string]string{
	"mysql":  "scripts/labs/mysql-tls.sh",
	"tomcat": "scripts/labs/tomcat-tls.sh",
}

// QualificationFor places a deployment connector family on the ladder:
// implemented says the build carries its code, executes that something in
// this estate performs its deploys.
func QualificationFor(family string, implemented, executes bool) Qualification {
	switch {
	case !implemented:
		return QualificationDiscovered
	case supportHardwareTested(family):
		return QualificationVendorQualified
	case locallyProvenFamilies[family] != "":
		return QualificationLocallyProven
	case executes:
		return QualificationServed
	default:
		return QualificationImplemented
	}
}

func supportHardwareTested(family string) bool {
	row, ok := SupportRowFor(family)
	return ok && row.HardwareTested
}
