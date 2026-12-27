// SPDX-License-Identifier: BUSL-1.1

package projections

import "testing"

// A replay has to mark the same certificates that the recording did, and nothing that a
// host or a scan reported, including events from before the field existed.
func TestOnlyAPersonsImportMarksACertificate(t *testing.T) {
	for _, tc := range []struct {
		event CertificateRecorded
		want  bool
	}{
		{CertificateRecorded{Source: "import", ObservationOnly: true}, true},
		{CertificateRecorded{Source: "vendor-export", ObservationOnly: true}, true},
		{CertificateRecorded{Source: "host-adopted:nginx", ObservationOnly: true, Imported: true}, true},
		{CertificateRecorded{Source: "host-adopted:nginx", ObservationOnly: true, IssuanceIdempotencyKey: "host-adopted:t:f"}, false},
		{CertificateRecorded{Source: "discovery:network", ObservationOnly: true}, false},
		{CertificateRecorded{Source: "cloud-aws"}, false},
		{CertificateRecorded{Source: "cbom:scanner", ObservationOnly: true}, false},
		{CertificateRecorded{Source: "issued"}, false},
	} {
		if got := importedByAPerson(tc.event); got != tc.want {
			t.Errorf("%+v: imported=%v, want %v", tc.event, got, tc.want)
		}
	}
}
