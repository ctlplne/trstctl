// SPDX-License-Identifier: BUSL-1.1

package notify

import "testing"

func TestCertificateNameOfACertificateWithoutASubject(t *testing.T) {
	for _, tc := range []struct {
		subject string
		sans    []string
		want    string
	}{
		{"CN=web", []string{"a.test", "b.test"}, "CN=web"},
		{"", []string{"a.test"}, "a.test"},
		{"", []string{"a.test", "b.test"}, "a.test and 1 more name"},
		{"", []string{"a.test", "b.test", "c.test"}, "a.test and 2 more names"},
		{"", nil, ""},
	} {
		if got := CertificateName(tc.subject, tc.sans); got != tc.want {
			t.Errorf("CertificateName(%q, %v) = %q, want %q", tc.subject, tc.sans, got, tc.want)
		}
	}
}
