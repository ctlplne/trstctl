// SPDX-License-Identifier: BUSL-1.1

package accessrules

import (
	"slices"
	"testing"
)

// N0095: where the classifier cannot see what a command reads, it counts the
// command rather than passing it. A stored credential handed to a program it
// does not know (a copied or renamed reader), a reader whose operands arrive
// through xargs, and a relative operand after a `cd` to a computed directory
// are all credential reads; a program that only touches a path's metadata is
// not.
func TestN0095UnseenOperandsFailClosed(t *testing.T) {
	for _, tc := range []struct {
		raw, want string
	}{
		{"cp /bin/cat /tmp/c; /tmp/c /etc/shadow", SSHRiskCredentialRead},
		{"python3 dump.py /home/app/.aws/credentials", SSHRiskCredentialRead},
		{"find /etc -name shadow | xargs cat", SSHRiskCredentialRead},
		{"find /etc -name 'shad*' -print0 | xargs -0 -n 1 sudo head", SSHRiskCredentialRead},
		{"cd $D; cat shadow", SSHRiskCredentialRead},
		{"cd \"$(dirname /etc/x)\" && cd . && cat gshadow", SSHRiskCredentialRead},
		{"cd $D; rm auth.log", SSHRiskAuditTampering},
		{"ls -l /etc/shadow", ""},
		{"stat /etc/shadow", ""},
		{"chmod 0640 /etc/shadow", ""},
		{"cd $D; cat hostname", ""},
		{"cd $D; cd /tmp; cat shadow", ""},
		{"ls | xargs touch", ""},
		{"python3 dump.py /srv/app/config.yaml", ""},
	} {
		got, err := SSHRiskCategories([]byte(tc.raw))
		if err != nil || (tc.want == "") != (len(got) == 0) || (tc.want != "" && !slices.Contains(got, tc.want)) {
			t.Errorf("%q = %v, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
}
