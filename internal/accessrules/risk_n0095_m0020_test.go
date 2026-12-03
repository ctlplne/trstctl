// SPDX-License-Identifier: BUSL-1.1

package accessrules

import (
	"slices"
	"testing"
)

// M0020: a program run through a wrapper (or reached by a value-taking
// wrapper option) is a command-position program too.
func TestM0020SSHWrapperProgramsAreExamined(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want []string
	}{
		{"nice reboot", []string{"reboot"}},
		{"nice -n 5 reboot", []string{"reboot"}},
		{"nohup reboot", []string{"reboot"}},
		{"time passwd", []string{"passwd"}},
		{"timeout 5 reboot", []string{"reboot"}},
		{"timeout -s KILL 5 mkfs", []string{"mkfs"}},
		{"xargs rm", []string{"rm"}},
		{"xargs -n1 rm", []string{"rm"}},
		{"doas -u root reboot", []string{"reboot"}},
		{"stdbuf -oL python", []string{"python"}},
		{"ionice -c 3 mount", []string{"mount"}},
		{"sudo -u root reboot", []string{"reboot", "sudo"}},
		{"sudo -uroot -- reboot", []string{"reboot", "sudo"}},
		{"env FOO=bar reboot", []string{"env", "reboot"}},
		{"sudo nice nohup reboot", []string{"reboot", "sudo"}},
		{"echo nice reboot", []string{}},
		{"command -v reboot", []string{"command"}},
		{"nice echo hello; reboot", []string{"reboot"}},
	} {
		got, err := SSHOperations([]byte(tc.raw))
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%q = %v, %v; want %v", tc.raw, got, err, tc.want)
		}
	}
	for _, raw := range []string{"/sbin/reb??t", "/sbin/reb[o]ot", "/s*/reboot", "nice /sbin/reb*", "env -S 'rm -rf /'", "env -iS 'rm -rf /'"} {
		if _, err := SSHOperations([]byte(raw)); err == nil {
			t.Errorf("%q was inspectable; a glob in command position or env -S cannot be matched by name", raw)
		}
	}
	// A bracket test and a quoted glob are not globbed programs.
	for _, raw := range []string{"[ -f /x ] && echo ok", "'*' x"} {
		if _, err := SSHOperations([]byte(raw)); err != nil {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

// N0095: the lexical categories read through wrapper option values, path
// spellings, long-option abbreviations and constant-true predicates.
func TestN0095RiskCategoriesCoverOrdinarySpellings(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"sudo -u root cat /etc/shadow", SSHRiskCredentialRead},
		{"sudo -g wheel -u root cat /etc/shadow", SSHRiskCredentialRead},
		{"timeout 10 cat /etc/shadow", SSHRiskCredentialRead},
		{"cat /etc//shadow", SSHRiskCredentialRead},
		{"cat /etc/./shadow", SSHRiskCredentialRead},
		{"cat /etc/sh*", SSHRiskCredentialRead},
		{"cat /etc/../etc/shadow", SSHRiskCredentialRead},
		{"rm --recur /srv", SSHRiskBulkDelete},
		{"rm --r /srv", SSHRiskBulkDelete},
		{"rm --recursive /srv", SSHRiskBulkDelete},
		{"rm -- /srv/file", ""},
		{"sudo -u root cat /etc/hostname", ""},
		{"truncate -s 0 /var/log//auth.log", SSHRiskAuditTampering},
	} {
		got, err := SSHRiskCategories([]byte(tc.raw))
		if err != nil || (tc.want == "") != (len(got) == 0) || (tc.want != "" && !slices.Contains(got, tc.want)) {
			t.Errorf("%q = %v, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
	for _, tc := range []struct {
		sql, want string
	}{
		{"DELETE FROM t WHERE true", RiskBulkDelete},
		{"DELETE FROM t WHERE 1 = 1", RiskBulkDelete},
		{"DELETE FROM t WHERE id = 5 OR true", RiskBulkDelete},
		{"DELETE FROM t WHERE id = 5", ""},
		{"UPDATE pg_settings SET setting = 'off' WHERE name = 'log_statement'", RiskAuditTampering},
		{"SELECT set_config('log_' || 'statement', 'none', false)", RiskAuditTampering},
		{`SELECT "set_config"('log_statement', 'none', false)`, RiskAuditTampering},
		{"SELECT set_config('search_path', 'public', false)", ""},
		{`SELECT * FROM U&"pg_\0061uthid"`, RiskCredentialRead},
		{`SELECT * FROM pg_authid`, RiskCredentialRead},
	} {
		got := PostgresRiskCategories([]byte(tc.sql))
		if (tc.want == "") != (len(got) == 0) || (tc.want != "" && !slices.Contains(got, tc.want)) {
			t.Errorf("%q = %v; want %q", tc.sql, got, tc.want)
		}
	}
}
