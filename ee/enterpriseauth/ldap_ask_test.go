// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"context"
	"errors"
	"testing"
	"time"

	ldap "github.com/go-ldap/ldap/v3"

	"trstctl.com/trstctl/internal/auth"
)

func TestLDAPAccountOff(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	entry := func(name, value string) *ldap.Entry {
		return ldap.NewEntry("cn=a", map[string][]string{name: {value}})
	}
	for _, tc := range []struct {
		name, value string
		off         bool
	}{
		{"userAccountControl", "512", false},
		{"userAccountControl", "514", true},
		{"accountExpires", "0", false},
		{"accountExpires", "9223372036854775807", false},
		{"accountExpires", "132223104000000000", true},  // 2020
		{"accountExpires", "157766016000000000", false}, // 2100
		{"nsAccountLock", "TRUE", true},
		{"pwdAccountLockedTime", "000001010000Z", true},
		// A lockout after wrong passwords, which anybody can cause.
		{"pwdAccountLockedTime", "20260531235900Z", false},
	} {
		if got := ldapAccountOff(entry(tc.name, tc.value), now); got != tc.off {
			t.Errorf("%s=%s: off = %v, want %v", tc.name, tc.value, got, tc.off)
		}
	}
}

// Only the directory saying that the account is gone is a no.
func TestAskDirectory(t *testing.T) {
	var account, dn string
	ask := func(err error, hold auth.ProviderHold) auth.ProviderAnswer {
		return askDirectory(func(_ context.Context, a, d string) ([]string, bool, error) {
			account, dn = a, d
			return []string{"g"}, true, err
		})(context.Background(), &hold)
	}
	if got := ask(errLDAPAccountGone, auth.ProviderHold{Subject: "uid=a", Account: "a"}); got.Outcome != auth.AnswerNo {
		t.Fatalf("gone = %+v", got)
	}
	if got := ask(errors.New("connection refused"), auth.ProviderHold{Subject: "uid=a", Account: "a"}); got.Outcome != auth.AnswerSilent {
		t.Fatalf("unreachable = %+v", got)
	}
	if got := ask(nil, auth.ProviderHold{Subject: "uid=a", Account: "a"}); got.Outcome != auth.AnswerYes || !got.GroupsKnown || dn != "uid=a" {
		t.Fatalf("directory session = %+v %q", got, dn)
	}
	// Signed in another way: found by name, and its groups are left alone.
	if got := ask(nil, auth.ProviderHold{Subject: `CORP\jdoe`}); got.GroupsKnown || account != "jdoe" || dn != "" {
		t.Fatalf("beside = %+v account %q dn %q", got, account, dn)
	}
	if got := directoryAccount("jdoe@CORP.EXAMPLE"); got != "jdoe" {
		t.Fatalf("principal = %q", got)
	}
}
