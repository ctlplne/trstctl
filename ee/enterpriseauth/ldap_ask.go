// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"

	"trstctl.com/trstctl/internal/auth"
)

// accountLockedByAdministrator is the pwdAccountLockedTime that only an
// administrator writes (draft-behera password policy). Other values are
// lockouts after wrong passwords, which anybody can cause for anybody, so they
// do not end a session.
const accountLockedByAdministrator = "000001010000Z"

// errLDAPAccountGone says the directory holds no usable entry for the person.
var errLDAPAccountGone = errors.New("auth: the directory has no such entry, or it is switched off")

// Lookup reads the person's entry again, without their password: it must exist
// and not be switched off. account is the login name; userDN is set when the
// session was signed in by the directory itself. It returns the groups, and
// whether they were read with the rights that read them at sign-in.
func (v LDAPVerifier) Lookup(ctx context.Context, account, userDN string) (groups []string, groupsKnown bool, err error) {
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	conn, err := dialLDAPWithTrust(v.URL, timeout, ldapTrust{CAPEM: v.CAPEM, StartTLS: v.StartTLS})
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(timeout)
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if v.BindDN != "" {
		if err := bind(conn, v.BindDN, v.BindPassword); err != nil {
			return nil, false, err
		}
	}
	base, scope, filter := userDN, ldap.ScopeBaseObject, "(objectClass=*)"
	if base == "" {
		switch {
		case strings.TrimSpace(v.UserDNTemplate) != "":
			base = strings.ReplaceAll(v.UserDNTemplate, "{username}", ldap.EscapeDN(account))
		default:
			base, scope, filter = v.UserSearchBaseDN, ldap.ScopeWholeSubtree, ldapTemplate(v.UserFilter, account, "")
		}
	}
	req := ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 2, 5, false, filter,
		[]string{"userAccountControl", "accountExpires", "nsAccountLock", "pwdAccountLockedTime"}, nil)
	req.EnforceSizeLimit = true
	res, err := conn.Search(req)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return nil, false, errLDAPAccountGone
	}
	if err != nil {
		return nil, false, err
	}
	if len(res.Entries) != 1 || ldapAccountOff(res.Entries[0], time.Now()) {
		return nil, false, errLDAPAccountGone
	}
	groups, err = v.lookupGroups(conn, account, res.Entries[0].DN)
	if err != nil {
		return nil, false, err
	}
	// Without a service account the groups would be read with fewer rights than
	// at sign-in, and an empty answer would not mean that there are none.
	return groups, v.BindDN != "" && v.GroupSearchBaseDN != "" && v.GroupFilter != "", nil
}

// ldapAccountOff reads the ways directories switch an account off.
func ldapAccountOff(entry *ldap.Entry, now time.Time) bool {
	const adAccountDisabled = 0x2
	if flags, err := strconv.ParseInt(entry.GetAttributeValue("userAccountControl"), 10, 64); err == nil && flags&adAccountDisabled != 0 {
		return true
	}
	// Active Directory counts 100 ns steps from 1601; 0 and the largest value mean never.
	const never = 1<<63 - 1
	const toUnixEpoch = 116444736000000000
	if expires, err := strconv.ParseInt(entry.GetAttributeValue("accountExpires"), 10, 64); err == nil &&
		expires > toUnixEpoch && expires < never && now.After(time.Unix(0, 0).Add(time.Duration((expires-toUnixEpoch)/10)*time.Microsecond)) {
		return true
	}
	return strings.EqualFold(entry.GetAttributeValue("nsAccountLock"), "true") ||
		entry.GetAttributeValue("pwdAccountLockedTime") == accountLockedByAdministrator
}

// directoryAccount is the login name inside a Kerberos principal or a Windows
// account name.
func directoryAccount(subject string) string {
	if at := strings.LastIndex(subject, "@"); at > 0 {
		subject = subject[:at]
	}
	if slash := strings.LastIndex(subject, `\`); slash >= 0 {
		subject = subject[slash+1:]
	}
	return subject
}

// askDirectory asks the directory about one session.
func askDirectory(lookup func(context.Context, string, string) ([]string, bool, error)) func(context.Context, *auth.ProviderHold) auth.ProviderAnswer {
	return func(ctx context.Context, hold *auth.ProviderHold) auth.ProviderAnswer {
		account, userDN := hold.Account, hold.Subject
		if account == "" {
			// Another way signed the person in: the directory finds them by name.
			account, userDN = directoryAccount(hold.Subject), ""
		}
		groups, known, err := lookup(ctx, account, userDN)
		switch {
		case errors.Is(err, errLDAPAccountGone):
			return auth.ProviderAnswer{Outcome: auth.AnswerNo, Detail: "The directory has no such account, or it is switched off."}
		case err != nil:
			slog.Warn("the directory could not be asked about a session", slog.String("reason", err.Error()))
			return auth.ProviderAnswer{Outcome: auth.AnswerSilent, Detail: "The directory could not be asked."}
		}
		answer := auth.ProviderAnswer{Outcome: auth.AnswerYes, Claims: auth.Claims{Groups: groups}}
		// A directory asked beside another way says only whether the account is
		// there; its groups are not that way's groups.
		answer.GroupsKnown = known && userDN != ""
		return answer
	}
}
