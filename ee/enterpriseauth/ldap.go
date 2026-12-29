// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	ldap "github.com/go-ldap/ldap/v3"

	"trstctl.com/trstctl/internal/auth"
)

// LDAPVerifier authenticates a human user by LDAP simple bind, then normalizes
// the directory result into auth.Claims so the existing tenant mapper can bind
// directory groups to trstctl tenants and roles.
type LDAPVerifier struct {
	URL string
	// CAPEM and StartTLS protect the directory connection (ldapTrust).
	CAPEM    []byte
	StartTLS bool

	UserDNTemplate   string
	BindDN           string
	BindPassword     []byte
	UserSearchBaseDN string
	UserFilter       string

	GroupSearchBaseDN  string
	GroupFilter        string
	GroupNameAttribute string
	EmailAttribute     string

	Timeout time.Duration
	// PasswordChangeMode selects how ChangePassword writes the new password
	// (A81): config.LDAPPasswordChangeExop or LDAPPasswordChangeActiveDirectory.
	PasswordChangeMode string
	// NestedGroups expands membership transitively (A82). Mode "" disables;
	// "recursive" walks parents through NestedGroupFilter ({group_dn}) up to
	// NestedMaxDepth; "in_chain" uses Active Directory's matching rule.
	NestedGroupsMode  string
	NestedMaxDepth    int
	NestedGroupFilter string
}

// adMatchingRuleInChain is LDAP_MATCHING_RULE_IN_CHAIN: Active Directory
// evaluates transitive membership server-side.
const adMatchingRuleInChain = "1.2.840.113556.1.4.1941"

// inChainGroupFilter asks the directory for every group the user is a member
// of transitively.
func inChainGroupFilter(userDN string) string {
	return "(member:" + adMatchingRuleInChain + ":=" + ldap.EscapeFilter(userDN) + ")"
}

// LDAPPasswordRefusedError is a directory's refusal of a new password (its
// policy: history, length, complexity, minimum age); Reason is the
// directory's own wording, safe to show the user.
type LDAPPasswordRefusedError struct{ Reason string }

func (e *LDAPPasswordRefusedError) Error() string {
	return "auth: the directory refused the new password: " + e.Reason
}

// Verify binds the supplied username/password to LDAP, reads the user's email
// and groups, and returns auth.Claims. The password belongs to the caller; Verify
// never stores it and rejects empty passwords so an LDAP unauthenticated bind
// cannot become a login.
func (v LDAPVerifier) Verify(ctx context.Context, username string, password []byte) (auth.Claims, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return auth.Claims{}, errors.New("auth: LDAP username is required")
	}
	if len(password) == 0 {
		return auth.Claims{}, errors.New("auth: LDAP password is required")
	}
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	conn, err := dialLDAPWithTrust(v.URL, timeout, ldapTrust{CAPEM: v.CAPEM, StartTLS: v.StartTLS})
	if err != nil {
		return auth.Claims{}, fmt.Errorf("auth: LDAP dial: %w", err)
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(timeout)
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return auth.Claims{}, err
		}
	}

	userDN, email, err := v.resolveUser(conn, username)
	if err != nil {
		return auth.Claims{}, err
	}
	if err := bindUser(conn, userDN, password); err != nil {
		if errors.Is(err, auth.ErrPasswordChangeRequired) {
			return auth.Claims{}, err
		}
		// The directory's answer (for example result 49 with an Active
		// Directory data code) stays in the operator log, never in the
		// response to the person signing in.
		return auth.Claims{}, fmt.Errorf("auth: LDAP bind failed: %w", err)
	}
	if v.BindDN != "" {
		if err := bind(conn, v.BindDN, v.BindPassword); err != nil {
			return auth.Claims{}, fmt.Errorf("auth: LDAP service rebind for group lookup: %w", err)
		}
	}
	if strings.TrimSpace(v.UserDNTemplate) != "" {
		// A successful simple bind proves the password, but not the spelling
		// of the DN the caller supplied. LDAP can bind ALICE to alice while
		// our member, offboarding and dual-control fences compare subjects
		// exactly. Read the bound entry and use the directory's DN everywhere.
		userDN, email, err = v.lookupCanonicalUser(conn, userDN)
		if err != nil {
			return auth.Claims{}, err
		}
	}
	if email == "" {
		email = v.lookupUserEmail(conn, userDN)
	}
	groups, err := v.lookupGroups(conn, username, userDN)
	if err != nil {
		return auth.Claims{}, err
	}
	return auth.Claims{
		Subject: userDN,
		Email:   email,
		Issuer:  "ldap:" + v.URL,
		Method:  "ldap",
		Groups:  groups,
	}, nil
}

func (v LDAPVerifier) lookupCanonicalUser(conn *ldap.Conn, boundDN string) (string, string, error) {
	req := ldap.NewSearchRequest(boundDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 5, false,
		"(objectClass=*)", uniqueNonEmpty("dn", v.EmailAttribute), nil)
	req.EnforceSizeLimit = true
	res, err := conn.Search(req)
	if err != nil || len(res.Entries) != 1 || strings.TrimSpace(res.Entries[0].DN) == "" {
		return "", "", errors.New("auth: LDAP bound entry could not be resolved to a directory identity")
	}
	entry := res.Entries[0]
	return entry.DN, entry.GetAttributeValue(v.EmailAttribute), nil
}

func (v LDAPVerifier) resolveUser(conn *ldap.Conn, username string) (dn string, email string, err error) {
	if strings.TrimSpace(v.UserDNTemplate) != "" {
		return strings.ReplaceAll(v.UserDNTemplate, "{username}", ldap.EscapeDN(username)), "", nil
	}
	if v.BindDN != "" {
		if err := bind(conn, v.BindDN, v.BindPassword); err != nil {
			return "", "", fmt.Errorf("auth: LDAP service bind: %w", err)
		}
	}
	filter := ldapTemplate(v.UserFilter, username, "")
	attrs := uniqueNonEmpty("dn", v.EmailAttribute)
	req := ldap.NewSearchRequest(v.UserSearchBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 5, false, filter, attrs, nil)
	req.EnforceSizeLimit = true
	res, err := conn.Search(req)
	if err != nil {
		return "", "", fmt.Errorf("auth: LDAP user search: %w", err)
	}
	if len(res.Entries) != 1 {
		return "", "", fmt.Errorf("auth: LDAP user search returned %d entries", len(res.Entries))
	}
	entry := res.Entries[0]
	return entry.DN, entry.GetAttributeValue(v.EmailAttribute), nil
}

func (v LDAPVerifier) lookupUserEmail(conn *ldap.Conn, userDN string) string {
	if strings.TrimSpace(v.EmailAttribute) == "" {
		return ""
	}
	req := ldap.NewSearchRequest(userDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 5, false, "(objectClass=*)", []string{v.EmailAttribute}, nil)
	req.EnforceSizeLimit = true
	res, err := conn.Search(req)
	if err != nil || len(res.Entries) == 0 {
		return ""
	}
	return res.Entries[0].GetAttributeValue(v.EmailAttribute)
}

func (v LDAPVerifier) lookupGroups(conn *ldap.Conn, username, userDN string) ([]string, error) {
	if strings.TrimSpace(v.GroupSearchBaseDN) == "" || strings.TrimSpace(v.GroupFilter) == "" {
		return nil, nil
	}
	attr := v.GroupNameAttribute
	if strings.TrimSpace(attr) == "" {
		attr = "cn"
	}
	filter := ldapTemplate(v.GroupFilter, username, userDN)
	mode := strings.ToLower(strings.TrimSpace(v.NestedGroupsMode))
	if mode == "in_chain" {
		filter = inChainGroupFilter(userDN)
	}
	req := ldap.NewSearchRequest(v.GroupSearchBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 100, 5, false, filter, []string{attr}, nil)
	req.EnforceSizeLimit = true
	res, err := conn.Search(req)
	if err != nil {
		return nil, fmt.Errorf("auth: LDAP group search: %w", err)
	}
	seen := map[string]struct{}{}
	var groups []string
	add := func(s string) bool {
		s = strings.TrimSpace(s)
		if s == "" {
			return false
		}
		if _, ok := seen[s]; ok {
			return false
		}
		seen[s] = struct{}{}
		groups = append(groups, s)
		return true
	}
	var frontier []string
	for _, entry := range res.Entries {
		if add(entry.DN) {
			frontier = append(frontier, entry.DN)
		}
		for _, value := range ldapGroupNameValues(attr, entry.GetAttributeValues(attr)) {
			add(value)
		}
	}
	if mode != "recursive" {
		return groups, nil
	}
	// A82: walk parent groups breadth-first, bounded by depth and by the
	// seen set, so a membership cycle in the directory cannot loop.
	depth := v.NestedMaxDepth
	if depth <= 0 {
		depth = 5
	}
	parentFilter := strings.TrimSpace(v.NestedGroupFilter)
	if parentFilter == "" {
		parentFilter = "(member={group_dn})"
	}
	for level := 0; level < depth && len(frontier) > 0; level++ {
		var next []string
		for _, groupDN := range frontier {
			req := ldap.NewSearchRequest(v.GroupSearchBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 100, 5, false,
				strings.ReplaceAll(parentFilter, "{group_dn}", ldap.EscapeFilter(groupDN)), []string{attr}, nil)
			req.EnforceSizeLimit = true
			parents, err := conn.Search(req)
			if err != nil {
				return nil, fmt.Errorf("auth: LDAP nested group search: %w", err)
			}
			for _, entry := range parents.Entries {
				if add(entry.DN) {
					next = append(next, entry.DN)
				}
				for _, value := range ldapGroupNameValues(attr, entry.GetAttributeValues(attr)) {
					add(value)
				}
			}
		}
		frontier = next
	}
	return groups, nil
}

// ldapGroupNameValues drops name-attribute values that are shaped like a
// distinguished name. Entry DNs and name values share one list of groups, so a
// group whose name attribute reads like another group's DN could otherwise
// satisfy a tenant mapping written as that DN (C0209). A directory whose name
// attribute is the distinguished name itself keeps its values.
func ldapGroupNameValues(attr string, values []string) []string {
	if strings.EqualFold(strings.TrimSpace(attr), "distinguishedName") {
		return values
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if strings.Contains(value, "=") {
			continue
		}
		out = append(out, value)
	}
	return out
}

func bind(conn *ldap.Conn, dn string, password []byte) error {
	if len(password) == 0 {
		return errors.New("empty LDAP bind password")
	}
	return conn.Bind(dn, string(password))
}

func ldapTemplate(tmpl, username, userDN string) string {
	out := strings.ReplaceAll(tmpl, "{username}", ldap.EscapeFilter(username))
	out = strings.ReplaceAll(out, "{user_dn}", ldap.EscapeFilter(userDN))
	return out
}

func uniqueNonEmpty(values ...string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || v == "dn" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// bindUser binds as the user with the password-policy control attached, so a
// correct but expired credential (OpenLDAP ppolicy: passwordExpired or
// changeAfterReset; Active Directory: "data 773" must-change or "data 532"
// expired in the diagnostic) surfaces as ErrPasswordChangeRequired rather than
// as a plain refusal (A81).
func bindUser(conn *ldap.Conn, dn string, password []byte) error {
	if len(password) == 0 {
		return errors.New("empty LDAP bind password")
	}
	result, err := conn.SimpleBind(&ldap.SimpleBindRequest{
		Username: dn, Password: string(password), Controls: []ldap.Control{ldap.NewControlBeheraPasswordPolicy()},
	})
	if err != nil {
		if ldapPasswordChangeRequired(err, nil) {
			return auth.ErrPasswordChangeRequired
		}
		return err
	}
	if result != nil && ldapPasswordChangeRequired(nil, result.Controls) {
		return auth.ErrPasswordChangeRequired
	}
	return nil
}

// ldapPasswordChangeRequired classifies a bind outcome.
func ldapPasswordChangeRequired(err error, controls []ldap.Control) bool {
	if err != nil {
		var ldapErr *ldap.Error
		if errors.As(err, &ldapErr) && ldapErr.ResultCode == ldap.LDAPResultInvalidCredentials {
			text := ldapErr.Err.Error()
			if strings.Contains(text, "data 773") || strings.Contains(text, "data 532") {
				return true
			}
		}
		return false
	}
	for _, control := range controls {
		if policy, ok := control.(*ldap.ControlBeheraPasswordPolicy); ok {
			// Behera error codes: 0 passwordExpired, 2 changeAfterReset.
			if policy.Error == 0 || policy.Error == 2 {
				return true
			}
		}
	}
	return false
}

// ChangePassword proves the current password by binding as the user, then
// changes it the way the directory expects (A81). A wrong current password is
// a plain bind failure; the directory's refusal of the new password comes
// back as LDAPPasswordRefusedError with its reason.
func (v LDAPVerifier) ChangePassword(ctx context.Context, username string, current, next []byte) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("auth: LDAP username is required")
	}
	if len(current) == 0 || len(next) == 0 {
		return errors.New("auth: current and new passwords are required")
	}
	if string(current) == string(next) {
		return &LDAPPasswordRefusedError{Reason: "the new password must differ from the current one"}
	}
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	conn, err := dialLDAPWithTrust(v.URL, timeout, ldapTrust{CAPEM: v.CAPEM, StartTLS: v.StartTLS})
	if err != nil {
		return fmt.Errorf("auth: LDAP dial: %w", err)
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(timeout)
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	userDN, _, err := v.resolveUser(conn, username)
	if err != nil {
		return err
	}
	if err := conn.Bind(userDN, string(current)); err != nil {
		var ldapErr *ldap.Error
		if errors.As(err, &ldapErr) && ldapErr.ResultCode == ldap.LDAPResultInvalidCredentials && !ldapPasswordChangeRequired(err, nil) {
			return errors.New("auth: LDAP bind failed")
		}
		if !ldapPasswordChangeRequired(err, nil) {
			return fmt.Errorf("auth: LDAP bind: %w", err)
		}
		// An expired credential still binds for the change on directories
		// that grant it; Active Directory does not, which is its policy.
	}
	switch strings.ToLower(strings.TrimSpace(v.PasswordChangeMode)) {
	case "", "exop":
		_, err = conn.PasswordModify(ldap.NewPasswordModifyRequest("", string(current), string(next)))
	case "active_directory":
		modify := ldap.NewModifyRequest(userDN, nil)
		modify.Delete("unicodePwd", []string{string(adPasswordValue(current))})
		modify.Add("unicodePwd", []string{string(adPasswordValue(next))})
		err = conn.Modify(modify)
	default:
		return fmt.Errorf("auth: unknown LDAP password change mode %q", v.PasswordChangeMode)
	}
	if err != nil {
		return classifyPasswordChangeError(err)
	}
	return nil
}

func classifyPasswordChangeError(err error) error {
	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) {
		switch ldapErr.ResultCode {
		case ldap.LDAPResultConstraintViolation, ldap.LDAPResultUnwillingToPerform, ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultInvalidCredentials:
			reason := strings.TrimSpace(ldapErr.Err.Error())
			if reason == "" {
				reason = ldap.LDAPResultCodeMap[ldapErr.ResultCode]
			}
			return &LDAPPasswordRefusedError{Reason: reason}
		}
	}
	return fmt.Errorf("auth: LDAP password change: %w", err)
}

// adPasswordValue encodes a password the way Active Directory's unicodePwd
// attribute expects: the password in double quotes, as UTF-16LE.
func adPasswordValue(password []byte) []byte {
	quoted := utf16.Encode([]rune(`"` + string(password) + `"`))
	out := make([]byte, 0, 2*len(quoted))
	for _, unit := range quoted {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}
