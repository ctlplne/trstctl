// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// How a revocation ended a provider credential, for the providers that say
// (N3; GitHub App and OAuth tokens, OD-5). An empty method means the provider
// removed the credential itself.
const (
	// RevocationMethodDenyPolicy: a policy the provider enforces denies every
	// request the credential makes, before its native expiry (an AWS STS
	// session denied by an inline policy on its role).
	RevocationMethodDenyPolicy = "deny_policy"
	// RevocationMethodNativeExpiry: nothing ended the credential early; it
	// lapsed at its own expiry.
	RevocationMethodNativeExpiry = "native_expiry"
	// RevocationMethodTokenRevoked: the provider confirmed the token ended
	// when it was presented (GitHub's DELETE /installation/token, or an
	// RFC 7009 revocation endpoint), before its native expiry (OD-5).
	RevocationMethodTokenRevoked = "token_revoked"
)

// MethodRevoker revokes like Provider.Revoke and also names how the credential
// ended.
type MethodRevoker interface {
	RevokeMethod(ctx context.Context, ref string) (string, error)
}

// N3: early revocation of an AWS STS session. STS has no per-session delete,
// but IAM evaluates an explicit Deny in the role's own policies for every
// request a session of the role makes, and aws:userid of an assumed-role
// session is its AssumedRoleId (role ID ":" session name), which names exactly
// one lease's session. Each revoked session gets its own inline policy, so two
// revocations of one role never rewrite a shared document, and the session's
// expiry is in the policy's name, so expired denials are pruned from a listing
// without reading each document.
const (
	awsSTSDenyPolicyPrefix = "trstctl-revoked-"
	// awsSTSDenyClockMargin keeps a denial past the session's expiry by this
	// much, so a clock ahead of AWS's can't prune it while AWS still accepts
	// the session.
	awsSTSDenyClockMargin = 5 * time.Minute
	awsIAMVersion         = "2010-05-08"
)

// AWSSTSDenyPolicyName names the inline role policy that denies one session.
func AWSSTSDenyPolicyName(assumedRoleID string, expiration time.Time) string {
	return awsSTSDenyPolicyPrefix + strconv.FormatInt(expiration.Unix(), 10) + "-" + crypto.SHA256Hex([]byte(assumedRoleID))[:12]
}

// awsSTSDenyPolicyExpiry reads the session expiry from a denial's policy name;
// ok is false for any other policy.
func awsSTSDenyPolicyExpiry(name string) (time.Time, bool) {
	rest, ok := strings.CutPrefix(name, awsSTSDenyPolicyPrefix)
	if !ok {
		return time.Time{}, false
	}
	unix, digest, ok := strings.Cut(rest, "-")
	if !ok || len(digest) != 12 {
		return time.Time{}, false
	}
	seconds, err := strconv.ParseInt(unix, 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0).UTC(), true
}

type awsDenyStatement struct {
	Sid       string                       `json:"Sid"`
	Effect    string                       `json:"Effect"`
	Action    string                       `json:"Action"`
	Resource  string                       `json:"Resource"`
	Condition map[string]map[string]string `json:"Condition"`
}

// awsSTSDenyPolicyDocument denies every action on every resource to the one
// session whose aws:userid is assumedRoleID.
func awsSTSDenyPolicyDocument(assumedRoleID string) (string, error) {
	doc, err := json.Marshal(struct {
		Version   string             `json:"Version"`
		Statement []awsDenyStatement `json:"Statement"`
	}{"2012-10-17", []awsDenyStatement{{
		Sid: "TrstctlRevokedSession", Effect: "Deny", Action: "*", Resource: "*",
		Condition: map[string]map[string]string{"StringEquals": {"aws:userid": assumedRoleID}},
	}}})
	return string(doc), err
}

// RevokeMethod ends the lease's session. Without revoke_with_deny_policy the
// session lapses at its native expiry (ErrAWSSTSSessionActive until then).
// With it, a session that is not past its expiry gets its own inline deny
// policy on the role, read back before the revocation counts, and the role's
// denials of expired sessions are pruned.
func (b *AWSSTSBackend) RevokeMethod(ctx context.Context, ref string) (string, error) {
	now := b.query.now().UTC()
	if !b.denyPolicy {
		if err := CheckAWSSTSExpiration(ref, now); err != nil {
			return "", err
		}
		return RevocationMethodNativeExpiry, nil
	}
	var issued awsSTSRef
	if _, ok := AWSSTSExpiration(ref); !ok || json.Unmarshal([]byte(ref), &issued) != nil {
		return "", errors.New("dynsecret aws-sts: invalid session reference")
	}
	roleName, ok := awsRoleNameFromARN(issued.RoleARN)
	if !ok {
		return "", fmt.Errorf("dynsecret aws-sts: %q is not an IAM role ARN", issued.RoleARN)
	}
	if err := b.verifyDenyRole(ctx, roleName, issued); err != nil {
		return "", err
	}
	b.pruneDenyPolicies(ctx, roleName, now)
	if !now.Before(issued.Expiration.Add(awsSTSDenyClockMargin)) {
		return RevocationMethodNativeExpiry, nil
	}
	name := AWSSTSDenyPolicyName(issued.AssumedRoleID, issued.Expiration)
	doc, err := awsSTSDenyPolicyDocument(issued.AssumedRoleID)
	if err != nil {
		return "", err
	}
	if _, err := b.denyClient().call(ctx, map[string]string{
		"Action": "PutRolePolicy", "Version": awsIAMVersion, "RoleName": roleName,
		"PolicyName": name, "PolicyDocument": doc,
	}); err != nil {
		if b.cutoffWhenFull && errors.Is(err, errAWSIAMLimitExceeded) {
			// N3-L2: the role's inline policies are full.
			if err := b.denyBeforeCutoff(ctx, roleName, issued.RoleARN, awsSTSCutoffFor(issued, now)); err != nil {
				return "", fmt.Errorf("dynsecret aws-sts: role %s's inline policies are full, and the cutoff fallback failed: %w", roleName, err)
			}
			return RevocationMethodDenyPolicy, nil
		}
		return "", fmt.Errorf("dynsecret aws-sts: write the session's deny policy on role %s: %w", roleName, err)
	}
	raw, err := b.denyClient().call(ctx, map[string]string{
		"Action": "GetRolePolicy", "Version": awsIAMVersion, "RoleName": roleName, "PolicyName": name,
	})
	if err != nil {
		return "", fmt.Errorf("dynsecret aws-sts: read back the session's deny policy on role %s: %w", roleName, err)
	}
	if !awsSTSDenyPolicyHolds(raw, issued.AssumedRoleID) {
		return "", fmt.Errorf("dynsecret aws-sts: role %s's policy %s read back without the session's denial", roleName, name)
	}
	return RevocationMethodDenyPolicy, nil
}

// pruneDenyPolicies deletes the role's denials of sessions past their expiry
// (and the clock margin). It is best effort: what it leaves, the next
// revocation of the role prunes.
func (b *AWSSTSBackend) pruneDenyPolicies(ctx context.Context, roleName string, now time.Time) {
	var expired []string
	for marker, pages := "", 0; pages < 20; pages++ {
		params := map[string]string{"Action": "ListRolePolicies", "Version": awsIAMVersion, "RoleName": roleName, "MaxItems": "100"}
		if marker != "" {
			params["Marker"] = marker
		}
		raw, err := b.denyClient().call(ctx, params)
		if err != nil {
			return
		}
		var page struct {
			Result struct {
				Names       []string `xml:"PolicyNames>member"`
				IsTruncated bool     `xml:"IsTruncated"`
				Marker      string   `xml:"Marker"`
			} `xml:"ListRolePoliciesResult"`
		}
		if xml.Unmarshal(raw, &page) != nil {
			return
		}
		for _, name := range page.Result.Names {
			if expiry, ok := awsSTSDenyPolicyExpiry(name); ok && !now.Before(expiry.Add(awsSTSDenyClockMargin)) {
				expired = append(expired, name)
			}
		}
		if !page.Result.IsTruncated || page.Result.Marker == "" {
			break
		}
		marker = page.Result.Marker
	}
	for _, name := range expired {
		if _, err := b.denyClient().call(ctx, map[string]string{
			"Action": "DeleteRolePolicy", "Version": awsIAMVersion, "RoleName": roleName, "PolicyName": name,
		}); err != nil && !errors.Is(err, errAWSIAMMissing) {
			return
		}
	}
}

// awsSTSDenyPolicyHolds reports whether a GetRolePolicy answer holds a
// statement that denies every action on every resource to exactly the session
// assumedRoleID. IAM returns the document URL-encoded (RFC 3986); a document
// that is already JSON is read as it is.
func awsSTSDenyPolicyHolds(raw []byte, assumedRoleID string) bool {
	var answer struct {
		Result struct {
			Document string `xml:"PolicyDocument"`
		} `xml:"GetRolePolicyResult"`
	}
	if xml.Unmarshal(raw, &answer) != nil {
		return false
	}
	doc := strings.TrimSpace(answer.Result.Document)
	if !json.Valid([]byte(doc)) {
		decoded, err := url.PathUnescape(doc)
		if err != nil || !json.Valid([]byte(decoded)) {
			return false
		}
		doc = decoded
	}
	var policy struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(doc), &policy) != nil {
		return false
	}
	var statements []json.RawMessage
	if json.Unmarshal(policy.Statement, &statements) != nil {
		statements = []json.RawMessage{policy.Statement}
	}
	for _, rawStatement := range statements {
		var s struct {
			Effect    string                                `json:"Effect"`
			Action    json.RawMessage                       `json:"Action"`
			Resource  json.RawMessage                       `json:"Resource"`
			Condition map[string]map[string]json.RawMessage `json:"Condition"`
		}
		if json.Unmarshal(rawStatement, &s) != nil || s.Effect != "Deny" ||
			!awsPolicyValuesAre(s.Action, "*") || !awsPolicyValuesAre(s.Resource, "*") || len(s.Condition) != 1 {
			continue
		}
		for operator, keys := range s.Condition {
			if operator != "StringEquals" || len(keys) != 1 {
				continue
			}
			for key, values := range keys {
				if strings.EqualFold(key, "aws:userid") && awsPolicyValuesAre(values, assumedRoleID) {
					return true
				}
			}
		}
	}
	return false
}

// awsPolicyValuesAre reports whether a policy element (a string or a list of
// strings) is exactly the one value want.
func awsPolicyValuesAre(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var list []string
	return json.Unmarshal(raw, &list) == nil && len(list) == 1 && list[0] == want
}

// denyClient signs the denials: the denial credential when one is set
// (N3-L1), else the issuing credential.
func (b *AWSSTSBackend) denyClient() *AWSIAMBackend {
	if b.deny != nil {
		return b.deny
	}
	return b.iam
}

// verifyDenyRole proves that the role the denial credential reaches by name is
// the role the lease's session was issued for (N0034). IAM's role-policy calls
// take a role name and no account, so they act on the role of that name in the
// denial credential's own account; a lease for a same-named role in another
// account would otherwise be recorded as denied while its session stayed
// valid. Every write or delete by role name (the inline denial, the cutoff
// fallback and pruning) runs only after this passes. First the denial
// credential's account must match every bound role's (once, cached), then
// iam:GetRole must return the lease's role ARN and the role ID that is the
// first part of the session's assumed-role ID.
func (b *AWSSTSBackend) verifyDenyRole(ctx context.Context, roleName string, issued awsSTSRef) error {
	if err := b.checkDenyAccount(ctx, issued.RoleARN); err != nil {
		return err
	}
	raw, err := b.denyClient().call(ctx, map[string]string{"Action": "GetRole", "Version": awsIAMVersion, "RoleName": roleName})
	if err != nil {
		return fmt.Errorf("dynsecret aws-sts: look up role %s before denying its session: %w", roleName, err)
	}
	var answer struct {
		ARN string `xml:"GetRoleResult>Role>Arn"`
		ID  string `xml:"GetRoleResult>Role>RoleId"`
	}
	if err := xml.Unmarshal(raw, &answer); err != nil {
		return fmt.Errorf("dynsecret aws-sts: decode GetRole for role %s: %w", roleName, err)
	}
	wantID, _, _ := strings.Cut(issued.AssumedRoleID, ":")
	if answer.ARN == "" || answer.ID == "" || wantID == "" || answer.ARN != issued.RoleARN || answer.ID != wantID {
		return fmt.Errorf("dynsecret aws-sts: the denial credential's role %s is not the lease's role %s (a same-named role in another account or a replaced role); the session is not denied", roleName, issued.RoleARN)
	}
	return nil
}

// checkDenyAccount requires the denial credential's AWS account to be the
// account of every bound role and of the lease's role (N0034). It is done
// lazily at the first revocation, not at provider start (start-up makes no AWS
// calls), and a successful answer is cached for the provider's life; a failed
// lookup is not cached, so the revocation stays pending and retries.
func (b *AWSSTSBackend) checkDenyAccount(ctx context.Context, leaseRoleARN string) error {
	b.denyAccountMu.Lock()
	account := b.denyAccount
	b.denyAccountMu.Unlock()
	if account == "" {
		raw, err := b.denyIdentity().callService(ctx, map[string]string{"Action": "GetCallerIdentity", "Version": "2011-06-15"}, awsSTSService)
		if err != nil {
			return fmt.Errorf("dynsecret aws-sts: identify the denial credential's account: %w", err)
		}
		var identity struct {
			Account string `xml:"GetCallerIdentityResult>Account"`
		}
		if err := xml.Unmarshal(raw, &identity); err != nil || identity.Account == "" {
			return errors.New("dynsecret aws-sts: the denial credential's account could not be read from GetCallerIdentity")
		}
		account = identity.Account
		b.denyAccountMu.Lock()
		b.denyAccount = account
		b.denyAccountMu.Unlock()
	}
	for _, arn := range append([]string{leaseRoleARN}, mapValues(b.roleARNs)...) {
		if got, ok := awsRoleAccount(arn); !ok || got != account {
			return fmt.Errorf("dynsecret aws-sts: revoke_with_deny_policy needs the denial credential (account %s) and every bound role in one account, but %q is in account %q; the IAM role-policy API names a role without its account", account, arn, got)
		}
	}
	return nil
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// awsRoleAccount is the account ID of an IAM role ARN.
func awsRoleAccount(arn string) (string, bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || parts[4] == "" {
		return "", false
	}
	return parts[4], true
}

// denyIdentity signs the denial credential's STS calls: its own STS client
// when a denial credential is set, else the issuing credential's.
func (b *AWSSTSBackend) denyIdentity() *AWSIAMBackend {
	if b.denySTS != nil {
		return b.denySTS
	}
	return b.query
}

// awsSTSCutoffSkew keeps the cutoff clear of clock skew between the control
// plane and AWS (N0176).
const awsSTSCutoffSkew = 30 * time.Second

// awsSTSCutoffFor is the aws:TokenIssueTime cutoff that must cover the revoked
// session: later than both the local clock and the session's AWS-side issue
// time (Expiration minus the requested duration), plus a skew margin.
func awsSTSCutoffFor(ref awsSTSRef, now time.Time) time.Time {
	cutoff := now
	if ref.DurationSeconds > 0 {
		if issue := ref.Expiration.Add(-time.Duration(ref.DurationSeconds) * time.Second); issue.After(cutoff) {
			cutoff = issue
		}
	}
	return cutoff.Add(awsSTSCutoffSkew)
}
