// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
)

// The plain causes of a host renewal job that did not complete (A36). They
// are a closed set read from the control plane's own records: the closed
// error class of the job's certificate authority request, or whether a
// certificate was signed for it. Text an agent reported never becomes one.
const (
	RenewalCauseCAValidation     = "The certificate authority could not validate the domain: its order or DNS-01 challenge failed. The renewal retries on its own once validation can succeed."
	RenewalCauseNoDNS01Provider  = "No DNS-01 provider covers this name, so the certificate authority cannot validate it. Add one for its zone, then retry the renewal."
	RenewalCauseCAAccount        = "The ACME account at the certificate authority could not be set up."
	RenewalCauseCAFinalize       = "The certificate authority refused to finalize the new certificate."
	RenewalCauseNoCertificate    = "There is no certificate to renew: none that is still valid is on record for this site. It keeps what it serves. Issue a new certificate for this destination, or retire the identity."
	RenewalCauseProfileRefused   = "The certificate profile refuses this certificate, so the job ended without retrying: the audit log's profile decision names the rule. Change the profile or the request, then retry the renewal."
	RenewalCauseCAUnconfirmed    = "An earlier attempt left an unconfirmed result at the certificate authority, so this job cannot finish. The renewal starts again on its own; Retry renewal starts it now."
	RenewalCauseCADidNotIssue    = "The certificate authority did not issue the new certificate. The renewal retries on its own while the authority is unavailable."
	RenewalCauseEnded            = "The attempt was ended before the certificate authority answered. Retry the renewal to start a new one."
	RenewalCauseIssuedNotServing = "The new certificate was issued, but the endpoint is not serving it: the host did not install it, or the endpoint did not present it when checked."
	RenewalCauseHostConfigTest   = "The new certificate was issued, but the service's configuration test refused it before activation, so the host kept serving its current certificate. Run the service's own configuration test on the host (for NGINX, nginx -t) to see what it refuses and fix that; the renewal then retries on its own, or choose Retry renewal."
	RenewalCauseHostReload       = "The new certificate was issued, but the service's reload command failed, so the host kept its current certificate. Check the service and its reload action on the host, then retry the renewal."
	RenewalCauseHostSignIn       = "The new certificate was issued, but the service's management interface on the host refused the password of the reload action, so the host kept its current certificate. Trying too often can lock that account, so the agent waits 5, then 15, then 60 minutes between tries. Correct the password file on the host; the agent then tries at once."
	RenewalCauseHostWriteRefused = "The new certificate was issued, but the host refused to write it to the destination's paths. Check the directories the host profile allows, then retry the renewal."
	RenewalCauseHostSlotBusy     = "The host still holds the key of an earlier renewal for this destination, so this renewal stopped before creating its own key. Retry the renewal: trstctl ends the stuck job and tells the host which earlier keys it may release."
	RenewalCauseHostKeyLost      = "The host no longer holds the key this renewal job started with, and it will not create a second key for the same job. Retry the renewal to start a new job."
	RenewalCauseHostCertExpired  = "The certificate signed for this renewal expired before the host could install it, so the host kept its current certificate. The renewal starts again on its own; Retry renewal starts it now. If this repeats, compare the host's clock with the control plane's."
	RenewalCauseNotSigned        = "The host's request for the new certificate was not signed. Check that the signer is running and ready (/readyz names it); the renewal retries on its own once it answers. If the signer is ready, the control plane's log says why, in its line \"host certificate request was not signed\"."
	RenewalCauseNamesRefused     = "Tenants share the built-in issuing CA, and the deployment operator has not assigned this name to the tenant (ca.tenant_dns_namespaces). Ask for the name, or issue the certificate from a private or an external CA; the renewal then retries on its own."
	RenewalCauseSignerAway       = "The signer does not answer, so the new certificate waits for it. Check trstctl-signer (System health and /readyz name it); the renewal goes on by itself once the signer answers."
	RenewalCauseEventLogAway     = "The event log does not answer, so the new certificate waits for it. Check NATS (System health and /readyz name it); the renewal goes on by itself once the log answers."
)

// renewalCauseRefusedBy is RenewalCauseProfileRefused with the rule that refused the
// renewal, as the audited profile decision recorded it.
func renewalCauseRefusedBy(rule string) string {
	rule = strings.TrimRight(strings.TrimSpace(rule), ".")
	return "The certificate profile refuses this certificate, so the job ended without retrying. The rule: " + rule +
		". Change the profile or the request, then retry the renewal."
}

// withRefusingRuleTx names the rule in a profile refusal's cause. Any other cause, and
// a refusal for which no rule was recorded, is returned as it is.
func withRefusingRuleTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, cause string) (string, error) {
	if cause != RenewalCauseProfileRefused {
		return cause, nil
	}
	var rule string
	err := tx.QueryRow(ctx, `SELECT COALESCE(profile_refusal ->> 'reason', '') FROM identities
		WHERE tenant_id = $1 AND id = $2`, tenantID, identityID).Scan(&rule)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && rule == "" {
		return cause, nil
	}
	if err != nil {
		return "", err
	}
	return renewalCauseRefusedBy(rule), nil
}

// renewalCauseForCAClass maps a certificate authority request's closed
// last_error class to its plain cause.
func renewalCauseForCAClass(class string) string {
	switch class {
	case "external_ca_order_failed":
		return RenewalCauseCAValidation
	case "external_ca_dns01_unconfigured":
		return RenewalCauseNoDNS01Provider
	case "external_ca_account_failed":
		return RenewalCauseCAAccount
	case "external_ca_finalize_failed":
		return RenewalCauseCAFinalize
	case "external_ca_idempotency_failed":
		return RenewalCauseCAUnconfirmed
	case "certificate_profile_refused":
		return RenewalCauseProfileRefused
	case NoRenewalCertificateClass:
		return RenewalCauseNoCertificate
	case BuiltInCANamesRefusedClass:
		return RenewalCauseNamesRefused
	case SignerUnavailableClass:
		return RenewalCauseSignerAway
	case EventLogUnavailableClass:
		return RenewalCauseEventLogAway
	case OutboxLastErrorSupersededByRetry, OutboxLastErrorOperatorCancelled, OutboxLastErrorHeldForAcknowledgment:
		return RenewalCauseEnded
	}
	return RenewalCauseCADidNotIssue
}

// hostRenewalFailureCauseTx is the plain cause of jobID not completing. When the CA's side
// was the cause, authority names that CA.
func hostRenewalFailureCauseTx(ctx context.Context, tx pgx.Tx, tenantID string, jobID int64) (cause, authority string, err error) {
	job := strconv.FormatInt(jobID, 10)
	var status, class, key, authorityID string
	// An order that the CA answered, or whose answer was lost, keeps its claim: its further
	// attempts end before they reach the CA.
	var held bool
	err = tx.QueryRow(ctx,
		`SELECT status, COALESCE(last_error, ''), idempotency_key, COALESCE(convert_from(payload, 'UTF8')::jsonb ->> 'authority_id', ''),
		        status <> 'processing' AND EXISTS (SELECT 1 FROM idempotency_keys k
		          WHERE k.tenant_id = $1 AND k.key = 'external-ca.issue:' || idempotency_key AND k.status = 'pending')
		   FROM outbox
		  WHERE tenant_id = $1 AND destination = 'external-ca.issue'
		    AND split_part(idempotency_key, ':', 1) = 'agentcsr'
		    AND (split_part(idempotency_key, ':', 2) = $2
		      OR (split_part(idempotency_key, ':', 2) = 'v2' AND split_part(idempotency_key, ':', 3) = $3::text))
		  ORDER BY id DESC LIMIT 1`, tenantID, job, agentCSRRefArg(tenantID, jobID)).Scan(&status, &class, &key, &authorityID, &held)
	switch {
	case err == nil && status == "delivered":
		cause, err = hostInstallFailureCauseTx(ctx, tx, tenantID, jobID)
		return cause, "", err
	case err == nil:
		outage, err := caOutageTx(ctx, tx, tenantID, authorityID, key)
		if err != nil || outage == nil {
			return renewalCauseForCAClass(class), "", err
		}
		outage.held = held
		cause, err = outage.sentenceTx(ctx, tx, tenantID, jobID, time.Now())
		return cause, outage.authority, err
	case !errors.Is(err, pgx.ErrNoRows):
		return "", "", err
	}
	var signed bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM certificates
		   WHERE tenant_id = $1 AND split_part(issuance_idempotency_key, ':', 1) = 'agentcsr'
		     AND (split_part(issuance_idempotency_key, ':', 2) = $2
		       OR (split_part(issuance_idempotency_key, ':', 2) = 'v2'
		           AND split_part(issuance_idempotency_key, ':', 3) = $3::text)))`, tenantID, job, agentCSRRefArg(tenantID, jobID)).Scan(&signed); err != nil {
		return "", "", err
	}
	if signed {
		cause, err = hostInstallFailureCauseTx(ctx, tx, tenantID, jobID)
		return cause, "", err
	}
	phrase, err := latestHostFailurePhraseTx(ctx, tx, tenantID, jobID)
	if err != nil {
		return "", "", err
	}
	if old, err := oldHostAgentTx(ctx, tx, tenantID, jobID, phrase); err != nil {
		return "", "", err
	} else if old != nil {
		return old.cause(), "", nil
	}
	switch phrase {
	case transport.HostRenewSlotBusyDetail:
		return RenewalCauseHostSlotBusy, "", nil
	case transport.HostRenewNoRetainedKeyDetail:
		return RenewalCauseHostKeyLost, "", nil
	case transport.HostRenewCertificateExpiredDetail:
		return RenewalCauseHostCertExpired, "", nil
	default:
		return RenewalCauseNotSigned, "", nil
	}
}

// latestHostFailurePhraseTx returns the closed phrase the host reported for the
// job's newest failed attempt, or "" when there is none. Callers only compare
// it with known phrases; it is never shown.
func latestHostFailurePhraseTx(ctx context.Context, tx pgx.Tx, tenantID string, jobID int64) (string, error) {
	var detail string
	err := tx.QueryRow(ctx,
		`SELECT detail FROM connector_delivery_receipts
		  WHERE tenant_id = $1 AND outbox_id = $2 AND reason = $3
		  ORDER BY updated_at DESC, id DESC LIMIT 1`, tenantID, jobID, AgentFailureReported).Scan(&detail)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	_, reported, _ := strings.Cut(detail, "; delivery is not confirmed: ")
	phrase, _ := transport.SplitHostDetail(reported)
	return phrase, nil
}

// latestHostDetailLineTx returns the first line of detail the host added to the
// job's newest failed attempt, or "".
func latestHostDetailLineTx(ctx context.Context, tx pgx.Tx, tenantID string, jobID int64) (string, error) {
	var detail string
	err := tx.QueryRow(ctx,
		`SELECT detail FROM connector_delivery_receipts
		  WHERE tenant_id = $1 AND outbox_id = $2 AND reason = $3
		  ORDER BY updated_at DESC, id DESC LIMIT 1`, tenantID, jobID, AgentFailureReported).Scan(&detail)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if _, lines := transport.SplitHostDetail(detail); len(lines) > 0 {
		return lines[0], nil
	}
	return "", nil
}

// hostInstallFailureCauseTx names why a signed certificate is not served when
// the host reported one of its closed install phrases for the job: any other
// report keeps the general cause. The first line of the host's detail follows a
// recognized phrase's cause, marked as the host's words; text with any other
// report is never shown.
func hostInstallFailureCauseTx(ctx context.Context, tx pgx.Tx, tenantID string, jobID int64) (string, error) {
	phrase, err := latestHostFailurePhraseTx(ctx, tx, tenantID, jobID)
	if err != nil {
		return "", err
	}
	cause := RenewalCauseIssuedNotServing
	switch phrase {
	case transport.RenewInstallFailedConfigTest:
		cause = RenewalCauseHostConfigTest
	case transport.HostRenewCertificateExpiredDetail:
		cause = RenewalCauseHostCertExpired
	case transport.HostRenewNoRetainedKeyDetail:
		cause = RenewalCauseHostKeyLost
	case transport.RenewInstallFailedReload:
		cause = RenewalCauseHostReload
	case transport.RenewInstallSignInRefused:
		cause = RenewalCauseHostSignIn
	case transport.RenewInstallRefusedWrite:
		cause = RenewalCauseHostWriteRefused
	}
	if cause == RenewalCauseIssuedNotServing && phrase != transport.RenewInstallFailed {
		return cause, nil
	}
	line, err := latestHostDetailLineTx(ctx, tx, tenantID, jobID)
	if err != nil || line == "" {
		return cause, err
	}
	return cause + " The host reported: " + strings.TrimRight(line, ".") + ".", nil
}

// HostRenewalFailure is the newest host renewal attempt of an identity that
// did not complete, with its plain cause.
type HostRenewalFailure struct {
	JobID   int64
	Attempt int
	Cause   string
	// UnavailableCA names the outside CA whose outage is the cause, so that its
	// connection can be tested from here.
	UnavailableCA string
	// ReplaceAgent is set when only replacing the host's old agent helps.
	ReplaceAgent *OldHostAgent
}

// LatestRenewalFailure is why the identity's renewal did not end with a certificate: the
// newest host job that did not complete, or else the newest renewal the control plane signs
// itself. With waiting it is only the latter and only while it waits for the signer or the
// event log. found is false when nothing of that kind is recorded.
func (s *Store) LatestRenewalFailure(ctx context.Context, tenantID, identityID string, waiting bool) (HostRenewalFailure, bool, error) {
	if !waiting {
		if host, found, err := s.LatestHostRenewalFailure(ctx, tenantID, identityID); err != nil || found {
			return host, found, err
		}
	}
	var out HostRenewalFailure
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var class string
		if err := tx.QueryRow(ctx,
			`SELECT id, attempts, COALESCE(last_error, '') FROM outbox
			  WHERE tenant_id = $1 AND destination = 'ca.renew' AND delivered_at IS NULL AND attempts >= 1
			    AND convert_from(payload, 'UTF8')::jsonb ->> 'identity_id' = $2
			    AND (NOT $3 OR last_error = ANY($4))
			  ORDER BY id DESC LIMIT 1`, tenantID, identityID, waiting, OwnOutageClasses()).Scan(&out.JobID, &out.Attempt, &class); err != nil {
			return err
		}
		var err error
		out.Cause, err = withRefusingRuleTx(ctx, tx, tenantID, identityID, renewalCauseForCAClass(class))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return HostRenewalFailure{}, false, nil
	}
	if err != nil {
		return HostRenewalFailure{}, false, err
	}
	return out, true, nil
}

// LatestHostRenewalFailure reads the identity's newest host renewal job that
// was attempted and did not complete. found is false when it has none.
func (s *Store) LatestHostRenewalFailure(ctx context.Context, tenantID, identityID string) (HostRenewalFailure, bool, error) {
	var out HostRenewalFailure
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`SELECT id, claim_attempts FROM outbox
			  WHERE tenant_id = $1 AND destination = 'endpoint.renew'
			    AND delivered_at IS NULL AND claim_attempts >= 1 AND attempts >= 1
			    AND convert_from(payload, 'UTF8')::jsonb ->> 'identity_id' = $2
			  ORDER BY id DESC LIMIT 1`, tenantID, identityID).Scan(&out.JobID, &out.Attempt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.Cause, out.UnavailableCA, err = hostRenewalFailureCauseTx(ctx, tx, tenantID, out.JobID)
		if err == nil {
			out.Cause, err = withRefusingRuleTx(ctx, tx, tenantID, identityID, out.Cause)
		}
		if err == nil {
			var phrase string
			if phrase, err = latestHostFailurePhraseTx(ctx, tx, tenantID, out.JobID); err == nil {
				out.ReplaceAgent, err = oldHostAgentTx(ctx, tx, tenantID, out.JobID, phrase)
			}
		}
		found = err == nil
		return err
	})
	return out, found, err
}
