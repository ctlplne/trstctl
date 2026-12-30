// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// revocation compare reads the last CRL that something outside trstctl still
// holds and lists the revocations that this installation lost, for example in a
// restore from an older backup. With --apply it revokes those certificates again.

const maxCRLBytes = 64 << 20

func revocationCompareUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli revocation compare --crl <file or URL> [--ca-cert <file>] [--apply]")
	_, _ = fmt.Fprintln(w, "\nReads the last CRL that a distribution point, a cache or an evidence archive still holds, checks its signature")
	_, _ = fmt.Fprintln(w, "against the issuing CA in trstctl, and lists the serial numbers that the CRL revokes and trstctl does not, with")
	_, _ = fmt.Fprintln(w, "the certificate and the reason. An expired CRL still counts as evidence of revocation and is reported as expired.")
	_, _ = fmt.Fprintln(w, "A CRL of another CA, or with a bad signature, is refused and named as such.")
	_, _ = fmt.Fprintln(w, "\n  --crl FILE_OR_URL   the CRL, in DER or PEM (an http or https address, or a file)")
	_, _ = fmt.Fprintln(w, "  --ca-cert FILE      the issuing CA certificate as PEM; by default taken from a certificate of that CA in trstctl")
	_, _ = fmt.Fprintln(w, "  --apply             revoke each listed certificate again, with the reason in the CRL, through the normal revocation")
	_, _ = fmt.Fprintln(w, "                      command and your permissions; run twice, it revokes each certificate once. An identity")
	_, _ = fmt.Fprintln(w, "                      that has no certificate left in use is revoked with it, unless the reason is superseded.")
	_, _ = fmt.Fprintln(w, "                      For a certificate authority it opens the key ceremony that revokes it")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli revocation compare --crl /backups/crl/last.crl --apply")
}

// crlRevocation is one serial number that the CRL revokes.
type crlRevocation struct {
	Serial        string `json:"serial"`
	Reason        string `json:"reason"`
	RevokedAt     string `json:"revoked_at"`
	CertificateID string `json:"certificate_id,omitempty"`
	AuthorityID   string `json:"authority_id,omitempty"`
	CeremonyID    string `json:"ceremony_id,omitempty"`
	Subject       string `json:"subject,omitempty"`
	Status        string `json:"status"`
}

// crlComparison is the printed and the JSON result.
type crlComparison struct {
	CRLNumber  string          `json:"crl_number"`
	ThisUpdate string          `json:"this_update"`
	NextUpdate string          `json:"next_update,omitempty"`
	Expired    bool            `json:"expired"`
	Revoked    int             `json:"revoked_in_crl"`
	Missing    []crlRevocation `json:"missing"`
	Unknown    []crlRevocation `json:"unknown_serials"`
	// Authorities are revoked certificate authorities that are not revoked here.
	Authorities  []crlRevocation `json:"authorities"`
	AppliedCount int             `json:"applied,omitempty"`
	Identities   []string        `json:"identities_revoked,omitempty"`
}

func runRevocationsCompare(ctx context.Context, args []string, env Env, stdout, stderr io.Writer, server, token, tenant, caFile string) int {
	fs := flag.NewFlagSet("trstctl-cli revocation compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	crlRef := fs.String("crl", "", "the CRL, as a file or an http(s) address")
	caCertFile := fs.String("ca-cert", "", "the issuing CA certificate (PEM)")
	apply := fs.Bool("apply", false, "revoke the listed certificates again")
	fs.Usage = func() { revocationCompareUsage(stderr) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *crlRef == "" {
		revocationCompareUsage(stderr)
		return 2
	}
	if server == "" {
		_, _ = fmt.Fprintln(stderr, "error: --server (or TRSTCTL_SERVER) is required")
		return 2
	}
	client, err := httpClientForEnv(env, caFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: CA file: %v\n", err)
		return 2
	}
	crl, err := readCRL(ctx, env, *crlRef)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: read the CRL: %v\n", err)
		return 1
	}
	inventory, err := listCertificateInventory(ctx, client, server, token, tenant)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	issuer, err := crypto.CRLIssuer(crl)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	inventory = certificatesOf(inventory, issuer)
	evidence, err := verifyCRLEvidence(ctx, client, server, token, tenant, *caCertFile, crl, inventory)
	switch {
	case errors.Is(err, crypto.ErrCRLOtherCA):
		_, _ = fmt.Fprintf(stderr, "error: this CRL comes from %s, and trstctl holds no certificate of that CA; nothing was compared. Name the CRL of a CA that issued certificates in trstctl, or give this CA's certificate with --ca-cert\n", issuer)
		return 1
	case errors.Is(err, crypto.ErrCRLBadSignature):
		_, _ = fmt.Fprintf(stderr, "error: this CRL names a CA that trstctl holds, but its signature does not verify (%v); it may be damaged or forged. Nothing was compared\n", err)
		return 1
	case err != nil:
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	result := compareCRL(evidence, inventory)
	if err := nameAuthorities(ctx, client, server, token, tenant, issuer, &result); err != nil {
		_, _ = fmt.Fprintf(stderr, "warning: the certificate authorities could not be read (%v), so a serial number that is unknown below may be one of them\n", err)
	}
	if evidence.Expired {
		_, _ = fmt.Fprintf(stderr, "warning: this CRL expired at %s. It still shows what was revoked up to %s, and nothing after it\n",
			evidence.NextUpdate.UTC().Format(time.RFC3339), evidence.ThisUpdate.UTC().Format(time.RFC3339))
	}
	if *apply {
		applied, err := applyCRLRevocations(ctx, client, server, token, tenant, evidence, result.Missing)
		result.AppliedCount = applied
		var followErr error
		result.Identities, followErr = revokeIdentitiesOfRevoked(ctx, client, server, token, tenant, evidence, issuer)
		err = errors.Join(err, followErr, openAuthorityCeremonies(ctx, client, server, token, tenant, evidence, result.Authorities))
		if err != nil {
			printCRLComparison(stdout, result)
			_, _ = fmt.Fprintf(stderr, "error: revoke again: %v\n", err)
			return 1
		}
	}
	printCRLComparison(stdout, result)
	return 0
}

func readCRL(ctx context.Context, env Env, ref string) ([]byte, error) {
	if !strings.HasPrefix(ref, "http://") && !strings.HasPrefix(ref, "https://") {
		data, err := os.ReadFile(ref) // #nosec G304 -- operator-named local file (CWE-22)
		if err != nil {
			return nil, err
		}
		if len(data) > maxCRLBytes {
			return nil, fmt.Errorf("the CRL file is larger than %d MiB", maxCRLBytes>>20)
		}
		return data, nil
	}
	client, err := baseHTTPClientForEnv(env, "")
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ref, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", ref, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCRLBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxCRLBytes {
		return nil, fmt.Errorf("the CRL is larger than %d MiB", maxCRLBytes>>20)
	}
	return data, nil
}

// inventoryCertificate is what the comparison needs of one certificate.
type inventoryCertificate struct {
	ID      string `json:"id"`
	Serial  string `json:"serial"`
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	Status  string `json:"status"`
	// IdentityIDs are the identities whose issuance or delivery made the certificate.
	IdentityIDs []string `json:"identity_ids"`
}

// certificatesOf keeps the certificates of one issuer. A serial number means something only
// together with its CA: two CAs can both have issued number 2.
func certificatesOf(inventory []inventoryCertificate, issuer string) []inventoryCertificate {
	var out []inventoryCertificate
	for _, cert := range inventory {
		if cert.Issuer == issuer {
			out = append(out, cert)
		}
	}
	return out
}

// listCertificateInventory reads every certificate that this installation knows.
func listCertificateInventory(ctx context.Context, client *http.Client, server, token, tenant string) ([]inventoryCertificate, error) {
	var all []inventoryCertificate
	cursor := ""
	for {
		query := url.Values{"limit": {"100"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		status, body, err := do(ctx, client, server, http.MethodGet, "/api/v1/certificates", query, nil, token, tenant, "", "")
		if err != nil {
			return nil, fmt.Errorf("list certificates: %w", err)
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("list certificates: status %d: %s", status, problemDetail(body))
		}
		var page struct {
			Items      []inventoryCertificate `json:"items"`
			NextCursor string                 `json:"next_cursor"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("list certificates: %w", err)
		}
		all = append(all, page.Items...)
		if page.NextCursor == "" || len(page.Items) == 0 {
			return all, nil
		}
		cursor = page.NextCursor
	}
}

// maxCAChainLookups bounds the chains that a comparison reads to find the CA certificate
// whose key signed the CRL. A CA that changed its key has more than one.
const maxCAChainLookups = 25

// verifyCRLEvidence checks the CRL against the CA certificate in the file that the operator
// names, or else against the chains of certificates that this CA issued.
func verifyCRLEvidence(ctx context.Context, client *http.Client, server, token, tenant, caCertFile string, crl []byte, issued []inventoryCertificate) (crypto.CRLEvidence, error) {
	if caCertFile != "" {
		pemText, err := os.ReadFile(caCertFile) // #nosec G304 -- operator-named local file (CWE-22)
		if err != nil {
			return crypto.CRLEvidence{}, fmt.Errorf("read --ca-cert: %w", err)
		}
		return crypto.VerifyCRLEvidence(crl, pemText, time.Now())
	}
	refusal := crypto.ErrCRLOtherCA
	step := max(1, len(issued)/maxCAChainLookups)
	for i := 0; i < len(issued); i += step {
		chain, err := publicChain(ctx, client, server, token, tenant, issued[i].ID)
		if err != nil {
			return crypto.CRLEvidence{}, err
		}
		evidence, err := crypto.VerifyCRLEvidence(crl, chain, time.Now())
		if err == nil {
			return evidence, nil
		}
		if !errors.Is(err, crypto.ErrCRLOtherCA) {
			refusal = err
		}
	}
	return crypto.CRLEvidence{}, refusal
}

func publicChain(ctx context.Context, client *http.Client, server, token, tenant, certificateID string) ([]byte, error) {
	status, body, err := do(ctx, client, server, http.MethodGet, "/api/v1/certificates/"+certificateID, url.Values{"include_public_chain": {"true"}}, nil, token, tenant, "", "")
	if err != nil {
		return nil, fmt.Errorf("read the CA certificate from certificate %s: %w; give the CA certificate with --ca-cert", certificateID, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("read the CA certificate from certificate %s: status %d; give the CA certificate with --ca-cert", certificateID, status)
	}
	var cert struct {
		PEM string `json:"certificate_pem"`
	}
	if err := json.Unmarshal(body, &cert); err != nil {
		return nil, fmt.Errorf("read the CA certificate from certificate %s: %w", certificateID, err)
	}
	return []byte(cert.PEM), nil
}

func normalSerial(serial string) string {
	return strings.TrimLeft(strings.ToLower(serial), "0")
}

// compareCRL lists what the CRL revokes and the installation does not: serials
// whose certificate is still in use, and serials it has no certificate for.
func compareCRL(evidence crypto.CRLEvidence, inventory []inventoryCertificate) crlComparison {
	// A serial number can have more than one record: a scan can find a certificate that only
	// claims to come from this CA. Each is compared, so no record hides another.
	bySerial := make(map[string][]inventoryCertificate, len(inventory))
	for _, cert := range inventory {
		serial := normalSerial(cert.Serial)
		bySerial[serial] = append(bySerial[serial], cert)
	}
	result := crlComparison{
		ThisUpdate: evidence.ThisUpdate.UTC().Format(time.RFC3339), Expired: evidence.Expired, Revoked: len(evidence.Revoked),
		Missing: []crlRevocation{}, Unknown: []crlRevocation{},
	}
	if evidence.NumberBig != nil {
		result.CRLNumber = evidence.NumberBig.String()
	}
	if !evidence.NextUpdate.IsZero() {
		result.NextUpdate = evidence.NextUpdate.UTC().Format(time.RFC3339)
	}
	for _, entry := range evidence.Revoked {
		row := crlRevocation{Serial: entry.Serial, Reason: crlReasonName(entry.Reason), RevokedAt: entry.RevokedAt.UTC().Format(time.RFC3339)}
		records := bySerial[normalSerial(entry.Serial)]
		if len(records) == 0 {
			row.Status = "no certificate of this CA with this serial in trstctl"
			result.Unknown = append(result.Unknown, row)
		}
		for _, cert := range records {
			if cert.Status == "revoked" {
				continue // already revoked here: nothing is missing
			}
			row.CertificateID, row.Subject, row.Status = cert.ID, cert.Subject, cert.Status
			result.Missing = append(result.Missing, row)
		}
	}
	return result
}

// authorityReasons are the reasons of a CRL as the revocation of an authority
// names them. A reason it cannot name becomes cessation_of_operation.
var authorityReasons = map[string]string{
	"keyCompromise": "key_compromise", "cACompromise": "ca_compromise", "affiliationChanged": "affiliation_changed",
	"superseded": "superseded", "privilegeWithdrawn": "privilege_withdrawn",
}

func authorityReason(crlReason string) string {
	return cmp.Or(authorityReasons[crlReason], "cessation_of_operation")
}

// nameAuthorities moves each unknown serial number that is the certificate of an
// authority of this CA to its own list. An authority that is revoked here already
// is left out: nothing is missing for it.
func nameAuthorities(ctx context.Context, client *http.Client, server, token, tenant, issuer string, result *crlComparison) error {
	result.Authorities = []crlRevocation{}
	if len(result.Unknown) == 0 {
		return nil
	}
	status, body, err := do(ctx, client, server, http.MethodGet, "/api/v1/ca/authorities", nil, nil, token, tenant, "", "")
	if err != nil || status != http.StatusOK {
		return cmp.Or(err, fmt.Errorf("status %d: %s", status, problemDetail(body)))
	}
	var page struct {
		Items []struct {
			ID             string `json:"id"`
			CommonName     string `json:"common_name"`
			Status         string `json:"status"`
			Serial         string `json:"serial"`
			CertificatePEM string `json:"certificate_pem"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return err
	}
	unknown := result.Unknown[:0]
	for _, row := range result.Unknown {
		found := false
		for _, authority := range page.Items {
			der, err := certinfo.LeafDER([]byte(authority.CertificatePEM))
			if err != nil {
				continue
			}
			info, err := certinfo.Inspect(der)
			if err != nil || info.Issuer != issuer || normalSerial(authority.Serial) != normalSerial(row.Serial) {
				continue
			}
			found = true
			if authority.Status != "revoked" {
				row.AuthorityID, row.Subject, row.Status = authority.ID, authority.CommonName, authority.Status
				result.Authorities = append(result.Authorities, row)
			}
		}
		if !found {
			unknown = append(unknown, row)
		}
	}
	result.Unknown = unknown
	return nil
}

// openAuthorityCeremonies starts the key ceremony for each authority that the CRL
// revokes. The same CRL asks for the same ceremony, so a second run opens none.
func openAuthorityCeremonies(ctx context.Context, client *http.Client, server, token, tenant string, evidence crypto.CRLEvidence, authorities []crlRevocation) error {
	var refused []error
	for i, row := range authorities {
		request, err := json.Marshal(map[string]any{"operation": "revoke_ca", "authority_id": row.AuthorityID, "reason": authorityReason(row.Reason)})
		if err != nil {
			return err
		}
		key := fmt.Sprintf("revocation-compare-%s-authority-%s", evidence.ThisUpdate.UTC().Format("20060102T150405Z"), row.AuthorityID)
		status, body, err := do(ctx, client, server, http.MethodPost, "/api/v1/ca/ceremonies", nil, request, token, tenant, key, "")
		var ceremony struct {
			ID string `json:"id"`
		}
		if err == nil && (status != http.StatusCreated || json.Unmarshal(body, &ceremony) != nil) {
			err = fmt.Errorf("status %d: %s", status, problemDetail(body))
		}
		if err != nil {
			refused = append(refused, fmt.Errorf("no key ceremony was opened for authority %s: %w", row.AuthorityID, err))
			continue
		}
		authorities[i].CeremonyID = ceremony.ID
	}
	return errors.Join(refused...)
}

func crlReasonName(code int) string {
	if reason, ok := crypto.RevocationReasonFromCRLCode(code); ok {
		return string(reason)
	}
	return "unspecified"
}

// crlRevocationBatch is how many certificates one revocation request names. The
// server takes at most this many.
const crlRevocationBatch = 100

// applyCRLRevocations revokes the missing certificates, one request per reason
// and hundred certificates. Each request carries a key that names the CRL and
// the exact certificates, so a repeated run asks for the same revocations and
// the server does each once. Where two-person control is on, each request waits
// for a second person; the same command run again, after they approved, sends
// the same requests. The server decides about each certificate by itself: one
// that it refuses is an error with its reason, and only the others count as
// revoked again.
func applyCRLRevocations(ctx context.Context, client *http.Client, server, token, tenant string, evidence crypto.CRLEvidence, missing []crlRevocation) (int, error) {
	byReason := map[string][]string{}
	for _, row := range missing {
		byReason[row.Reason] = append(byReason[row.Reason], row.CertificateID)
	}
	reasons := make([]string, 0, len(byReason))
	for reason := range byReason {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	applied := 0
	var refused []error
	for _, reason := range reasons {
		ids := byReason[reason]
		sort.Strings(ids)
		for start := 0; start < len(ids); start += crlRevocationBatch {
			batch := ids[start:min(start+crlRevocationBatch, len(ids))]
			done, err := applyCRLRevocationBatch(ctx, client, server, token, tenant, evidence, reason, batch)
			applied += done
			if err != nil {
				refused = append(refused, err)
			}
		}
	}
	return applied, errors.Join(refused...)
}

func applyCRLRevocationBatch(ctx context.Context, client *http.Client, server, token, tenant string, evidence crypto.CRLEvidence, reason string, ids []string) (int, error) {
	body, err := json.Marshal(map[string]any{"certificate_ids": ids, "reason": reason})
	if err != nil {
		return 0, err
	}
	key := fmt.Sprintf("revocation-compare-%s-%s", evidence.ThisUpdate.UTC().Format("20060102T150405Z"), crypto.SHA256Hex(body)[:16])
	status, resp, err := do(ctx, client, server, http.MethodPost, "/api/v1/certificates/bulk-revoke", nil, body, token, tenant, key, "")
	if err != nil {
		return 0, err
	}
	if status == http.StatusForbidden && approvalIsWaiting(resp) {
		return 0, fmt.Errorf("%d certificates revoked as %s wait %s. After approval, run the same command again with the same request",
			len(ids), reason, approvalWaitMessage(resp))
	}
	if status != http.StatusOK {
		return 0, fmt.Errorf("status %d: %s", status, problemDetail(resp))
	}
	var outcome struct {
		Items []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Error  string `json:"error"`
		} `json:"items"`
	}
	if err := json.Unmarshal(resp, &outcome); err != nil {
		return 0, fmt.Errorf("read what the server did: %w", err)
	}
	done := map[string]bool{}
	var refused []error
	for _, item := range outcome.Items {
		switch item.Status {
		case "revoked", "queued", "skipped": // skipped: it was revoked in the meantime
			done[item.ID] = true
		default:
			refused = append(refused, fmt.Errorf("certificate %s is still not revoked: %s", item.ID, cmp.Or(item.Error, item.Status)))
			done[item.ID] = false
		}
	}
	applied := 0
	for _, id := range ids {
		if revoked, answered := done[id]; revoked {
			applied++
		} else if !answered {
			refused = append(refused, fmt.Errorf("certificate %s is still not revoked: the server's answer does not name it", id))
		}
	}
	return applied, errors.Join(refused...)
}

// This is display guidance only. The CLI never sends an approval itself.
func approvalWaitMessage(body []byte) string {
	var p struct {
		MayApproveAlone bool `json:"may_approve_alone"`
	}
	if json.Unmarshal(body, &p) == nil && p.MayApproveAlone {
		return "for approval" + approvalRequestSuffix(body) + ". Review the request and intent digest before approving with --single-operator=true"
	}
	return "for a second person to approve" + approvalRequestSuffix(body)
}

// approvalRequestSuffix names the approval request that a refusal waits for.
func approvalRequestSuffix(body []byte) string {
	var problem struct {
		RequestID string `json:"approval_request_id"`
	}
	if json.Unmarshal(body, &problem) != nil || problem.RequestID == "" {
		return ""
	}
	return " (approval request " + problem.RequestID + ")"
}

func printCRLComparison(w io.Writer, result crlComparison) {
	_, _ = fmt.Fprintf(w, "CRL number %s, signed %s", result.CRLNumber, result.ThisUpdate)
	if result.Expired {
		_, _ = fmt.Fprintf(w, ", expired %s", result.NextUpdate)
	}
	_, _ = fmt.Fprintf(w, ": %d serial numbers revoked\n", result.Revoked)
	for _, id := range result.Identities {
		_, _ = fmt.Fprintf(w, "identity revoked too, since it has no certificate left in use: %s\n", id)
	}
	for _, row := range result.Authorities {
		_, _ = fmt.Fprintf(w, "certificate authority not revoked in trstctl: serial %s  authority %s  %s  reason %s  revoked %s\n",
			row.Serial, row.AuthorityID, row.Subject, row.Reason, row.RevokedAt)
		if row.CeremonyID == "" {
			_, _ = fmt.Fprintln(w, "  An authority is revoked through a key ceremony. Run the same command with --apply to open it.")
			continue
		}
		_, _ = fmt.Fprintf(w, "  Key ceremony %s is open. Have it approved (trstctl-cli ca ceremonies approve %s), then run\n"+
			"  trstctl-cli ca authorities revoke %s with ceremony_id %s and reason %s.\n",
			row.CeremonyID, row.CeremonyID, row.AuthorityID, row.CeremonyID, authorityReason(row.Reason))
	}
	if len(result.Missing) == 0 && len(result.Unknown) == 0 && len(result.Authorities) == 0 {
		_, _ = fmt.Fprintln(w, "Everything that this CRL revokes is revoked in trstctl too.")
		return
	}
	for _, row := range result.Missing {
		_, _ = fmt.Fprintf(w, "not revoked in trstctl: serial %s  certificate %s  %s  state %s  reason %s  revoked %s\n",
			row.Serial, row.CertificateID, row.Subject, row.Status, row.Reason, row.RevokedAt)
	}
	for _, row := range result.Unknown {
		_, _ = fmt.Fprintf(w, "unknown to trstctl:     serial %s  reason %s  revoked %s\n", row.Serial, row.Reason, row.RevokedAt)
	}
	if result.AppliedCount > 0 {
		_, _ = fmt.Fprintf(w, "certificates revoked again, each with the reason in the CRL: %d\n", result.AppliedCount)
	} else if len(result.Missing) > 0 {
		_, _ = fmt.Fprintln(w, "Run the same command with --apply to revoke these certificates again.")
	}
}

// revokeIdentitiesOfRevoked moves each identity whose certificates the CRL revoked, and that
// has none left in use, to revoked: a restore brings back the identity's earlier state too.
// A superseded certificate says nothing about its identity, which goes on with another one.
func revokeIdentitiesOfRevoked(ctx context.Context, client *http.Client, server, token, tenant string, evidence crypto.CRLEvidence, issuer string) ([]string, error) {
	inventory, err := listCertificateInventory(ctx, client, server, token, tenant)
	if err != nil {
		return nil, err
	}
	inUse := map[string]bool{}
	for _, cert := range inventory {
		for _, id := range cert.IdentityIDs {
			inUse[id] = inUse[id] || cert.Status == "active"
		}
	}
	reasons := map[string]string{}
	for _, entry := range evidence.Revoked {
		reasons[normalSerial(entry.Serial)] = crlReasonName(entry.Reason)
	}
	follow := map[string]string{}
	for _, cert := range certificatesOf(inventory, issuer) {
		reason := reasons[normalSerial(cert.Serial)]
		if reason == "" || reason == string(crypto.RevocationReasonSuperseded) || cert.Status != "revoked" {
			continue
		}
		for _, id := range cert.IdentityIDs {
			if !inUse[id] {
				follow[id] = reason
			}
		}
	}
	var done []string
	var refused []error
	for _, id := range slices.Sorted(maps.Keys(follow)) {
		revoked, err := revokeIdentity(ctx, client, server, token, tenant, evidence, id, follow[id])
		if err != nil {
			refused = append(refused, fmt.Errorf("identity %s is still not revoked: %w", id, err))
		} else if revoked {
			done = append(done, id)
		}
	}
	return done, errors.Join(refused...)
}

// revokeIdentity revokes one identity; an identity that already ended is left as it is.
func revokeIdentity(ctx context.Context, client *http.Client, server, token, tenant string, evidence crypto.CRLEvidence, id, reason string) (bool, error) {
	path := "/api/v1/identities/" + url.PathEscape(id)
	status, body, err := do(ctx, client, server, http.MethodGet, path, nil, nil, token, tenant, "", "")
	if err != nil || status != http.StatusOK {
		return false, cmp.Or(err, fmt.Errorf("status %d: %s", status, problemDetail(body)))
	}
	var identity struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &identity); err != nil {
		return false, err
	}
	if identity.Status == "revoked" || identity.Status == "retired" {
		return false, nil
	}
	request, err := json.Marshal(map[string]any{"to": "revoked", "reason": reason})
	if err != nil {
		return false, err
	}
	key := fmt.Sprintf("revocation-compare-%s-identity-%s", evidence.ThisUpdate.UTC().Format("20060102T150405Z"), id)
	status, body, err = do(ctx, client, server, http.MethodPost, path+"/transitions", nil, request, token, tenant, key, "")
	if err != nil {
		return false, err
	}
	if status == http.StatusForbidden && approvalIsWaiting(body) {
		return false, fmt.Errorf("its revocation waits %s. After approval, run the same command again", approvalWaitMessage(body))
	}
	if status != http.StatusOK {
		return false, fmt.Errorf("status %d: %s", status, problemDetail(body))
	}
	return true, nil
}
