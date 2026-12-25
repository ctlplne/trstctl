// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Most certificates of a protocol client or a cluster are renewed by that client: it asks
// for a new certificate, and the old one is not told. trstctl therefore marks the old one
// as superseded when the new one is recorded (supersedeRenewedByClientTx), and calls a
// certificate late when it nears its end and nothing newer exists for its names. A
// certificate with no one to renew it, or one that trstctl renews, never goes through this.

// clientIssuance are the issuance keys of certificates that a protocol client or a cluster
// asks for again.
var clientIssuance = []string{"protocol-issue:", "k8s-auto:"}

// migrationIssuance are the keys among them of certificates that a crypto migration asked
// for. The migration records which certificate each one replaces, and nobody asks again.
var migrationIssuance = []string{"protocol-issue:pqc-migration:", "protocol-issue:licensed-crypto-migration:"}

// endingIssuance are the issuance keys of certificates that are meant to end: a just-in-time
// certificate, one that a workload got after it proved itself, and a brokered agent's
// credential. Whoever needs the next one proves itself again, and replicas come and go, so
// the end of one is neither a warning nor work for a person.
var endingIssuance = []string{"ephemeral-issue:", "attested-", "broker-issue:"}

func hasKeyPrefix(key string, prefixes []string) bool {
	return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(key, prefix) })
}

// CertificateRenewedByClient reports whether the client that enrolled for a certificate asks
// for the next one itself. A certificate from a cluster carries no such key: the cluster's
// report names it (ClientRenewalProtocols).
func CertificateRenewedByClient(c Certificate) bool {
	return hasKeyPrefix(c.IssuanceIdempotencyKey, clientIssuance) && !hasKeyPrefix(c.IssuanceIdempotencyKey, migrationIssuance)
}

// likeAnySQL holds for an issuance key of table alias that begins with one of the prefixes,
// which are constants of this package and never operator text.
func likeAnySQL(alias string, prefixes []string) string {
	patterns := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		patterns[i] = "'" + prefix + "%'"
	}
	return alias + ".issuance_idempotency_key LIKE ANY(ARRAY[" + strings.Join(patterns, ", ") + "]::text[])"
}

// asksAgainSQL is CertificateRenewedByClient for a certificate alias.
func asksAgainSQL(alias string) string {
	return "(" + likeAnySQL(alias, clientIssuance) + " AND NOT " + likeAnySQL(alias, migrationIssuance) + ")"
}

// lastingSQL holds for a certificate alias that is not meant to end. Each prefix is a
// condition of its own, so that the indexes without just-in-time certificates still serve it.
func lastingSQL(alias string) string {
	conditions := make([]string, len(endingIssuance))
	for i, prefix := range endingIssuance {
		conditions[i] = alias + ".issuance_idempotency_key NOT LIKE '" + prefix + "%'"
	}
	return "(" + strings.Join(conditions, " AND ") + ")"
}

// certificateBegan is when the lifetime of certificate alias began: at issuance, which is
// after the backdate of its signed start, when that is known.
func certificateBegan(alias string) string {
	return "(CASE WHEN " + alias + ".validity_anchor >= " + alias + ".not_before AND " + alias + ".validity_anchor < " + alias + ".not_after THEN " +
		alias + ".validity_anchor ELSE " + alias + ".not_before END)"
}

// certificateHalfLife is the middle of the lifetime of certificate alias.
func certificateHalfLife(alias string) string {
	return "(" + certificateBegan(alias) + " + (" + alias + ".not_after - " + certificateBegan(alias) + ") / 2)"
}

// certificateMeasured holds for a certificate alias that has a lifetime to measure.
func certificateMeasured(alias string) string {
	return "(" + alias + ".not_before IS NOT NULL AND " + alias + ".not_after > " + alias + ".not_before)"
}

// firstNameSQL is the first name of certificate alias, or nothing.
func firstNameSQL(alias string) string {
	return "CASE WHEN " + alias + ".sans[1] IS NULL THEN '' ELSE " + alias + ".sans[1] END"
}

// enrolledThroughSQL is the protocol that certificate alias was enrolled through. Rows from
// before the protocol was recorded name it in their source.
func enrolledThroughSQL(alias string) string {
	return "CASE WHEN " + alias + ".enrollment_protocol <> '' THEN " + alias + ".enrollment_protocol WHEN " +
		alias + ".source LIKE 'protocol:%' THEN substr(" + alias + ".source, 10) ELSE " + alias + ".source END"
}

// renewalNamesSQL are the columns by which another certificate of the same client is found
// (sameClientSQL). The digests are those of the lookup index: a subject can be longer than an
// index entry allows, and many clients leave the subject empty and name themselves in the
// alternative names only.
func renewalNamesSQL(alias string) string {
	return alias + ".subject, " + alias + ".sans, " + enrolledThroughSQL(alias) + " AS protocol, md5(" + alias + ".subject) AS subject_key, md5(" + firstNameSQL(alias) + ") AS name_key"
}

// sameClientSQL holds for a certificate alias of the tenant with the subject, the names and
// the enrollment protocol of the row named, which has the columns of renewalNamesSQL. Those
// have to be computed before the join: row-level security lets a condition use the index only
// if nothing in it could reveal a row, and arithmetic could.
func sameClientSQL(alias, named string) string {
	return "md5(" + alias + ".subject) = " + named + ".subject_key AND md5(" + firstNameSQL(alias) + ") = " + named + ".name_key AND " +
		alias + ".subject = " + named + ".subject AND " + alias + ".sans = " + named + ".sans AND " + enrolledThroughSQL(alias) + " = " + named + ".protocol"
}

// clusterProvenanceSQL names, by fingerprint, the active certificates in scope that a cluster reported
// as delivered to one of its own objects. A certificate that the Kubernetes issuer signed is
// recorded like any other signed by an authority, with no issuance key, so this is how it
// is known as one that a client renews. A cluster's reports are kept for good; only the few
// that name an active certificate count.
func clusterProvenanceSQL(scope certificateScope) string {
	return `provenance AS MATERIALIZED (
	  SELECT DISTINCT held.fingerprint FROM certificates held
	    JOIN kubernetes_certificate_provenance pr ON pr.tenant_id = held.tenant_id AND pr.fingerprint = held.fingerprint
	   WHERE held.tenant_id = $1 AND held.status = 'active' AND held.issuance_idempotency_key = ''` + scope.andSQL("held") + `
	)`
}

// clientRenewedSQL holds for an active certificate c, joined to served, that its own client
// renews, whatever kind of client. It reads the provenance expression.
var clientRenewedSQL = `(served.fingerprint IS NULL AND (` + asksAgainSQL("c") + ` OR c.fingerprint IN (SELECT fingerprint FROM provenance)))`

// clientRenewalSQL returns the common table expressions that find the late certificates in scope of
// tenant $1, to follow the ones that name served (managedServedSQL). They are
//
//	provenance  the active certificates that a cluster reported,
//	candidates  the active certificates that a client or a cluster renews and that are in
//	            the last quarter of their lifetime, or within lead of its end if that is
//	            shorter, or ended not more than one lifetime, and 30 days at most, ago,
//	reported    the Kubernetes Certificate object of each candidate that a cluster renews,
//	present     the objects in the last complete reports of their clusters,
//	dropped     the candidates whose object is in none of them,
//	late        the ids of the other candidates for whose names no newer certificate of
//	            the same protocol is active.
//
// A renewal by the client supersedes the old certificate when it is recorded, so a
// certificate that is still active and has no newer one has not been renewed. When several
// hosts hold a certificate for one name, a renewal by one of them counts for the name.
// Nobody has to renew a certificate whose Kubernetes object was deleted. One whose controller
// stopped, or could not read everything, is still in the last complete report or in none.
//
// The candidates are few, and each looks for a newer one through the lookup index. A cluster's
// report is read only when one of its certificates is a candidate. now is
// the position of the time among the parameters and lead the SQL of a number of seconds.
func clientRenewalSQL(now int, lead string, scope certificateScope) string {
	return fmt.Sprintf(`%[3]s, candidates AS MATERIALIZED (
	  SELECT c.id, c.fingerprint, %[7]s AS asks_again, %[4]s AS began, %[5]s
	    FROM certificates c LEFT JOIN served ON served.fingerprint = c.fingerprint
	   WHERE c.tenant_id = $1 AND c.status = 'active' AND served.fingerprint IS NULL AND %[6]s
	     AND (%[7]s OR c.fingerprint IN (SELECT fingerprint FROM provenance))
	     AND c.not_after > $%[1]d::timestamptz - interval '30 days' AND c.not_after <= $%[1]d::timestamptz + %[2]s * interval '1 second'
	     AND $%[1]d::timestamptz >= c.not_after - least(%[2]s * interval '1 second', (c.not_after - %[4]s) / 4)
	     AND $%[1]d::timestamptz < c.not_after + least(c.not_after - %[4]s, interval '30 days')%[14]s
	), reported AS MATERIALIZED (
	  SELECT candidate.id, pr.cluster_id, pr.certificate_uid,
	         CASE WHEN pr.request_uid = pr.certificate_uid THEN '%[12]s' ELSE '%[13]s' END AS capability
	    FROM candidates candidate JOIN kubernetes_certificate_provenance pr ON pr.tenant_id = $1 AND pr.fingerprint = candidate.fingerprint
	   WHERE NOT candidate.asks_again
	), present AS MATERIALIZED (
	  SELECT DISTINCT latest.cluster_id, latest.capability, object.uid FROM kubernetes_controller_posture latest
	    CROSS JOIN LATERAL jsonb_to_recordset(latest.resources) AS resource(uid text, parent_uid text)
	    CROSS JOIN LATERAL (VALUES (resource.uid), (resource.parent_uid)) AS object(uid)
	   WHERE latest.tenant_id = $1 AND latest.reconcile_complete AND object.uid IS NOT NULL
	     AND (latest.cluster_id, latest.capability) IN (SELECT cluster_id, capability FROM reported)
	), dropped AS MATERIALIZED (
	  SELECT reported.id FROM reported
	    JOIN kubernetes_controller_posture latest ON latest.tenant_id = $1 AND latest.cluster_id = reported.cluster_id
	     AND latest.capability = reported.capability AND latest.reconcile_complete
	    LEFT JOIN present ON present.cluster_id = reported.cluster_id AND present.capability = reported.capability AND present.uid = reported.certificate_uid
	   GROUP BY reported.id HAVING count(present.uid) = 0
	), late AS MATERIALIZED (
	  SELECT candidate.id FROM candidates candidate
	   WHERE candidate.id NOT IN (SELECT id FROM dropped) AND NOT EXISTS (
	     SELECT 1 FROM certificates n
	      WHERE n.tenant_id = $1 AND n.status = 'active' AND n.not_after > candidate.began AND %[8]s
	        AND n.id <> candidate.id AND %[9]s AND %[10]s > candidate.began AND (%[11]s OR n.issuance_idempotency_key = '' AND EXISTS (
	          SELECT 1 FROM kubernetes_certificate_provenance newer WHERE newer.tenant_id = $1 AND newer.fingerprint = n.fingerprint)))
	)`, now, lead, clusterProvenanceSQL(scope), certificateBegan("c"), renewalNamesSQL("c"), certificateMeasured("c"), asksAgainSQL("c"),
		sameClientSQL("n", "candidate"), certificateMeasured("n"), certificateBegan("n"), asksAgainSQL("n"),
		KubernetesPostureNativeCertificates, KubernetesPostureCertManagerRequests, scope.andSQL("c"))
}

// certificateRenewalJoinSQL joins a certificate c to what the expressions above read.
const certificateRenewalJoinSQL = `LEFT JOIN served ON served.fingerprint = c.fingerprint
	  LEFT JOIN late ON late.id = c.id`

// KubernetesClient names the clients that run in a cluster.
const KubernetesClient = "Kubernetes"

// ClientRenewalProtocols says, for the certificates among certs that their own client
// renews, how that client enrolled: EST, SCEP, CMP, ACME, or Kubernetes. Any other is left out.
func (s *Store) ClientRenewalProtocols(ctx context.Context, tenantID string, certs []Certificate) (map[string]string, error) {
	out, unknown := knownClientRenewal(certs)
	if len(unknown) == 0 {
		return out, nil
	}
	reported := map[string]bool{}
	if err := s.tenantReads(ctx, tenantID, readStep{TenantRead{sql: `SELECT DISTINCT fingerprint FROM kubernetes_certificate_provenance
			 WHERE tenant_id = $1 AND fingerprint = ANY($2::text[])`, args: []any{tenantID, unknown}},
		func(rows pgx.Rows) error {
			fingerprints, err := pgx.CollectRows(rows, pgx.RowTo[string])
			for _, fingerprint := range fingerprints {
				reported[fingerprint] = true
			}
			return err
		}}); err != nil {
		return nil, err
	}
	for _, c := range certs {
		if reported[c.Fingerprint] {
			out[c.ID] = KubernetesClient
		}
	}
	return out, nil
}

// knownClientRenewal is what the issuance keys of certs say about their clients, and the
// fingerprints of those that only a cluster's report can say it about.
func knownClientRenewal(certs []Certificate) (clients map[string]string, unknown []string) {
	clients = make(map[string]string, len(certs))
	for _, c := range certs {
		switch {
		case strings.HasPrefix(c.IssuanceIdempotencyKey, "k8s-auto:"):
			clients[c.ID] = KubernetesClient
		case CertificateRenewedByClient(c):
			clients[c.ID] = protocolName(c)
		case c.IssuanceIdempotencyKey == "":
			unknown = append(unknown, c.Fingerprint)
		}
	}
	return clients, unknown
}

// protocolName reads the protocol of a certificate that an enrollment protocol issued.
func protocolName(c Certificate) string {
	name := c.EnrollmentProtocol
	if name == "" && strings.HasPrefix(c.Source, "protocol:") {
		name = strings.TrimPrefix(c.Source, "protocol:")
	}
	if name == "" {
		return "enrollment"
	}
	return strings.ToUpper(name)
}

// supersedeByClientSQL is the statement for a recorded certificate, $2, of a protocol client.
// It supersedes every active certificate of the same client (sameClientSQL) whose half life had
// passed when the new one began; and the new one itself, when it is recorded after such a
// successor. The time of the successor's recording is the time of the renewal. A successor
// counts whatever became of it. Only the recorded columns are read, never the clock, so a
// replay gives the same rows, and the result does not depend on the order of arrival. A
// revoked certificate stays revoked. A certificate that names nobody has no client to find.
var supersedeByClientSQL = `WITH recorded AS MATERIALIZED (
	  SELECT r.id, r.status, r.created_at, ` + certificateBegan("r") + ` AS began, ` + certificateHalfLife("r") + ` AS half_life, ` + renewalNamesSQL("r") + `
	    FROM certificates r
	   WHERE r.tenant_id = $1 AND r.fingerprint = $2 AND ` + asksAgainSQL("r") + ` AND ` + certificateMeasured("r") + `
	     AND (r.subject <> '' OR cardinality(r.sans) > 0)
	), predecessors AS (
	  UPDATE certificates p SET status = 'superseded', renewed_at = recorded.created_at FROM recorded
	   WHERE p.tenant_id = $1 AND p.status = 'active' AND ` + sameClientSQL("p", "recorded") + `
	     AND p.id <> recorded.id AND ` + asksAgainSQL("p") + ` AND ` + certificateMeasured("p") + ` AND ` + certificateHalfLife("p") + ` <= recorded.began
	)
	UPDATE certificates c SET status = 'superseded', renewed_at = successor.at
	  FROM (SELECT recorded.id, min(n.created_at) AS at FROM recorded JOIN certificates n
	            ON n.tenant_id = $1 AND n.status = ANY(ARRAY['active', 'superseded', 'revoked']) AND n.not_after > recorded.half_life AND ` + sameClientSQL("n", "recorded") + `
	           AND n.id <> recorded.id AND ` + asksAgainSQL("n") + ` AND ` + certificateMeasured("n") + ` AND ` + certificateBegan("n") + ` >= recorded.half_life
	         WHERE recorded.status = 'active' GROUP BY recorded.id) successor
	 WHERE c.tenant_id = $1 AND c.id = successor.id AND c.status = 'active'`

// supersedeInClusterSQL is the statement for a certificate, $2, that a cluster reported. The
// cluster names the Certificate object that asked for it, so a newer certificate of the object
// supersedes the earlier ones with no half life to wait for.
var supersedeInClusterSQL = `WITH object AS MATERIALIZED (
	  SELECT DISTINCT cluster_id, certificate_uid FROM kubernetes_certificate_provenance WHERE tenant_id = $1 AND fingerprint = $2
	), held AS MATERIALIZED (
	  SELECT DISTINCT object.cluster_id, object.certificate_uid, c.id, c.status, c.created_at, ` + certificateBegan("c") + ` AS began
	    FROM object JOIN kubernetes_certificate_provenance pr ON pr.tenant_id = $1 AND pr.cluster_id = object.cluster_id AND pr.certificate_uid = object.certificate_uid
	    JOIN certificates c ON c.tenant_id = $1 AND c.fingerprint = pr.fingerprint AND ` + certificateMeasured("c") + `
	), replaced AS MATERIALIZED (
	  SELECT old.id, min(newer.created_at) AS at FROM held old JOIN held newer USING (cluster_id, certificate_uid)
	   WHERE old.status = 'active' AND newer.began > old.began GROUP BY old.id
	)
	UPDATE certificates c SET status = 'superseded', renewed_at = replaced.at FROM replaced
	 WHERE c.tenant_id = $1 AND c.id = replaced.id AND c.status = 'active'`

// supersedeRenewedByClientTx keeps the inventory true when a client renews: nothing tells
// trstctl that the old certificate is replaced, so it would stay active until it ended and
// then count as expired for ever. added says that the certificate was not known before; then
// its own key says which client it may have, and most certificates need no look at all.
// Certificates that trstctl renews, attested workloads and brokered credentials are not touched.
func supersedeRenewedByClientTx(ctx context.Context, tx pgx.Tx, c Certificate, added bool) error {
	batch := &pgx.Batch{}
	if !added || CertificateRenewedByClient(c) {
		batch.Queue(supersedeByClientSQL, c.TenantID, c.Fingerprint)
	}
	if !added || c.IssuanceIdempotencyKey == "" {
		batch.Queue(supersedeInClusterSQL, c.TenantID, c.Fingerprint)
	}
	if batch.Len() == 0 {
		return nil
	}
	return tx.SendBatch(ctx, batch).Close()
}
