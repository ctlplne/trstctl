// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/oneline"
)

// HoneyToken contains only decoy metadata and its one-way lookup hash. The raw
// bait credential exists solely in the reveal-once response.
type HoneyToken struct {
	ID                     string     `json:"id"`
	TenantID               string     `json:"-"`
	Kind                   string     `json:"kind"`
	Name                   string     `json:"name"`
	Placement              string     `json:"placement"`
	TokenHash              string     `json:"-"`
	AWSAccountConfigID     string     `json:"aws_account_config_id,omitempty"`
	AWSAccountID           string     `json:"aws_account_id,omitempty"`
	AWSAccessKeyID         string     `json:"aws_access_key_id,omitempty"`
	AWSLeaseID             string     `json:"aws_lease_id,omitempty"`
	AWSRegions             []string   `json:"aws_regions,omitempty"`
	AWSPollIntervalSeconds int        `json:"aws_poll_interval_seconds,omitempty"`
	AlarmGeneration        int        `json:"alarm_generation,omitempty"`
	State                  string     `json:"state"`
	CreatedAt              time.Time  `json:"created_at"`
	TriggeredAt            *time.Time `json:"triggered_at,omitempty"`
	TriggerMethod          string     `json:"trigger_method,omitempty"`
	TriggerPath            string     `json:"trigger_path,omitempty"`
	RevokedAt              *time.Time `json:"revoked_at,omitempty"`
	// SecretName is the stored application secret a secret decoy watches (Q6).
	SecretName string `json:"secret_name,omitempty"`
	// TriggerSubject is the first principal that read a secret decoy's value.
	TriggerSubject string `json:"trigger_subject,omitempty"`
	// DBProviderID, DBLeaseID and DBRole identify a decoy database login: the
	// dynamic-secret provider that minted it, its lease and the login role.
	DBProviderID string `json:"db_provider_id,omitempty"`
	DBLeaseID    string `json:"db_lease_id,omitempty"`
	DBRole       string `json:"db_role,omitempty"`
	// WatchGapSince and WatchGapReason are a decoy login's open monitoring
	// gap (Q6-L10): since when the watcher has not been able to read it, and
	// why. Nil while it is watched.
	WatchGapSince  *time.Time `json:"watch_gap_since,omitempty"`
	WatchGapReason string     `json:"watch_gap_reason,omitempty"`
	// StatsResetSeen (Q6-L7) is the latest statistics reset of a decoy
	// login's database that the watcher recorded as a monitoring gap.
	StatsResetSeen *time.Time `json:"stats_reset_seen,omitempty"`
	// Readers, Reads and LastReadAt summarize a secret decoy's reads (Q6-L1):
	// how many distinct readers read its value, how many reads they made in
	// all, and when the latest was. Each reader alerts once.
	Readers    int64      `json:"readers,omitempty"`
	Reads      int64      `json:"reads,omitempty"`
	LastReadAt *time.Time `json:"last_read_at,omitempty"`
	// FileHost, FilePath and FileKeyFingerprint identify a decoy file a host
	// agent planted (Q6-O1): the agent's certificate name, the file's absolute
	// path and the SHA-256 fingerprint of the decoy key's public half. Each
	// process that opens the file is a reader.
	FileHost           string `json:"file_host,omitempty"`
	FilePath           string `json:"file_path,omitempty"`
	FileKeyFingerprint string `json:"file_key_fingerprint,omitempty"`
	// K8sCluster, K8sNamespace, K8sServiceAccount and K8sSecret identify a
	// Kubernetes service account token decoy (Q6-O2): the cluster as the
	// operator registered it, and the namespace, service account and token
	// Secret its API server's audit events name.
	K8sCluster        string `json:"k8s_cluster,omitempty"`
	K8sNamespace      string `json:"k8s_namespace,omitempty"`
	K8sServiceAccount string `json:"k8s_service_account,omitempty"`
	K8sSecret         string `json:"k8s_secret,omitempty"`
}

// #nosec G101 -- SQL column names only; this string contains no credential material.
const honeyTokenColumns = `id::text, tenant_id::text, kind, name, placement, token_hash,
    COALESCE(aws_account_config_id, ''), COALESCE(aws_account_id, ''), COALESCE(aws_access_key_id, ''),
    COALESCE(aws_lease_id, ''), aws_regions, COALESCE(aws_poll_interval_seconds, 0), alarm_generation, state,
    created_at, triggered_at, COALESCE(trigger_method, ''), COALESCE(trigger_path, ''), revoked_at,
    COALESCE(secret_name, ''), COALESCE(trigger_subject, ''),
    COALESCE(db_provider_id, ''), COALESCE(db_lease_id, ''), COALESCE(db_role, ''),
    watch_gap_since, COALESCE(watch_gap_reason, ''),
    (SELECT count(*) FROM honey_token_readers r WHERE r.tenant_id = honey_tokens.tenant_id AND r.honey_token_id = honey_tokens.id),
    (SELECT COALESCE(sum(r.reads), 0) FROM honey_token_readers r WHERE r.tenant_id = honey_tokens.tenant_id AND r.honey_token_id = honey_tokens.id),
    (SELECT max(r.last_read_at) FROM honey_token_readers r WHERE r.tenant_id = honey_tokens.tenant_id AND r.honey_token_id = honey_tokens.id),
    COALESCE(file_host, ''), COALESCE(file_path, ''), COALESCE(file_key_fingerprint, ''),
    COALESCE(k8s_cluster, ''), COALESCE(k8s_namespace, ''), COALESCE(k8s_service_account, ''), COALESCE(k8s_secret, ''), stats_reset_seen`

func scanHoneyToken(row pgx.Row) (HoneyToken, error) {
	var h HoneyToken
	err := row.Scan(&h.ID, &h.TenantID, &h.Kind, &h.Name, &h.Placement, &h.TokenHash,
		&h.AWSAccountConfigID, &h.AWSAccountID, &h.AWSAccessKeyID, &h.AWSLeaseID,
		&h.AWSRegions, &h.AWSPollIntervalSeconds, &h.AlarmGeneration,
		&h.State, &h.CreatedAt, &h.TriggeredAt, &h.TriggerMethod, &h.TriggerPath, &h.RevokedAt,
		&h.SecretName, &h.TriggerSubject, &h.DBProviderID, &h.DBLeaseID, &h.DBRole,
		&h.WatchGapSince, &h.WatchGapReason, &h.Readers, &h.Reads, &h.LastReadAt,
		&h.FileHost, &h.FilePath, &h.FileKeyFingerprint,
		&h.K8sCluster, &h.K8sNamespace, &h.K8sServiceAccount, &h.K8sSecret, &h.StatsResetSeen)
	return h, err
}

// LookupHoneyTokenByHash is the pre-tenant authentication exception. A 256-bit
// random bearer hash identifies exactly one tenant; no decoy can grant access.
func (s *Store) LookupHoneyTokenByHash(ctx context.Context, hash string) (HoneyToken, error) {
	return scanHoneyToken(s.pool.QueryRow(ctx,
		//trstctl:system-query — authentication runs before any tenant is known; the globally unique 256-bit bearer hash limits this system lookup to the owning tenant's inert decoy metadata (AN-1 exemption).
		`SELECT `+honeyTokenColumns+` FROM honey_tokens WHERE kind = 'native' AND token_hash = $1 AND state <> 'revoked'`, hash))
}

func (s *Store) GetHoneyToken(ctx context.Context, tenantID, id string) (HoneyToken, error) {
	var h HoneyToken
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		h, err = scanHoneyToken(tx.QueryRow(ctx,
			`SELECT `+honeyTokenColumns+` FROM honey_tokens WHERE tenant_id = $1 AND id = $2`, tenantID, id))
		return err
	})
	return h, err
}

func (s *Store) ListHoneyTokensPage(ctx context.Context, tenantID, afterID string, limit int) ([]HoneyToken, error) {
	out := make([]HoneyToken, 0)
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+honeyTokenColumns+` FROM honey_tokens
			 WHERE tenant_id = $1 AND kind = 'native' AND id > $2 ORDER BY honey_tokens.id LIMIT $3`, tenantID, afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			h, err := scanHoneyToken(rows)
			if err != nil {
				return err
			}
			out = append(out, h)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) ApplyHoneyTokenCreatedTx(ctx context.Context, tx pgx.Tx, h HoneyToken) error {
	if err := lockUpsertArbiterTx(ctx, tx, "honey_tokens", h.TenantID, h.ID); err != nil {
		return err
	}
	kind, secretName := "native", any(nil)
	var dbProvider, dbLease, dbRole, fileHost, filePath, fileKey, k8sCluster, k8sNamespace, k8sAccount, k8sSecret any
	switch {
	case h.SecretName != "":
		// A secret, database or file decoy has no bearer. Its lookup key can
		// never equal a bearer hash, which is hex.
		kind, secretName, h.TokenHash = "secret", h.SecretName, "secret-decoy:"+h.ID
	case h.DBProviderID != "":
		kind, h.TokenHash = "database", "database-decoy:"+h.ID
		dbProvider, dbLease, dbRole = h.DBProviderID, h.DBLeaseID, h.DBRole
	case h.FilePath != "":
		kind, h.TokenHash = "file", "file-decoy:"+h.ID
		fileHost, filePath, fileKey = h.FileHost, h.FilePath, h.FileKeyFingerprint
	case h.K8sServiceAccount != "":
		kind, h.TokenHash = "kubernetes", "kubernetes-decoy:"+h.ID
		k8sCluster, k8sNamespace, k8sAccount, k8sSecret = h.K8sCluster, h.K8sNamespace, h.K8sServiceAccount, h.K8sSecret
	}
	_, err := tx.Exec(ctx,
		`INSERT INTO honey_tokens (id, tenant_id, kind, name, placement, token_hash, state, created_at, secret_name,
		        db_provider_id, db_lease_id, db_role, file_host, file_path, file_key_fingerprint,
		        k8s_cluster, k8s_namespace, k8s_service_account, k8s_secret)
		 VALUES ($1, $2, $7, $3, $4, $5, 'active', $6, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
		 ON CONFLICT (id) DO NOTHING`,
		h.ID, h.TenantID, h.Name, h.Placement, h.TokenHash, h.CreatedAt, kind, secretName, dbProvider, dbLease, dbRole,
		fileHost, filePath, fileKey, k8sCluster, k8sNamespace, k8sAccount, k8sSecret)
	return err
}

// ApplyHoneyTokenTriggeredTx changes state and enqueues one alert atomically.
// Concurrent stolen-bearer requests may append duplicate observations, but only
// the transition from active produces a notification.
func (s *Store) ApplyHoneyTokenTriggeredTx(ctx context.Context, tx pgx.Tx, tenantID, id, method, path string, at time.Time) error {
	var name, placement, kind string
	var generation int
	err := tx.QueryRow(ctx,
		`UPDATE honey_tokens SET state = 'triggered', triggered_at = $3,
		 trigger_method = $4, trigger_path = $5
		 WHERE tenant_id = $1 AND id = $2 AND state = 'active'
		 RETURNING name, placement, kind, alarm_generation`,
		tenantID, id, at, method, path).Scan(&name, &placement, &kind, &generation)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	// A237L4-L1: the outbox has no unique idempotency index, so ON CONFLICT
	// below never fires; a rebuild re-projecting this trigger finds the decoy
	// active again and would page a second time. The trigger's alert was
	// queued when the event was first projected.
	if effectsAlreadyQueued(ctx) {
		return nil
	}
	alertKey := "honeytoken.triggered:" + id
	if kind == "aws" && generation > 0 {
		alertKey = fmt.Sprintf("%s:%d", alertKey, generation)
	}
	detail := "Decoy credential used; inspect honeytoken " + id + " at placement " + placement
	if kind == "aws" {
		if detail, err = awsDecoyUseDetail(ctx, tx, tenantID, id, detail); err != nil {
			return err
		}
	}
	alert, err := json.Marshal(map[string]any{
		"kind": "honeytoken.triggered", "tenant_id": tenantID,
		"operation_id": alertKey,
		"subject":      name, "detail": detail,
		"severity": "critical",
	})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key)
		 VALUES ($1, 'notification.honeytoken', $2, $3)
		 ON CONFLICT DO NOTHING`, tenantID, alert, alertKey)
	return err
}

// awsDecoyUseDetail says in the alert itself what happened and what to do: nobody has a reason
// to use a decoy key, so the person who reads this has to act without looking anything up.
func awsDecoyUseDetail(ctx context.Context, tx pgx.Tx, tenantID, id, general string) (string, error) {
	var at time.Time
	var source, call, region, keyID, account string
	err := tx.QueryRow(ctx, `SELECT u.event_time, u.source_ip_address, u.event_source || '/' || u.event_name,
		u.region, coalesce(h.aws_access_key_id, ''), u.account_id
		FROM aws_honey_uses u JOIN honey_tokens h ON h.tenant_id = u.tenant_id AND h.id = u.honey_id
		WHERE u.tenant_id = $1 AND u.honey_id = $2
		ORDER BY u.event_time DESC, u.event_id DESC LIMIT 1`, tenantID, id).Scan(&at, &source, &call, &region, &keyID, &account)
	if err == pgx.ErrNoRows {
		return general, nil
	}
	if err != nil {
		return "", err
	}
	return general + ". At " + at.UTC().Format(time.RFC3339) + " " + oneline.Text(source, 64) + " called " + oneline.Text(call, 128) +
		" in " + oneline.Text(region, 32) + " with access key " + keyID + " of account " + account +
		". Treat that place as read by somebody else: find who has the key, change every other secret stored beside it, " +
		"and check the account's trail for other calls from that address.", nil
}

func (s *Store) ApplyAWSHoneyTokenRearmedTx(ctx context.Context, tx pgx.Tx, tenantID, id string, expectedGeneration int) error {
	_, err := tx.Exec(ctx, `UPDATE honey_tokens
		SET state = 'active', alarm_generation = alarm_generation + 1,
		    triggered_at = NULL, trigger_method = NULL, trigger_path = NULL
		WHERE tenant_id = $1 AND id = $2 AND kind = 'aws' AND state = 'triggered'
		  AND alarm_generation = $3`, tenantID, id, expectedGeneration)
	return err
}

func (s *Store) ApplyHoneyTokenRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, id string, at time.Time) error {
	_, err := tx.Exec(ctx,
		`UPDATE honey_tokens SET state = 'revoked', revoked_at = COALESCE(revoked_at, $3)
		 WHERE tenant_id = $1 AND id = $2`, tenantID, id, at)
	return err
}
