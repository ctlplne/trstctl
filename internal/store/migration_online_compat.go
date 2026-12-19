// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These already-shipped files are immutable. A pending upgrade uses a
// checksum-bound online execution plan; an applied ledger row is never rerun.
// Unknown bytes cannot fall back to the unsafe historical execution path. The
// digests are migrationChecksum digests, so the SPDX license line is outside
// them (0219's was rewritten by the 2026-09-20 relicensing; its DDL was not).
type onlineCompatibilityPlan struct {
	name, digest, table, expandSQL, index, createSQL, predicate, validateSQL, attachSQL string
	constraintName, constraintExpression                                                string
	columns                                                                             []onlineCompatibilityColumn
	indexColumns                                                                        []string
	unique                                                                              bool
}

type onlineCompatibilityColumn struct {
	name, dataType, defaultExpression string
	notNull                           bool
}

func historicalOnlinePlan(name string, body []byte) (*onlineCompatibilityPlan, error) {
	var p onlineCompatibilityPlan
	switch name {
	case "0211_connector_rollback_projection_order.sql":
		p = onlineCompatibilityPlan{
			name: name, digest: "sha256:1be56c768b33cbab18afb11f83d3663bd2e29cd72eca59b24d1896451401484b",
			table: "public.connector_delivery_receipts", index: "connector_rollback_receipts_unordered",
			columns: []onlineCompatibilityColumn{{name: "latest_event_sequence", dataType: "bigint", defaultExpression: "0"}},
			expandSQL: `ALTER TABLE public.connector_delivery_receipts ADD COLUMN latest_event_sequence bigint DEFAULT 0;
			 ALTER TABLE public.connector_delivery_receipts ADD CONSTRAINT connector_delivery_receipts_latest_event_sequence_check
			 CHECK (latest_event_sequence >= 0) NOT VALID;`,
			indexColumns: []string{"tenant_id", "id"},
			predicate:    "destination = 'connector.rollback'::text AND COALESCE(latest_event_sequence, 0::bigint) = 0",
			createSQL: `CREATE INDEX CONCURRENTLY connector_rollback_receipts_unordered
			 ON public.connector_delivery_receipts (tenant_id,id)
			 WHERE destination='connector.rollback' AND coalesce(latest_event_sequence,0)=0`,
			constraintName: "connector_delivery_receipts_latest_event_sequence_check", constraintExpression: "latest_event_sequence >= 0",
			validateSQL: `ALTER TABLE public.connector_delivery_receipts VALIDATE CONSTRAINT connector_delivery_receipts_latest_event_sequence_check`,
		}
	case "0219_notification_delivery_routing.sql":
		p = onlineCompatibilityPlan{
			name: name, digest: "sha256:d4e4640fce403643f8c1584a623139a7ff371718ea32632bc261774e6a0d5668",
			table: "public.notification_delivery_receipts", index: "notification_delivery_receipts_command_idx",
			columns: []onlineCompatibilityColumn{
				{name: "routing_source", dataType: "text", defaultExpression: "''::text", notNull: true},
				{name: "routing_policy_id", dataType: "text", defaultExpression: "''::text", notNull: true},
				{name: "routing_policy_scope", dataType: "text", defaultExpression: "''::text", notNull: true},
				{name: "routing_policy_digest", dataType: "text", defaultExpression: "''::text", notNull: true},
			},
			expandSQL: `ALTER TABLE public.notification_delivery_receipts
			 ADD COLUMN routing_source text NOT NULL DEFAULT '', ADD COLUMN routing_policy_id text NOT NULL DEFAULT '',
			 ADD COLUMN routing_policy_scope text NOT NULL DEFAULT '', ADD COLUMN routing_policy_digest text NOT NULL DEFAULT '';`,
			indexColumns: []string{"tenant_id", "destination", "notification_key_digest"},
			createSQL: `CREATE INDEX CONCURRENTLY notification_delivery_receipts_command_idx
			 ON public.notification_delivery_receipts (tenant_id,destination,notification_key_digest)`,
		}
	case "0253_pam_early_revocation.sql":
		p = onlineCompatibilityPlan{
			name: name, digest: "sha256:2d176dce948b0d8d60d3398d1dca2520eae2828a7a2b2af4a67561ca5b89a7ab",
			table: "public.pam_sessions", index: "pam_sessions_revoking_idx",
			columns: []onlineCompatibilityColumn{
				{name: "revocation_requested_by", dataType: "text", defaultExpression: "''::text", notNull: true},
				{name: "revocation_reason", dataType: "text", defaultExpression: "''::text", notNull: true},
				{name: "revocation_requested_at", dataType: "timestamp with time zone"},
			},
			expandSQL: `ALTER TABLE public.pam_sessions
			 ADD COLUMN revocation_requested_by text NOT NULL DEFAULT '',
			 ADD COLUMN revocation_reason text NOT NULL DEFAULT '',
			 ADD COLUMN revocation_requested_at timestamptz;`,
			indexColumns: []string{"tenant_id", "revocation_requested_at", "id"},
			predicate:    "status = 'revoking'::text",
			createSQL: `CREATE INDEX CONCURRENTLY pam_sessions_revoking_idx
			 ON public.pam_sessions (tenant_id,revocation_requested_at,id)
			 WHERE status='revoking'`,
		}
	case "0416_pam_discovery_outbox.sql":
		p = onlineCompatibilityPlan{
			name: name, digest: "sha256:c6dafc6f1a4a0ad247f7033a9dc4605e7ac9a01fdc367f7e147deb7f09e743ba",
			table: "public.pam_discovery_runs", index: "pam_discovery_runs_pending_source_idx", unique: true,
			columns: []onlineCompatibilityColumn{
				{name: "scan_intent", dataType: "jsonb"},
				{name: "outbox_id", dataType: "bigint"},
			},
			indexColumns: []string{"tenant_id", "provider_id"},
			predicate:    "status = 'queued'::text",
			createSQL: `CREATE UNIQUE INDEX CONCURRENTLY pam_discovery_runs_pending_source_idx
			 ON public.pam_discovery_runs(tenant_id,provider_id) WHERE status='queued'`,
		}
	case "0417_service_account_rotation.sql":
		p = onlineCompatibilityPlan{
			name: name, digest: "sha256:e38f4b750e0096d0a093261c7119b12ca574667f637222fd9fc012f987381338",
			table: "public.secret_static_rotation_commands", index: "secret_static_rotation_dependent_parent_idx", unique: true,
			columns:      []onlineCompatibilityColumn{{name: "dependent_change_id", dataType: "uuid"}},
			indexColumns: []string{"tenant_id", "dependent_change_id"},
			predicate:    "dependent_change_id IS NOT NULL",
			createSQL: `CREATE UNIQUE INDEX CONCURRENTLY secret_static_rotation_dependent_parent_idx
			 ON public.secret_static_rotation_commands(tenant_id,dependent_change_id) WHERE dependent_change_id IS NOT NULL`,
		}
	case "0504_ticket_intake_source.sql":
		p = onlineCompatibilityPlan{
			name: name, digest: "sha256:f29b0d898c2cb273f44f0eef43891b8a809cd90ddcb38c443a4d4d4164fc1ea8",
			table: "public.issuance_requests", index: "issuance_requests_ticket_source_idx",
			columns:      []onlineCompatibilityColumn{{name: "ticket_source", dataType: "text", defaultExpression: "''::text", notNull: true}},
			indexColumns: []string{"tenant_id", "ticket_source", "ticket_ref"},
			predicate:    "ticket_source <> ''::text",
			createSQL: `CREATE INDEX CONCURRENTLY issuance_requests_ticket_source_idx
			 ON public.issuance_requests(tenant_id,ticket_source,ticket_ref) WHERE ticket_source <> ''`,
		}
	case "0635_expiry_recovery.sql":
		p = onlineCompatibilityPlan{
			name: name, digest: "sha256:c202356a8b1deb14586cb498ca748ee010e5e01bfbc53b67749fc4689e2c1b0c",
			table: "public.notification_responses", index: "notification_recovery_watch",
			columns: []onlineCompatibilityColumn{{name: "recovery", dataType: "jsonb"}, {name: "recovery_sequence", dataType: "bigint"}},
			expandSQL: `ALTER TABLE public.notification_responses
			 ADD COLUMN recovery jsonb, ADD COLUMN recovery_sequence bigint,
			 ADD CONSTRAINT notification_recovery_version CHECK (
			   (recovery IS NULL AND recovery_sequence IS NULL)
			   OR (recovery IS NOT NULL AND recovery_sequence IS NOT NULL AND recovery_sequence>0
			       AND recovery ? 'state' AND recovery->>'state' IN ('resolved','reopened'))) NOT VALID;`,
			indexColumns: []string{"tenant_id", "notice_key"},
			predicate:    "state = 'accepted'::text AND (recovery ->> 'state'::text) = 'resolved'::text",
			createSQL: `CREATE INDEX CONCURRENTLY notification_recovery_watch
			 ON public.notification_responses(tenant_id,notice_key)
			 WHERE state='accepted' AND recovery->>'state'='resolved'`,
			constraintName:       "notification_recovery_version",
			constraintExpression: "recovery IS NULL AND recovery_sequence IS NULL OR recovery IS NOT NULL AND recovery_sequence IS NOT NULL AND recovery_sequence > 0 AND recovery ? 'state'::text AND ((recovery ->> 'state'::text) = ANY (ARRAY['resolved'::text, 'reopened'::text]))",
			validateSQL:          `ALTER TABLE public.notification_responses VALIDATE CONSTRAINT notification_recovery_version`,
		}
	case "0530_notification_routing_tenant_identity.sql":
		p = onlineCompatibilityPlan{
			name: name, digest: "sha256:43a2a6b9b5f0d8577c393068c80f5c876bf695f8e058e379d5e7d89c8ebeccc2",
			table: "public.notification_routing_policies", index: "notification_routing_policies_tenant_primary_uq",
			unique: true, indexColumns: []string{"tenant_id", "id"},
			createSQL: `CREATE UNIQUE INDEX CONCURRENTLY notification_routing_policies_tenant_primary_uq
			 ON public.notification_routing_policies (tenant_id,id)`,
			attachSQL: `-- online-safe: a valid tenant-scoped index is built concurrently before this short metadata-only primary-key attachment. The populated migration 0530 harness verifies existing rows and both tenant identities.
			ALTER TABLE public.notification_routing_policies
			 DROP CONSTRAINT notification_routing_policies_pkey,
			 DROP CONSTRAINT notification_routing_policies_tenant_id_id_key,
			 ADD CONSTRAINT notification_routing_policies_pkey
			 PRIMARY KEY USING INDEX notification_routing_policies_tenant_primary_uq`,
		}
	default:
		return nil, nil
	}
	if migrationChecksum(body) != p.digest {
		return nil, fmt.Errorf("%w: online execution of %s requires its immutable shipped bytes", ErrMigrationChecksumMismatch, name)
	}
	// The shipped migration remains the ledger identity. The index migrations
	// move their build out of the expansion transaction; the primary-key plan
	// prepares its index before the short constraint attachment.
	if name == "0416_pam_discovery_outbox.sql" || name == "0417_service_account_rotation.sql" || name == "0504_ticket_intake_source.sql" {
		old := "CREATE INDEX " + p.index
		if p.unique {
			old = "CREATE UNIQUE INDEX " + p.index
		}
		start := strings.Index(string(body), old)
		if start < 0 {
			return nil, fmt.Errorf("store: online migration %s has no expected shipped index", name)
		}
		end := strings.IndexByte(string(body)[start:], ';')
		if end < 0 || strings.Count(string(body), old) != 1 {
			return nil, fmt.Errorf("store: online migration %s has an ambiguous shipped index", name)
		}
		end += start + 1
		p.expandSQL = string(body[:start]) + string(body[end:])
	}
	return &p, nil
}

type onlineCompatibilityQuery interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// Only schema metadata is read. A partial/mismatched expansion is refused,
// rather than trusting IF NOT EXISTS to mean the existing shape is correct.
func (p *onlineCompatibilityPlan) columnsPresent(ctx context.Context, q onlineCompatibilityQuery) (bool, error) {
	present := 0
	for _, column := range p.columns {
		var dataType, expression, identity, generated string
		var notNull, ordinary bool
		err := q.QueryRow(ctx,
			//trstctl:system-query — cross-tenant system migration recovery reads only exact PostgreSQL column catalog metadata; no tenant_id or tenant payload is returned (AN-1 exemption).
			`SELECT a.atttypid::regtype::text,a.attnotnull,coalesce(pg_get_expr(d.adbin,d.adrelid),''),
			 a.attidentity::text,a.attgenerated::text,
			 a.atttypmod=-1 AND a.attndims=0 AND a.attislocal AND a.attinhcount=0 AND a.attcollation=t.typcollation
			 FROM pg_attribute a JOIN pg_type t ON t.oid=a.atttypid
			 LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
			 WHERE a.attrelid=$1::regclass AND a.attname=$2 AND a.attnum>0 AND NOT a.attisdropped`, p.table, column.name).
			Scan(&dataType, &notNull, &expression, &identity, &generated, &ordinary)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, err
		}
		if dataType != column.dataType || notNull != column.notNull || expression != column.defaultExpression || identity != "" || generated != "" || !ordinary {
			return false, fmt.Errorf("store: online migration %s refuses mismatched column %s", p.name, column.name)
		}
		present++
	}
	if present != 0 && present != len(p.columns) {
		return false, fmt.Errorf("store: online migration %s refuses a partial column expansion", p.name)
	}
	return present == len(p.columns), nil
}

func (p *onlineCompatibilityPlan) checkConstraint(ctx context.Context, q onlineCompatibilityQuery) (bool, error) {
	if p.validateSQL == "" {
		return true, nil
	}
	var kind, expression string
	var valid, noInherit bool
	err := q.QueryRow(ctx,
		//trstctl:system-query — cross-tenant system migration recovery checks the exact catalog constraint and its validation bit; no tenant_id or row values leave PostgreSQL (AN-1 exemption).
		`SELECT contype::text,convalidated,connoinherit,pg_get_expr(conbin,conrelid,true)
		 FROM pg_constraint WHERE conrelid=$1::regclass AND conname=$2`, p.table, p.constraintName).
		Scan(&kind, &valid, &noInherit, &expression)
	if err != nil {
		return false, fmt.Errorf("store: online migration %s cannot verify its constraint: %w", p.name, err)
	}
	if kind != "c" || noInherit || expression != p.constraintExpression {
		return false, fmt.Errorf("store: online migration %s refuses a mismatched constraint", p.name)
	}
	return valid, nil
}

// A retry can arrive after expansion committed but before the concurrent index
// finished. Verify the other objects before treating that expansion as complete.
func (p *onlineCompatibilityPlan) verifyExpansion(ctx context.Context, q onlineCompatibilityQuery) error {
	switch p.name {
	case "0416_pam_discovery_outbox.sql":
		var nullable, checkValid bool
		var kind, expression string
		err := q.QueryRow(ctx,
			//trstctl:system-query — cross-tenant system migration verifies one exact schema-qualified constraint; catalog metadata contains no tenant_id or tenant row values (AN-1 exemption).
			`SELECT NOT a.attnotnull,c.contype::text,c.convalidated,pg_get_expr(c.conbin,c.conrelid)
			 FROM pg_attribute a JOIN pg_constraint c ON c.conrelid=a.attrelid
			 WHERE a.attrelid='public.pam_discovery_runs'::regclass AND a.attname='finished_at'
			 AND c.conname='pam_discovery_runs_status_check'`).Scan(&nullable, &kind, &checkValid, &expression)
		if err != nil {
			return fmt.Errorf("store: online migration %s cannot verify discovery expansion: %w", p.name, err)
		}
		if !nullable || kind != "c" || !checkValid ||
			!strings.Contains(expression, "'queued'::text") || !strings.Contains(expression, "'completed'::text") || !strings.Contains(expression, "'failed'::text") {
			return fmt.Errorf("store: online migration %s refuses incomplete discovery run constraint/column", p.name)
		}
	case "0417_service_account_rotation.sql":
		var rotations, steps, observed bool
		err := q.QueryRow(ctx,
			//trstctl:system-query — cross-tenant system migration verifies only exact schema objects and RLS flags; no tenant_id or tenant row values leave PostgreSQL (AN-1 exemption).
			`SELECT EXISTS(SELECT 1 FROM pg_class WHERE oid=to_regclass('public.service_account_rotations')
			 AND relkind='r' AND relrowsecurity AND relforcerowsecurity),
			 EXISTS(SELECT 1 FROM pg_class WHERE oid=to_regclass('public.service_account_rotation_steps')
			 AND relkind='r' AND relrowsecurity AND relforcerowsecurity),
			 EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('public.service_account_host_scans')
			 AND attname='observed_event_id' AND atttypid='text'::regtype AND NOT attnotnull AND NOT attisdropped)`).
			Scan(&rotations, &steps, &observed)
		if err != nil {
			return fmt.Errorf("store: online migration %s cannot verify rotation expansion: %w", p.name, err)
		}
		if !rotations || !steps || !observed {
			return fmt.Errorf("store: online migration %s refuses incomplete rotation expansion", p.name)
		}
	}
	return nil
}

func (p *onlineCompatibilityPlan) expand(ctx context.Context, conn *pgxpool.Conn) error {
	present, err := p.columnsPresent(ctx, conn)
	if err != nil {
		return err
	}
	if present {
		if _, err := p.checkConstraint(ctx, conn); err != nil {
			return err
		}
		return p.verifyExpansion(ctx, conn)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, p.expandSQL); err != nil {
		return err
	}
	present, err = p.columnsPresent(ctx, tx)
	if err != nil {
		return err
	}
	if !present {
		return fmt.Errorf("store: online migration %s did not establish its exact columns", p.name)
	}
	if _, err := p.checkConstraint(ctx, tx); err != nil {
		return err
	}
	if err := p.verifyExpansion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *onlineCompatibilityPlan) indexState(ctx context.Context, conn *pgxpool.Conn) (exists, valid bool, err error) {
	var kind, method, predicate string
	var rightTable, unique, primary, exclusion, noExpressions, ready bool
	var keyCount, totalCount int
	var columns []string
	err = conn.QueryRow(ctx,
		//trstctl:system-query — cross-tenant system online-DDL recovery reads one schema-qualified index's definition and readiness; it exposes only catalog data, never tenant_id values or application payloads (AN-1 exemption).
		`SELECT c.relkind::text,i.indrelid=$1::regclass,a.amname,i.indisunique,i.indisprimary,i.indisexclusion,
		 i.indnkeyatts,i.indnatts,i.indexprs IS NULL,
		 ARRAY(SELECT pg_get_indexdef(i.indexrelid,n,false) FROM generate_series(1,i.indnkeyatts) n),
		 coalesce(pg_get_expr(i.indpred,i.indrelid,true),''),i.indisvalid,i.indisready
		 FROM pg_class c JOIN pg_namespace ns ON ns.oid=c.relnamespace
		 LEFT JOIN pg_index i ON i.indexrelid=c.oid LEFT JOIN pg_am a ON a.oid=c.relam
		 WHERE ns.nspname='public' AND c.relname=$2`, p.table, p.index).
		Scan(&kind, &rightTable, &method, &unique, &primary, &exclusion, &keyCount, &totalCount, &noExpressions, &columns, &predicate, &valid, &ready)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if kind != "i" || !rightTable || method != "btree" || unique != p.unique || primary || exclusion || !noExpressions || keyCount != len(p.indexColumns) || totalCount != keyCount || !slices.Equal(columns, p.indexColumns) || strings.Join(strings.Fields(predicate), " ") != p.predicate {
		return true, false, fmt.Errorf("store: online migration %s refuses same-name index with a different definition", p.name)
	}
	return true, valid && ready, nil
}

func (p *onlineCompatibilityPlan) apply(ctx context.Context, conn *pgxpool.Conn) error {
	if p.attachSQL != "" {
		return p.applyPrimaryKeyAttachment(ctx, conn)
	}
	if err := p.expand(ctx, conn); err != nil {
		return err
	}
	exists, valid, err := p.indexState(ctx, conn)
	if err != nil {
		return err
	}
	if exists && !valid {
		if _, err := conn.Exec(ctx, p.dropSQL()); err != nil {
			return err
		}
	}
	if !valid {
		if _, err := conn.Exec(ctx, p.createSQL); err != nil {
			return err
		}
	}
	exists, valid, err = p.indexState(ctx, conn)
	if err != nil {
		return err
	}
	if !exists || !valid {
		return fmt.Errorf("store: online migration %s index is not ready", p.name)
	}
	validated, err := p.checkConstraint(ctx, conn)
	if err != nil {
		return err
	}
	if !validated {
		if _, err := conn.Exec(ctx, p.validateSQL); err != nil {
			return err
		}
		validated, err = p.checkConstraint(ctx, conn)
		if err != nil {
			return err
		}
		if !validated {
			return fmt.Errorf("store: online migration %s constraint remains unvalidated", p.name)
		}
	}
	return nil
}

func (p *onlineCompatibilityPlan) primaryKeyColumns(ctx context.Context, q onlineCompatibilityQuery) ([]string, error) {
	var columns []string
	err := q.QueryRow(ctx,
		//trstctl:system-query — cross-tenant system migration reads only the exact table's PostgreSQL constraint columns; no tenant rows or payloads are selected (AN-1 exemption).
		`SELECT ARRAY(SELECT a.attname::text
		 FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum,position)
		 JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum
		 ORDER BY k.position)
		 FROM pg_constraint c WHERE c.conrelid=$1::regclass
		 AND c.conname='notification_routing_policies_pkey' AND c.contype='p'`, p.table).Scan(&columns)
	if err != nil {
		return nil, fmt.Errorf("store: online migration %s cannot verify primary key: %w", p.name, err)
	}
	return columns, nil
}

func (p *onlineCompatibilityPlan) applyPrimaryKeyAttachment(ctx context.Context, conn *pgxpool.Conn) error {
	columns, err := p.primaryKeyColumns(ctx, conn)
	if err != nil {
		return err
	}
	if slices.Equal(columns, p.indexColumns) {
		return nil
	}
	if !slices.Equal(columns, []string{"id"}) {
		return fmt.Errorf("store: online migration %s refuses an unexpected primary key", p.name)
	}
	exists, valid, err := p.indexState(ctx, conn)
	if err != nil {
		return err
	}
	if exists && !valid {
		if _, err := conn.Exec(ctx, p.dropSQL()); err != nil {
			return err
		}
	}
	if !valid {
		if _, err := conn.Exec(ctx, p.createSQL); err != nil {
			return err
		}
	}
	if _, valid, err := p.indexState(ctx, conn); err != nil || !valid {
		if err != nil {
			return err
		}
		return fmt.Errorf("store: online migration %s primary-key index is not ready", p.name)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '5s'`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, p.attachSQL); err != nil {
		return err
	}
	columns, err = p.primaryKeyColumns(ctx, tx)
	if err != nil {
		return err
	}
	if !slices.Equal(columns, p.indexColumns) {
		return fmt.Errorf("store: online migration %s did not attach the tenant primary key", p.name)
	}
	return tx.Commit(ctx)
}

// The original checksum still identifies the immutable shipped migration.
// This is the ordered DDL plan, including conditional recovery steps, not a
// claim that a retry re-executed every statement. The ledger records its digest.
func (p *onlineCompatibilityPlan) executionSQL() string {
	if p.attachSQL != "" {
		return p.dropSQL() + ";\n" + p.createSQL + ";\n" + p.attachSQL + ";\n"
	}
	return p.expandSQL + "\n" + p.dropSQL() + ";\n" + p.createSQL + ";\n" + p.validateSQL + ";\n"
}

func (p *onlineCompatibilityPlan) dropSQL() string {
	return "DROP INDEX CONCURRENTLY public." + pgx.Identifier{p.index}.Sanitize()
}
