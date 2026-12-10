// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// GraphInventoryVersion describes one tenant's visible rows in a committed
// read-only transaction. Its contents can be compared only by this store.
type GraphInventoryVersion struct {
	store          *Store
	tenant, origin string
	lower, upper   int64
	schema         []byte
	relations      []graphRelationVersion
	otherBackends  []graphBackendCut
}

type graphBackendCut struct {
	origin       string
	lower, upper int64
}

// For each backend, validate row ages against the cut at which that backend
// independently read this listing. A new or recycled session has no such cut.
func (v *GraphInventoryVersion) backendCut(origin string) (graphBackendCut, bool) {
	if v == nil || origin == "" {
		return graphBackendCut{}, false
	}
	if v.origin == origin {
		return graphBackendCut{origin, v.lower, v.upper}, true
	}
	for _, cut := range v.otherBackends {
		if cut.origin == origin {
			return cut, true
		}
	}
	return graphBackendCut{}, false
}

// WithEquivalentListing remembers a second session only after it independently
// read the complete tenant inventory. The caller compares everything it retains
// from that read, including the data used to enrich later authorized requests.
// The snapshots must also describe the same store, tenant, schema, physical
// relations and visible tuples. Each subsequent read still proves membership
// under RLS and uses its own backend's original transaction horizon.
func (v *GraphInventoryVersion) WithEquivalentListing(previous *GraphInventoryVersion, sameListing func() bool) *GraphInventoryVersion {
	if v == nil || previous == nil || sameListing == nil || v.store != previous.store ||
		v.tenant != previous.tenant || v.origin == "" || previous.origin == "" || v.origin == previous.origin ||
		!bytes.Equal(v.schema, previous.schema) || len(v.relations) != len(previous.relations) {
		return v
	}
	for i, row := range v.relations {
		old := previous.relations[i]
		if row.oid != old.oid || row.file != old.file || !sameGraphMembers(old.members, row.members) {
			return v
		}
	}
	if !sameListing() {
		return v
	}

	// Retain one inventory and at most eight session cuts. Evicting a cut
	// costs one fresh authorized read when that backend is next used.
	const maxBackendCuts = 8
	next := *v
	next.otherBackends = []graphBackendCut{{previous.origin, previous.lower, previous.upper}}
	for _, cut := range previous.otherBackends {
		if len(next.otherBackends) == maxBackendCuts-1 {
			break
		}
		if cut.origin != v.origin {
			next.otherBackends = append(next.otherBackends, cut)
		}
	}
	return &next
}

type graphRelationVersion struct {
	oid, file uint32
	members   []byte
	allBefore bool
}

// GraphListingInventory supplies either a complete fresh inventory or proof
// that the caller can use its previous credential nodes and binding edges.
// Access evidence is read in the current snapshot even when Reused is true.
type GraphListingInventory struct {
	Inventory GraphCredentialInventory
	Broker    []GraphCertificate
	Version   *GraphInventoryVersion
	Reused    bool
}

const (
	minListingCredentials  = 512
	maxListingCredentials  = 192 * 1024
	maxListingRelationRows = 512 * 1024
)

// ReadGraphListingInventory is for full HTTP exports without private-key DER
// matching. The ordinary inventory reader remains authoritative if the database
// lacks the features required to compare snapshots.
func (s *Store) ReadGraphListingInventory(ctx context.Context, tenantID string, includeAccess bool, previous *GraphInventoryVersion) (GraphListingInventory, error) {
	var result GraphListingInventory
	var optionalReadFailed bool
	if previous != nil && (previous.store != s || previous.tenant != tenantID) {
		previous = nil
	}
	repeatAfterCommit := false
	options := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	read := func(tx pgx.Tx) error {
		if previous != nil {
			var err error
			var declared bool
			result.Version, declared, err = s.graphInventoryVersion(ctx, tx, tenantID, previous)
			optionalReadFailed = err != nil
			if err != nil {
				return err
			}
			if declared && !repeatAfterCommit {
				// The cursor's random identity becomes stable at commit. Take one
				// new snapshot so a fresh inventory can carry its backend's cut.
				repeatAfterCommit = true
				return nil
			}
			if previous.matches(result.Version) {
				result.Reused = true
				if includeAccess {
					result.Broker, err = currentGraphBrokerEvidence(ctx, tx, tenantID)
				}
				return err
			}
		}
		if err := result.Inventory.read(ctx, tx, tenantID, false, includeAccess); err != nil {
			return err
		}
		n := len(result.Inventory.Identities) + len(result.Inventory.Certificates)
		if n < minListingCredentials || n > maxListingCredentials {
			result.Version = nil
		} else if previous == nil {
			var err error
			result.Version, _, err = s.graphInventoryVersion(ctx, tx, tenantID, nil)
			optionalReadFailed = err != nil
			return err
		}
		return nil
	}
	err := s.withTenantTxOptions(ctx, tenantID, options, read)
	if err == nil && repeatAfterCommit {
		err = s.withTenantTxOptions(ctx, tenantID, options, read)
	}
	if err == nil {
		return result, nil
	}
	if !optionalReadFailed {
		return GraphListingInventory{}, err
	}
	if err := ctx.Err(); err != nil {
		return GraphListingInventory{}, err
	}
	// A transaction pooler can reject holdable cursors. A custom schema may
	// use a view or grant access to individual columns. Start a fresh ordinary
	// tenant transaction so a failed optional probe cannot poison the read.
	inventory, err := s.ReadGraphCredentialInventory(ctx, tenantID, false, includeAccess)
	return GraphListingInventory{Inventory: inventory}, err
}

func currentGraphBrokerEvidence(ctx context.Context, tx pgx.Tx, tenantID string) ([]GraphCertificate, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, status, not_after, broker_issuance FROM certificates
		WHERE tenant_id=$1 AND id>$2 AND broker_issuance IS NOT NULL ORDER BY id`, tenantID, ZeroUUID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (GraphCertificate, error) {
		var c GraphCertificate
		err := row.Scan(&c.ID, &c.Status, &c.NotAfter, &c.BrokerIssuance)
		return c, err
	})
}

// A materialized random UUID belongs to one physical PostgreSQL session. A
// fresh backend, clone, restart or DISCARD loses that identity. The cursor is
// never read until after its declaring transaction has committed. It contains
// one random row, no tenant data, and takes no locks between transactions.
const graphOriginStatement = "DECLARE trstctl_graph_inventory_origin SCROLL CURSOR WITH HOLD FOR SELECT pg_catalog.gen_random_uuid()"

// These are exactly the heap relations read by graph credentials, their
// references and visitCertificateBindings. Other graph sources are read fresh.
var graphInventoryRelations = [...]string{"owners", "issuers", "deployment_targets", "identities", "certificates", "outbox", "identity_transitions", "connector_delivery_receipts"}

var graphMembershipSQL = buildGraphMembershipSQL()

func buildGraphMembershipSQL() string {
	var parts []string
	for i, name := range graphInventoryRelations {
		// Identifiers come only from the fixed relation list. The LIMIT bounds
		// each aggregate and a truncated relation makes the version unusable.
		// Keep the fixed-width tuple locations in scan order. A synchronized
		// sequential scan may start on another block and wrap to the beginning.
		parts = append(parts, fmt.Sprintf(`SELECT %d AS ordinal, '%s'::regclass::oid AS oid,
			pg_catalog.pg_relation_filenode('%s'::regclass) AS file,
			COALESCE(pg_catalog.string_agg(pg_catalog.tidsend(ctid),''::bytea),''::bytea) AS members,
			COALESCE(bool_and(tableoid='%s'::regclass AND pg_catalog.age(xmin)>pg_catalog.age($2::xid8::xid)),true) AS older
			FROM (SELECT ctid, tableoid, xmin FROM %s WHERE tenant_id=$1 LIMIT $3) visible`, i, name, name, name, name))
	}
	return strings.Join(parts, " UNION ALL ") + " ORDER BY ordinal"
}

// The boolean reports that this transaction declared a new session cursor.
// Its origin can first be read by a transaction after this one commits.
func (s *Store) graphInventoryVersion(ctx context.Context, tx pgx.Tx, tenantID string, previous *GraphInventoryVersion) (*GraphInventoryVersion, bool, error) {
	v := &GraphInventoryVersion{store: s, tenant: tenantID}

	// Only ordinary permanent heaps with the complete table grant can take
	// this shortcut. The row membership query below runs under active RLS.
	// Catalog defaults can change the values read from old heap tuples.
	var eligible bool
	var descriptor []byte
	var cursorStatement string
	err := tx.QueryRow(ctx, `WITH cut AS (SELECT pg_catalog.pg_current_snapshot() AS snapshot),
		shape AS (SELECT count(DISTINCT c.oid)=cardinality($2::text[]) AND bool_and(c.relkind='r' AND c.relpersistence='p' AND am.amname='heap'
				AND NOT c.relhassubclass AND pg_catalog.row_security_active(c.oid)
				AND pg_catalog.has_table_privilege(c.oid,'SELECT')
				AND (a.attisdropped OR (t.typnamespace='pg_catalog'::regnamespace AND a.attgenerated=''))) AS supported,
			pg_catalog.string_agg(pg_catalog.record_send(ROW(c.oid,c.relnamespace,c.reltoastrelid,
				a.attnum,a.attname,a.atttypid,a.atttypmod,a.attcollation,a.attisdropped,a.atthasmissing,a.attmissingval::text)),
				''::bytea ORDER BY c.oid,a.attnum) AS signature
			FROM pg_catalog.pg_class c LEFT JOIN pg_catalog.pg_am am ON am.oid=c.relam
			JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum>0
			LEFT JOIN pg_catalog.pg_type t ON t.oid=a.atttypid
			WHERE c.oid=ANY($2::text[]::regclass[]))
		SELECT pg_catalog.pg_snapshot_xmin(snapshot)::text::bigint,pg_catalog.pg_snapshot_xmax(snapshot)::text::bigint,
			CASE WHEN pg_catalog.octet_length(signature)<=262144 THEN signature END, supported AND NOT EXISTS (SELECT 1 FROM certificates
			WHERE tenant_id=$1 AND issuance_idempotency_key LIKE 'agentcsr:v2:%'),
			COALESCE((SELECT statement FROM pg_catalog.pg_cursors
				WHERE name='trstctl_graph_inventory_origin' AND is_holdable AND is_scrollable),'')
		FROM cut,shape`, tenantID, graphInventoryRelations[:]).Scan(&v.lower, &v.upper, &descriptor, &eligible, &cursorStatement)
	defer secret.Wipe(descriptor)
	if err != nil || !eligible || len(descriptor) == 0 {
		return nil, false, err
	}
	if cursorStatement == "" {
		_, err := tx.Exec(ctx, graphOriginStatement)
		return nil, err == nil, err
	}
	if cursorStatement != graphOriginStatement {
		return nil, false, nil
	}
	err = tx.QueryRow(ctx, "FETCH ABSOLUTE 1 FROM trstctl_graph_inventory_origin").Scan(&v.origin)
	if err != nil || v.origin == "" {
		return nil, false, err
	}
	v.schema = crypto.SHA256Sum(descriptor)
	prior, _ := previous.backendCut(v.origin)
	rows, err := tx.Query(ctx, graphMembershipSQL, tenantID, strconv.FormatInt(prior.lower, 10), maxListingRelationRows+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var ordinal int
		var row graphRelationVersion
		var current pgtype.DriverBytes
		if err := rows.Scan(&ordinal, &row.oid, &row.file, &current, &row.allBefore); err != nil {
			return nil, false, err
		}
		if ordinal != len(v.relations) || len(current) > 6*maxListingRelationRows {
			return nil, false, nil
		}
		row.members = previous.retainGraphMembers(ordinal, current)
		v.relations = append(v.relations, row)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(v.relations) != len(graphInventoryRelations) {
		return nil, false, nil
	}
	return v, false, nil
}

// DriverBytes expires as soon as pgx advances to the next row. An equivalent
// prior sequence is already owned and immutable. Copy a new sequence before
// advancing, including when even one tuple differs.
func (v *GraphInventoryVersion) retainGraphMembers(ordinal int, current []byte) []byte {
	if v != nil && ordinal < len(v.relations) && sameGraphMembers(v.relations[ordinal].members, current) {
		return v.relations[ordinal].members
	}
	return bytes.Clone(current)
}

// An unchanged physical location alone cannot prove an unchanged row. A later
// writer can reuse space left by a deleted row. Every visible row must also
// predate the original snapshot's oldest open transaction. Wait for the old
// in-progress writers (including subtransactions) to have settled. Limit the
// interval to half the 32-bit XID space so modular age ordering is unambiguous.
func (old *GraphInventoryVersion) matches(now *GraphInventoryVersion) bool {
	if now == nil {
		return false
	}
	cut, ok := old.backendCut(now.origin)
	if !ok || old.tenant != now.tenant || old.store != now.store ||
		now.lower < cut.upper || now.upper < cut.lower || now.upper-cut.lower >= 1<<31 || !bytes.Equal(old.schema, now.schema) || len(old.relations) != len(now.relations) {
		return false
	}
	for i, row := range now.relations {
		prior := old.relations[i]
		if !row.allBefore || row.oid != prior.oid || row.file != prior.file || !sameGraphMembers(prior.members, row.members) {
			return false
		}
	}
	return true
}

// sameGraphMembers accepts the same complete scan starting at a different
// tuple. PostgreSQL tidsend emits six bytes per (block, slot). An ordinary
// heap has only one visible row at each location in a snapshot.
func sameGraphMembers(previous, current []byte) bool {
	if len(previous) != len(current) {
		return false
	}
	if bytes.Equal(previous, current) {
		return true
	}
	const tupleBytes = 6
	if len(previous)%tupleBytes != 0 {
		return false
	}
	for start := tupleBytes; start < len(previous); start += tupleBytes {
		if bytes.Equal(previous[start:start+tupleBytes], current[:tupleBytes]) {
			tail := len(previous) - start
			return bytes.Equal(previous[start:], current[:tail]) && bytes.Equal(previous[:start], current[tail:])
		}
	}
	return false
}
