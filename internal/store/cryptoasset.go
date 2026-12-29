// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CryptoAsset is one classified cryptographic observation in the CBOM (F52).
type CryptoAsset struct {
	Supplier               *CBOMSupplierObservation
	CertificateFingerprint string
	ID                     string
	TenantID               string
	Kind                   string
	Location               string
	Algorithm              string
	KeyBits                int
	Protocol               string
	Cipher                 string
	Library                string
	Strength               string
	QuantumVulnerable      bool
	OutOfPolicy            bool
	Reasons                []string
	// ImportSource is the CBOM import source whose import last observed
	// this fact (X6-L3); empty for trstctl's own scans.
	ImportSource string
	// ConfigSource is "default" for a host-config fact a product reaches
	// only through its built-in default, and ProductVersion the installed
	// package whose default it is (X2-L7); both empty for a stated fact.
	ConfigSource   string
	ProductVersion string
	CreatedAt      time.Time
	// ObservedBy names the agent whose report this fact came from, and LastObservedAt is
	// when it was last observed. Both are empty for a fact the control plane read itself
	// before they were kept.
	ObservedBy     string
	LastObservedAt *time.Time
}

// signature identifies an asset within a tenant: the kind, location, and the
// specific crypto fact it describes. Re-scanning the same usage refreshes the
// existing row rather than duplicating it.
func (a CryptoAsset) Signature() string {
	parts := []string{a.Kind, a.Location, a.Algorithm, strconv.Itoa(a.KeyBits), a.Protocol, a.Cipher}
	// A product default is a different fact from the same value stated in the
	// file (X2-L7). Only a default extends the signature, so every stated
	// fact keeps the identity it always had.
	if a.ConfigSource != "" {
		parts = append(parts, a.ConfigSource)
	}
	return strings.Join(parts, "|")
}

// StableCryptoAssetID derives the same UUID every time for a tenant-scoped asset
// signature. A CBOM row is a projection of cbom.asset.observed, so replaying the log
// must not mint a different primary key each rebuild.
func StableCryptoAssetID(tenantID, signature string) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("trstctl:crypto-asset:"+tenantID+":"+signature)).String()
}

// UpsertCryptoAsset inserts or refreshes a crypto asset by (tenant, signature),
// returning it with its id and created_at. Tenant-scoped (RLS-enforced).
func (s *Store) UpsertCryptoAsset(ctx context.Context, a CryptoAsset) (CryptoAsset, error) {
	if err := validateCryptoAssetFingerprint(a); err != nil {
		return a, err
	}
	reasons := a.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	signature := a.Signature()
	if a.ID == "" {
		a.ID = StableCryptoAssetID(a.TenantID, signature)
	}
	err := s.WithTenant(ctx, a.TenantID, func(tx pgx.Tx) error {
		// The direct writer derives the same ID as event replay; join the
		// projector's arbiter lock before either unique index is touched.
		if err := lockUpsertArbiterTx(ctx, tx, "crypto_assets", a.TenantID, signature); err != nil {
			return err
		}
		return tx.QueryRow(ctx,
			`INSERT INTO crypto_assets
			        (id, tenant_id, signature, kind, location, algorithm, key_bits, protocol, cipher,
			         library, strength, quantum_vulnerable, out_of_policy, reasons, certificate_fingerprint,
			         config_source, product_version, supplier_observation)
			 VALUES ($14, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $15, $16, $17, $18)
			 ON CONFLICT (tenant_id, signature) DO UPDATE
			    SET key_bits = EXCLUDED.key_bits, library = EXCLUDED.library, strength = EXCLUDED.strength,
			        quantum_vulnerable = EXCLUDED.quantum_vulnerable, out_of_policy = EXCLUDED.out_of_policy,
			        reasons = EXCLUDED.reasons, is_active = true, certificate_fingerprint = EXCLUDED.certificate_fingerprint,
			        config_source = EXCLUDED.config_source, product_version = EXCLUDED.product_version, supplier_observation = EXCLUDED.supplier_observation
			 RETURNING id::text, created_at`,
			a.TenantID, signature, a.Kind, a.Location, a.Algorithm, a.KeyBits, a.Protocol, a.Cipher,
			a.Library, a.Strength, a.QuantumVulnerable, a.OutOfPolicy, reasons, a.ID, a.CertificateFingerprint,
			a.ConfigSource, a.ProductVersion, a.Supplier).
			Scan(&a.ID, &a.CreatedAt)
	})
	return a, err
}

// ApplyCryptoAssetObservedTx projects one cbom.asset.observed event on the caller's
// transaction. Asset id handles a fact whose signature changed during migration;
// signature handles independently observed equivalent facts. The stream sequence
// makes both conflict paths monotonic under direct projection plus tail replay.
func (s *Store) ApplyCryptoAssetObservedTx(ctx context.Context, tx pgx.Tx, a CryptoAsset, eventSequence uint64, observedAt time.Time) error {
	if err := validateCryptoAssetFingerprint(a); err != nil {
		return err
	}
	reasons := a.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	signature := a.Signature()
	if a.ID == "" {
		a.ID = StableCryptoAssetID(a.TenantID, signature)
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	sequence, err := cryptoAssetEventSequence(eventSequence)
	if err != nil {
		return err
	}
	// Resolve the immutable asset id first. A migration can change the public
	// crypto fact (and therefore its signature), but an older observation still
	// carries the original id. The sequence predicate makes that delayed replay a
	// no-op instead of letting it move the row backward.
	tag, err := tx.Exec(ctx,
		`UPDATE crypto_assets
		    SET signature = $3, kind = $4, location = $5, algorithm = $6, key_bits = $7,
		        protocol = $8, cipher = $9, library = $10, strength = $11,
		        quantum_vulnerable = $12, out_of_policy = $13, reasons = $14,
		        event_sequence = $15, is_active = true, certificate_fingerprint = $16,
		        import_source = $17, config_source = $18, product_version = $19, supplier_observation = $20,
		        observed_by = $21, last_observed_at = $22
		  WHERE tenant_id = $1 AND id = $2 AND event_sequence <= $15`,
		a.TenantID, a.ID, signature, a.Kind, a.Location, a.Algorithm, a.KeyBits,
		a.Protocol, a.Cipher, a.Library, a.Strength, a.QuantumVulnerable, a.OutOfPolicy,
		reasons, sequence, a.CertificateFingerprint, a.ImportSource, a.ConfigSource, a.ProductVersion, a.Supplier,
		a.ObservedBy, observedAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 0 {
		return nil
	}
	var idExists bool
	if err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM crypto_assets WHERE tenant_id = $1 AND id = $2)`,
		a.TenantID, a.ID).Scan(&idExists); err != nil {
		return err
	}
	if idExists {
		// A newer event already owns this row. This is the normal delayed-tail
		// case after a synchronous migration or rollback projection.
		return nil
	}
	if err := lockUpsertArbiterTx(ctx, tx, "crypto_assets", a.TenantID, signature); err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO crypto_assets
		        (id, tenant_id, signature, kind, location, algorithm, key_bits, protocol, cipher,
		         library, strength, quantum_vulnerable, out_of_policy, reasons, created_at,
		         event_sequence, is_active, certificate_fingerprint, import_source, config_source, product_version, supplier_observation,
		         observed_by, last_observed_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, true, $17, $18, $19, $20, $21, $22, $15)
		 ON CONFLICT (tenant_id, signature) DO UPDATE
		    SET key_bits = EXCLUDED.key_bits, library = EXCLUDED.library, strength = EXCLUDED.strength,
		        quantum_vulnerable = EXCLUDED.quantum_vulnerable, out_of_policy = EXCLUDED.out_of_policy,
		        reasons = EXCLUDED.reasons, event_sequence = EXCLUDED.event_sequence, is_active = true, certificate_fingerprint = EXCLUDED.certificate_fingerprint,
		        import_source = EXCLUDED.import_source, config_source = EXCLUDED.config_source, product_version = EXCLUDED.product_version, supplier_observation = EXCLUDED.supplier_observation,
		        observed_by = EXCLUDED.observed_by, last_observed_at = EXCLUDED.last_observed_at
		  WHERE EXCLUDED.event_sequence >= crypto_assets.event_sequence`,
		a.ID, a.TenantID, signature, a.Kind, a.Location, a.Algorithm, a.KeyBits, a.Protocol, a.Cipher,
		a.Library, a.Strength, a.QuantumVulnerable, a.OutOfPolicy, reasons, observedAt, sequence, a.CertificateFingerprint, a.ImportSource,
		a.ConfigSource, a.ProductVersion, a.Supplier, a.ObservedBy)
	return err
}

// ApplyCryptoSourceReconciledTx retires facts absent from one complete source
// observation. It runs only as a projection of cbom.source.reconciled; the old
// rows remain as sequence-fenced tombstones for audit and deterministic replay.
func (s *Store) ApplyCryptoSourceReconciledTx(ctx context.Context, tx pgx.Tx, tenantID, sourceKind, location string, observedIDs []string, eventSequence uint64) error {
	if location == "" {
		return errors.New("store: CBOM reconciliation requires a source location")
	}
	var kinds []string
	// A host agent's report (X2-L5R) is its host's whole inventory of a
	// kind: location names the host, and the assets are those at
	// "<host>:<path>".
	byHost := false
	switch sourceKind {
	case "host-config":
		kinds = []string{"host-config"}
	case "tls-endpoints":
		kinds = []string{"tls-endpoint", "certificate-key"}
	case RelayCertificateSource:
		// A scan agent reports the certificate of an endpoint, not its protocol.
		kinds = []string{"certificate-key"}
	case AgentCryptoLibrarySource:
		kinds, byHost = []string{"crypto-library"}, true
	case AgentKeystoreSource:
		kinds, byHost = []string{"keystore-key"}, true
	case AgentPrivateKeySource:
		kinds, byHost = []string{"key-file"}, true
	default:
		return fmt.Errorf("store: unsupported CBOM reconciliation source %q", sourceKind)
	}
	at := `location = $2`
	if byHost {
		at = `starts_with(location, $2 || ':')`
	}
	if len(observedIDs) > 1024 {
		return errors.New("store: CBOM reconciliation exceeds the finding limit")
	}
	seen := make(map[string]struct{}, len(observedIDs))
	for _, id := range observedIDs {
		parsed, err := uuid.Parse(id)
		if err != nil || parsed.String() != id {
			return fmt.Errorf("store: CBOM reconciliation has invalid asset id %q", id)
		}
		if _, duplicate := seen[id]; duplicate {
			return fmt.Errorf("store: CBOM reconciliation repeats asset id %q", id)
		}
		seen[id] = struct{}{}
	}
	sequence, err := cryptoAssetEventSequence(eventSequence)
	if err != nil {
		return err
	}
	// A forged or mismatched observed list must never retire another tenant's or
	// another source's assets. A later event may already have tombstoned a valid
	// reference, so existence and provenance are checked without is_active.
	var matched int
	if err := tx.QueryRow(ctx,
		`SELECT count(*) FROM crypto_assets
		  WHERE tenant_id = $1 AND `+at+` AND kind = ANY($3::text[]) AND id::text = ANY($4::text[])`,
		tenantID, location, kinds, observedIDs).Scan(&matched); err != nil {
		return err
	}
	if matched != len(observedIDs) {
		return errors.New("store: CBOM reconciliation references assets outside its tenant or source")
	}
	_, err = tx.Exec(ctx,
		`UPDATE crypto_assets SET is_active = false, event_sequence = $5
		  WHERE tenant_id = $1 AND `+at+` AND kind = ANY($3::text[])
		    AND NOT (id::text = ANY($4::text[])) AND is_active AND event_sequence < $5`,
		tenantID, location, kinds, observedIDs, sequence)
	return err
}

// The CBOM reconciliation sources of a host agent's reports (X2-L5R): its
// TLS libraries, Go programs and Java installations, its keystore keys, and
// its private key files.
const (
	AgentCryptoLibrarySource = "agent-crypto-libraries"
	AgentKeystoreSource      = "agent-keystores"
	AgentPrivateKeySource    = "agent-private-keys"
)

// importedCryptoAssetKinds are the kinds a CBOM import records (internal/cbom).
var importedCryptoAssetKinds = []string{"imported-algorithm", "imported-certificate", "imported-key", "imported-protocol", "imported-library"}

// cbomImportSourceName is the discovery source name prefix of a CBOM import
// (sourcecatalog.CBOMImportSourcePrefix).
const cbomImportSourceName = "cbom-import:"

// ApplyCryptoImportReconciledTx retires the facts an earlier import of source
// recorded that the import whose observations began at observedFrom did not
// observe again (X6-L3): a newer BOM's dropped assets. It runs only as a
// projection of cbom.import.reconciled. Every fact the import observed was
// projected at a sequence from observedFrom on, so the source's active rows
// below it are exactly what the BOM no longer lists; they stay as
// sequence-fenced tombstones, and a later observation reactivates one.
//
// A row recorded before imports named their source (import_source empty) is
// the source's when its location is under "<source>:" and under no longer
// import source of the tenant, which owns "<source>:<rest>:" itself; it is
// claimed for the source as it is retired.
func (s *Store) ApplyCryptoImportReconciledTx(ctx context.Context, tx pgx.Tx, tenantID, source string, observedFrom, eventSequence uint64) error {
	if source == "" || len(source) > 200 {
		return errors.New("store: CBOM import reconciliation requires its import source")
	}
	if observedFrom == 0 || observedFrom >= eventSequence {
		return fmt.Errorf("store: CBOM import reconciliation observed from sequence %d, not before its own %d", observedFrom, eventSequence)
	}
	from, err := cryptoAssetEventSequence(observedFrom)
	if err != nil {
		return err
	}
	sequence, err := cryptoAssetEventSequence(eventSequence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`UPDATE crypto_assets SET is_active = false, event_sequence = $4, import_source = $2
		  WHERE tenant_id = $1 AND is_active AND event_sequence < $3
		    AND (import_source = $2::text
		         OR (import_source = '' AND kind = ANY($5::text[]) AND starts_with(location, $2::text || ':')
		             AND NOT EXISTS (
		                 SELECT 1 FROM discovery_sources d
		                  WHERE d.tenant_id = $1
		                    AND starts_with(d.name, $6::text || $2::text || ':')
		                    AND starts_with(crypto_assets.location, substr(d.name, length($6::text) + 1) || ':'))))`,
		tenantID, source, from, sequence, importedCryptoAssetKinds, cbomImportSourceName)
	return err
}

// CryptoAssetIDsRetiredByImport lists the rows one cbom.import.reconciled
// event (at eventSequence) retired for source (X6-L3).
func (s *Store) CryptoAssetIDsRetiredByImport(ctx context.Context, tenantID, source string, eventSequence uint64) ([]string, error) {
	sequence, err := cryptoAssetEventSequence(eventSequence)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id::text FROM crypto_assets
			  WHERE tenant_id = $1 AND import_source = $2 AND NOT is_active AND event_sequence = $3
			  ORDER BY id`, tenantID, source, sequence)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	return ids, err
}

// ApplyCryptoAssetMigratedTx projects a licensed crypto migration completion
// onto the existing CBOM row. The identity of the observed asset stays stable
// (same id); only the public crypto fact changes from the original algorithm to
// the served transition algorithm. Tenant_id is both in the RLS context and in
// the predicate (AN-1).
func (s *Store) ApplyCryptoAssetMigratedTx(ctx context.Context, tx pgx.Tx, a CryptoAsset, eventSequence uint64, observedAt time.Time) error {
	return s.replaceCryptoAssetTx(ctx, tx, a, eventSequence, observedAt, false)
}

// ApplyCryptoAssetRolledBackTx restores the previous public crypto fact for a CBOM
// row after a migration rollback. Like migration completion, this is a projection of
// an immutable event rather than an imperative read-model mutation.
func (s *Store) ApplyCryptoAssetRolledBackTx(ctx context.Context, tx pgx.Tx, a CryptoAsset, eventSequence uint64, observedAt time.Time) error {
	return s.replaceCryptoAssetTx(ctx, tx, a, eventSequence, observedAt, true)
}

func (s *Store) replaceCryptoAssetTx(ctx context.Context, tx pgx.Tx, a CryptoAsset, eventSequence uint64, observedAt time.Time, restoreMissing bool) error {
	if err := validateCryptoAssetFingerprint(a); err != nil {
		return err
	}
	reasons := a.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	signature := a.Signature()
	sequence, err := cryptoAssetEventSequence(eventSequence)
	if err != nil {
		return err
	}
	var currentSequence int64
	err = tx.QueryRow(ctx,
		`SELECT event_sequence FROM crypto_assets WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
		a.TenantID, a.ID).Scan(&currentSequence)
	if errors.Is(err, pgx.ErrNoRows) {
		if restoreMissing {
			return s.ApplyCryptoAssetObservedTx(ctx, tx, a, eventSequence, observedAt)
		}
		var desiredExists bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM crypto_assets WHERE tenant_id = $1 AND signature = $2 AND is_active)`,
			a.TenantID, signature).Scan(&desiredExists); err != nil {
			return err
		}
		if desiredExists {
			// Compatibility with a row merged by an older binary: the compliant
			// fact remains even though that binary deleted the selected id.
			return nil
		}
		return pgx.ErrNoRows
	}
	if err != nil {
		return err
	}
	if sequence < currentSequence {
		return nil
	}
	// A scan can observe both a weak fact and the already-approved fact that a
	// migration will converge on (for example TLSv1 plus TLSv1.3 in one listener
	// directive). The unique tenant/signature index correctly prevents duplicate
	// read-model facts. On forward migration, retain the already-observed desired
	// fact and keep the obsolete weak selected row as an inactive, sequence-fenced
	// tombstone. Rollback reactivates that exact selected id from immutable event
	// evidence. Snapshots retain the tombstone; List hides it from operators.
	if !restoreMissing {
		var desiredExists bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM crypto_assets
			                WHERE tenant_id = $1 AND signature = $2 AND id <> $3 AND is_active)`,
			a.TenantID, signature, a.ID).Scan(&desiredExists); err != nil {
			return err
		}
		if desiredExists {
			_, err := tx.Exec(ctx,
				`UPDATE crypto_assets SET is_active = false, event_sequence = $3
				  WHERE tenant_id = $1 AND id = $2`,
				a.TenantID, a.ID, sequence)
			return err
		}
	}
	tag, err := tx.Exec(ctx,
		`UPDATE crypto_assets
		    SET signature = $3, kind = $4, location = $5, algorithm = $6, key_bits = $7,
		        protocol = $8, cipher = $9, library = $10, strength = $11,
		        quantum_vulnerable = $12, out_of_policy = $13, reasons = $14,
		        event_sequence = $15, is_active = true, certificate_fingerprint = $16, supplier_observation = $17
		  WHERE tenant_id = $1 AND id = $2`,
		a.TenantID, a.ID, signature, a.Kind, a.Location, a.Algorithm, a.KeyBits,
		a.Protocol, a.Cipher, a.Library, a.Strength, a.QuantumVulnerable, a.OutOfPolicy, reasons, sequence, a.CertificateFingerprint, a.Supplier)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		if restoreMissing {
			return s.ApplyCryptoAssetObservedTx(ctx, tx, a, eventSequence, observedAt)
		}
		return pgx.ErrNoRows
	}
	return nil
}

func cryptoAssetEventSequence(sequence uint64) (int64, error) {
	if sequence > ^uint64(0)>>1 {
		return 0, fmt.Errorf("store: crypto asset event sequence %d exceeds PostgreSQL bigint", sequence)
	}
	return int64(sequence), nil
}

// RelayCertificateSource reconciles the certificate that a scan agent saw at one endpoint.
const RelayCertificateSource = "relay-certificate"

// CertificateKeyAssetState tells whether the inventory already holds this certificate key, seen
// by this observer at or after since, and whether another key is still listed at the place.
func (s *Store) CertificateKeyAssetState(ctx context.Context, tenantID string, asset CryptoAsset, observedBy string, since time.Time) (fresh, replaces bool, err error) {
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT
			  COALESCE(bool_or(id = $2::uuid AND certificate_fingerprint = $4 AND observed_by = $5 AND last_observed_at >= $6), false),
			  COALESCE(bool_or(id <> $2::uuid), false)
			  FROM crypto_assets
			 WHERE tenant_id = $1 AND is_active AND kind = 'certificate-key' AND location = $3`,
			tenantID, asset.ID, asset.Location, asset.CertificateFingerprint, observedBy, since).Scan(&fresh, &replaces)
	})
	return fresh, replaces, err
}

// listedCryptoAssetSQL holds for a crypto asset that the list of cryptography shows. Every report
// that counts crypto assets counts these rows, so that its number is the number of rows in the list.
const listedCryptoAssetSQL = `is_active`

// CryptoKeyAlgorithmUnknown says that a key asset's algorithm could not be read, as with a
// private key file that needs its passphrase. Such a key is neither quantum-vulnerable nor safe,
// so every page and report counts it on its own. An asset with no algorithm that is not a key (a
// TLS version, a cipher) is not one.
func CryptoKeyAlgorithmUnknown(kind, algorithm string) bool {
	switch a := strings.TrimSpace(algorithm); {
	case strings.EqualFold(a, "unknown"):
		return true
	case a != "":
		return false
	}
	return kind == "certificate-key" || kind == "key-file" || kind == "keystore-key"
}

const cryptoAssetColumns = `id::text, tenant_id::text, kind, location, algorithm, key_bits, protocol, cipher,
	library, strength, quantum_vulnerable, out_of_policy, reasons, created_at, certificate_fingerprint,
	config_source, product_version, supplier_observation, observed_by, last_observed_at`

// ListCryptoAssets returns every crypto asset for the tenant, ordered.
func (s *Store) ListCryptoAssets(ctx context.Context, tenantID string) ([]CryptoAsset, error) {
	return s.queryCryptoAssets(ctx, tenantID, `SELECT `+cryptoAssetColumns+`
		FROM crypto_assets WHERE tenant_id = $1 AND `+listedCryptoAssetSQL+` ORDER BY location, algorithm, protocol, cipher`, tenantID)
}

// CryptoAssetsPage returns at most limit of the listed assets after afterID, in
// ID order, so that a whole inventory is read without holding it.
func (s *Store) CryptoAssetsPage(ctx context.Context, tenantID, afterID string, limit int) ([]CryptoAsset, error) {
	if afterID == "" {
		afterID = ZeroUUID
	}
	return s.queryCryptoAssets(ctx, tenantID, `SELECT `+cryptoAssetColumns+`
		FROM crypto_assets WHERE tenant_id = $1 AND id > $2::uuid AND `+listedCryptoAssetSQL+` ORDER BY crypto_assets.id LIMIT $3`, tenantID, afterID, limit)
}

func (s *Store) queryCryptoAssets(ctx context.Context, tenantID, query string, args ...any) ([]CryptoAsset, error) {
	var out []CryptoAsset
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a CryptoAsset
			if err := rows.Scan(&a.ID, &a.TenantID, &a.Kind, &a.Location, &a.Algorithm, &a.KeyBits,
				&a.Protocol, &a.Cipher, &a.Library, &a.Strength, &a.QuantumVulnerable, &a.OutOfPolicy,
				&a.Reasons, &a.CreatedAt, &a.CertificateFingerprint, &a.ConfigSource, &a.ProductVersion, &a.Supplier,
				&a.ObservedBy, &a.LastObservedAt); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// A missing fingerprint means unknown; it is never filled from a matching name.
func validateCryptoAssetFingerprint(a CryptoAsset) error {
	if a.CertificateFingerprint == "" {
		return nil
	}
	raw, err := hex.DecodeString(a.CertificateFingerprint)
	if err != nil || len(raw) != 32 || a.CertificateFingerprint != strings.ToLower(a.CertificateFingerprint) || a.Kind != "certificate-key" {
		return errors.New("store: observed certificate fingerprint requires a certificate-key finding and lowercase SHA-256")
	}
	return nil
}
