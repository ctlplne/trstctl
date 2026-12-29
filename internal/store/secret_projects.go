// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The secrets workspace (A235): projects (applications) with environments and
// members. A secret belongs to a project environment by its name,
// "<project>/<environment>/<folder…>/<key>", and stays a row of the one native
// store. A restricted environment is open only to the members granted it.

// SecretProject is one project.
type SecretProject struct {
	Slug      string
	Name      string
	OwnerID   string
	CreatedBy string
	CreatedAt time.Time
}

// SecretProjectEnvironment is one environment of a project.
type SecretProjectEnvironment struct {
	Project    string
	Slug       string
	Name       string
	Restricted bool
	Position   int
	CreatedAt  time.Time
}

// SecretProjectMember is one subject's access to a project.
type SecretProjectMember struct {
	Project      string
	Subject      string
	Role         string
	Environments []string // empty: every environment
	GrantedBy    string
	GrantedAt    time.Time
	// GrantedVia is empty for an ordinary grant and
	// SecretProjectGrantTenantAdminException for one that a tenant
	// administrator made for a project without an administrator, with
	// GrantReason as the reason given then.
	GrantedVia  string
	GrantReason string
	// Offboarded is true for somebody who left the tenant: the grant gives them nothing, and
	// they administer no project.
	Offboarded bool
}

// SecretProjectGrantTenantAdminException marks a grant made by a tenant
// administrator for a project that had no administrator of its own.
const SecretProjectGrantTenantAdminException = "tenant_admin_exception" // #nosec G101 -- the word that marks the grant, no credential (CWE-798)

// Member roles.
const (
	SecretProjectRoleViewer    = "viewer"
	SecretProjectRoleDeveloper = "developer"
	SecretProjectRoleAdmin     = "admin"
)

// SecretScope is what a secret name means to the workspace, for one subject.
type SecretScope struct {
	// InProject is true when the name's first two segments are a project and
	// one of its environments.
	InProject   bool
	Project     string
	Environment string
	Restricted  bool
	// Member, CanRead and CanWrite describe the subject's membership.
	Member   bool
	CanRead  bool
	CanWrite bool
}

func secretProjectSequence(sequence uint64) (int64, error) {
	if sequence == 0 || sequence > uint64(1<<63-1) {
		return 0, errors.New("store: a secret project event needs a positive int64 sequence")
	}
	return int64(sequence), nil // #nosec G115 -- bounded to int64 above (CWE-190)
}

// ApplySecretProjectCreatedTx projects a project and its first environments.
func (s *Store) ApplySecretProjectCreatedTx(ctx context.Context, tx pgx.Tx, tenantID string, p SecretProject, envs []SecretProjectEnvironment, sequence uint64) error {
	seq, err := secretProjectSequence(sequence)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO secret_projects (tenant_id, slug, name, owner_id, created_by, created_at, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (tenant_id, slug) DO NOTHING`,
		tenantID, p.Slug, p.Name, p.OwnerID, p.CreatedBy, p.CreatedAt.UTC(), seq); err != nil {
		return err
	}
	for _, env := range envs {
		env.Project = p.Slug
		if env.CreatedAt.IsZero() {
			env.CreatedAt = p.CreatedAt
		}
		if err := s.ApplySecretProjectEnvironmentTx(ctx, tx, tenantID, env, sequence); err != nil {
			return err
		}
	}
	return nil
}

// ApplySecretProjectEnvironmentTx projects one environment.
func (s *Store) ApplySecretProjectEnvironmentTx(ctx context.Context, tx pgx.Tx, tenantID string, env SecretProjectEnvironment, sequence uint64) error {
	seq, err := secretProjectSequence(sequence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO secret_project_environments (tenant_id, project, slug, name, restricted, position, created_at, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, project, slug) DO NOTHING`,
		tenantID, env.Project, env.Slug, env.Name, env.Restricted, env.Position, env.CreatedAt.UTC(), seq)
	return err
}

// ApplySecretProjectMemberGrantedTx projects a grant; a later grant replaces it.
func (s *Store) ApplySecretProjectMemberGrantedTx(ctx context.Context, tx pgx.Tx, tenantID string, m SecretProjectMember, sequence uint64) error {
	seq, err := secretProjectSequence(sequence)
	if err != nil {
		return err
	}
	envs := m.Environments
	if envs == nil {
		envs = []string{}
	}
	if err := s.noteRemovedWriterTx(ctx, tx, tenantID, m.Project, m.Subject, &m, m.GrantedBy, m.GrantedAt, seq); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO secret_project_members (tenant_id, project, subject, role, environments, granted_by, granted_at, event_sequence, granted_via, grant_reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (tenant_id, project, subject) DO UPDATE
		   SET role = EXCLUDED.role, environments = EXCLUDED.environments, granted_by = EXCLUDED.granted_by,
		       granted_at = EXCLUDED.granted_at, event_sequence = EXCLUDED.event_sequence,
		       granted_via = EXCLUDED.granted_via, grant_reason = EXCLUDED.grant_reason
		 WHERE secret_project_members.event_sequence < EXCLUDED.event_sequence`,
		tenantID, m.Project, m.Subject, m.Role, envs, m.GrantedBy, m.GrantedAt.UTC(), seq, m.GrantedVia, m.GrantReason)
	return err
}

// removedWriterStanding is how long a writer whom somebody removed goes on counting
// as a second person for the one who removed them.
const removedWriterStanding = 30 * 24 * time.Hour

// noteRemovedWriterTx keeps who ended a person's right to write in some environment
// of a project. next is the grant that replaces theirs, or nil when they are removed.
func (s *Store) noteRemovedWriterTx(ctx context.Context, tx pgx.Tx, tenantID, project, subject string, next *SecretProjectMember, by string, at time.Time, seq int64) error {
	var role string
	var environments []string
	err := tx.QueryRow(ctx, `SELECT role, environments FROM secret_project_members
		 WHERE tenant_id = $1 AND project = $2 AND subject = $3 AND event_sequence < $4`,
		tenantID, project, subject, seq).Scan(&role, &environments)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil || by == "" || !writesSecrets(role) {
		return err
	}
	if next != nil && writesSecrets(next.Role) && coversEnvironments(next.Environments, environments) {
		return nil
	}
	if environments == nil {
		environments = []string{}
	}
	// A second removal by the same person adds to what the first one took.
	_, err = tx.Exec(ctx, `
		INSERT INTO secret_project_removed_writers AS kept (tenant_id, project, subject, removed_by, removed_at, environments, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (tenant_id, project, subject, removed_by) DO UPDATE
		   SET removed_at = EXCLUDED.removed_at, event_sequence = EXCLUDED.event_sequence,
		       environments = CASE WHEN cardinality(kept.environments) = 0 OR cardinality(EXCLUDED.environments) = 0 THEN '{}'
		            ELSE ARRAY(SELECT DISTINCT unnest(kept.environments || EXCLUDED.environments) ORDER BY 1) END
		 WHERE kept.event_sequence < EXCLUDED.event_sequence`,
		tenantID, project, subject, by, at.UTC(), environments, seq)
	return err
}

func writesSecrets(role string) bool {
	return role == SecretProjectRoleDeveloper || role == SecretProjectRoleAdmin
}

// coversEnvironments reports whether a grant for have includes all of had. A grant that
// names no environment holds every one.
func coversEnvironments(have, had []string) bool {
	if len(have) == 0 {
		return true
	}
	return len(had) > 0 && !slices.ContainsFunc(had, func(env string) bool { return !slices.Contains(have, env) })
}

// ApplySecretProjectMemberRevokedTx projects a revocation.
func (s *Store) ApplySecretProjectMemberRevokedTx(ctx context.Context, tx pgx.Tx, tenantID, project, subject, revokedBy string, at time.Time, sequence uint64) error {
	seq, err := secretProjectSequence(sequence)
	if err != nil {
		return err
	}
	if err := s.noteRemovedWriterTx(ctx, tx, tenantID, project, subject, nil, revokedBy, at, seq); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		DELETE FROM secret_project_members
		 WHERE tenant_id = $1 AND project = $2 AND subject = $3 AND event_sequence < $4`,
		tenantID, project, subject, seq)
	return err
}

// ApplySecretProjectRenamedTx projects a project's new display name
// (A235-L3); a replay of an older rename changes nothing. The slug stays.
func (s *Store) ApplySecretProjectRenamedTx(ctx context.Context, tx pgx.Tx, tenantID, slug, name string, sequence uint64) error {
	seq, err := secretProjectSequence(sequence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		UPDATE secret_projects SET name = $3, event_sequence = $4
		 WHERE tenant_id = $1 AND slug = $2 AND event_sequence < $4`,
		tenantID, slug, name, seq)
	return err
}

// ApplySecretProjectEnvironmentRenamedTx projects an environment's new
// display name (A235-L3); a replay of an older rename changes nothing.
func (s *Store) ApplySecretProjectEnvironmentRenamedTx(ctx context.Context, tx pgx.Tx, tenantID, project, slug, name string, sequence uint64) error {
	seq, err := secretProjectSequence(sequence)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		UPDATE secret_project_environments SET name = $4, event_sequence = $5
		 WHERE tenant_id = $1 AND project = $2 AND slug = $3 AND event_sequence < $5`,
		tenantID, project, slug, name, seq)
	return err
}

// ErrSecretProjectNotFound means no such project in the tenant.
var ErrSecretProjectNotFound = errors.New("store: no such secret project")

// GetSecretProject returns a project with its environments and members.
func (s *Store) GetSecretProject(ctx context.Context, tenantID, slug string) (SecretProject, []SecretProjectEnvironment, []SecretProjectMember, error) {
	var (
		p       SecretProject
		envs    []SecretProjectEnvironment
		members []SecretProjectMember
	)
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT slug, name, owner_id, created_by, created_at FROM secret_projects WHERE tenant_id = $1 AND slug = $2`,
			tenantID, slug).Scan(&p.Slug, &p.Name, &p.OwnerID, &p.CreatedBy, &p.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSecretProjectNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT project, slug, name, restricted, position, created_at FROM secret_project_environments
			WHERE tenant_id = $1 AND project = $2 ORDER BY position, slug`, tenantID, slug)
		if err != nil {
			return err
		}
		for rows.Next() {
			var e SecretProjectEnvironment
			if err := rows.Scan(&e.Project, &e.Slug, &e.Name, &e.Restricted, &e.Position, &e.CreatedAt); err != nil {
				rows.Close()
				return err
			}
			envs = append(envs, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT project, subject, role, environments, granted_by, granted_at, granted_via, grant_reason,
			       EXISTS (SELECT 1 FROM tenant_members left_tenant WHERE left_tenant.tenant_id = $1 AND left_tenant.subject = secret_project_members.subject AND left_tenant.status = 'offboarded')
			  FROM secret_project_members WHERE tenant_id = $1 AND project = $2 ORDER BY subject`, tenantID, slug)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m SecretProjectMember
			if err := rows.Scan(&m.Project, &m.Subject, &m.Role, &m.Environments, &m.GrantedBy, &m.GrantedAt, &m.GrantedVia, &m.GrantReason, &m.Offboarded); err != nil {
				return err
			}
			members = append(members, m)
		}
		return rows.Err()
	})
	return p, envs, members, err
}

// ListSecretProjects returns the tenant's projects.
func (s *Store) ListSecretProjects(ctx context.Context, tenantID string, limit int) ([]SecretProject, error) {
	if limit <= 0 || limit > 500 {
		return nil, fmt.Errorf("store: ListSecretProjects limit must be 1-500")
	}
	var out []SecretProject
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT slug, name, owner_id, created_by, created_at FROM secret_projects
			WHERE tenant_id = $1 ORDER BY slug LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p SecretProject
			if err := rows.Scan(&p.Slug, &p.Name, &p.OwnerID, &p.CreatedBy, &p.CreatedAt); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// SecretScopeFor says what a secret name means to subject: whether its first two
// segments are a project and one of its environments, whether that environment
// is restricted, and what the subject's membership allows there.
func (s *Store) SecretScopeFor(ctx context.Context, tenantID, name, subject string) (SecretScope, error) {
	parts := strings.SplitN(name, "/", 3)
	if len(parts) < 3 || parts[0] == "" || parts[1] == "" {
		return SecretScope{}, nil
	}
	scope := SecretScope{Project: parts[0], Environment: parts[1]}
	err := s.tenantQueryRow(ctx, tenantID, `
			SELECT e.restricted, m.role, coalesce(m.environments, '{}')
			  FROM secret_project_environments e
			  LEFT JOIN secret_project_members m
			    ON m.tenant_id = e.tenant_id AND m.project = e.project AND m.subject = $4
			 WHERE e.tenant_id = $1 AND e.project = $2 AND e.slug = $3`, []any{tenantID, scope.Project, scope.Environment, subject}, func(row pgx.Row) error {
		var role *string
		var envs []string
		err := row.Scan(&scope.Restricted, &role, &envs)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		scope.InProject = true
		if role == nil {
			return nil
		}
		granted := len(envs) == 0
		for _, e := range envs {
			granted = granted || e == scope.Environment
		}
		if granted {
			scope.Member = true
			scope.CanRead = true
			scope.CanWrite = *role == SecretProjectRoleDeveloper || *role == SecretProjectRoleAdmin
		}
		return nil
	})
	return scope, err
}

// SecretProjectEnvironmentSlugs maps each project of the tenant to the set of its
// environments, so a name can be placed in one without a query per name.
func (s *Store) SecretProjectEnvironmentSlugs(ctx context.Context, tenantID string) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT project, slug FROM secret_project_environments WHERE tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var project, slug string
			if err := rows.Scan(&project, &slug); err != nil {
				return err
			}
			if out[project] == nil {
				out[project] = map[string]bool{}
			}
			out[project][slug] = true
		}
		return rows.Err()
	})
	return out, err
}

// RestrictedSecretPrefixes lists "<project>/<environment>/" for every restricted
// environment subject is not granted, so a listing can leave those names out.
func (s *Store) RestrictedSecretPrefixes(ctx context.Context, tenantID, subject string) ([]string, error) {
	var out []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT e.project || '/' || e.slug || '/'
			  FROM secret_project_environments e
			  LEFT JOIN secret_project_members m
			    ON m.tenant_id = e.tenant_id AND m.project = e.project AND m.subject = $2
			 WHERE e.tenant_id = $1 AND e.restricted
			   AND (m.subject IS NULL OR (cardinality(m.environments) > 0 AND NOT e.slug = ANY(m.environments)))
			 ORDER BY 1`, tenantID, subject)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var prefix string
			if err := rows.Scan(&prefix); err != nil {
				return err
			}
			out = append(out, prefix)
		}
		return rows.Err()
	})
	return out, err
}

// ListSecretNamesUnder returns the names (no values) under one of prefixes
// and not under any of hidden, ordered by name. With no prefixes it lists the
// whole tenant. Prefixes are workspace paths ("<project>/<environment>/"), whose
// slugs hold no LIKE wildcards.
func (s *Store) ListSecretNamesUnder(ctx context.Context, tenantID string, prefixes, hidden []string, limit int) ([]Secret, error) {
	like := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, p := range in {
			out = append(out, strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(p)+"%")
		}
		return out
	}
	include, exclude := like(prefixes), like(hidden)
	var out []Secret
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id::text, tenant_id::text, name, coalesce(owner_id::text, ''), version, created_at, updated_at
			   FROM secret_store
			  WHERE tenant_id = $1
			    AND (cardinality($2::text[]) = 0 OR name LIKE ANY($2::text[]))
			    AND NOT (name LIKE ANY($3::text[]))
			  ORDER BY name
			  LIMIT $4`,
			tenantID, include, exclude, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m Secret
			if err := rows.Scan(&m.ID, &m.TenantID, &m.Name, &m.OwnerID, &m.Version, &m.CreatedAt, &m.UpdatedAt); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

// OwnerInventoryItem is one certificate or identity an owner holds.
type OwnerInventoryItem struct {
	ID       string
	Kind     string
	Name     string
	Status   string
	NotAfter *time.Time
}

// OwnerInventory is what an owner holds besides secrets (A235's application
// view): how many certificates and identities, and the soonest-expiring few.
type OwnerInventory struct {
	Certificates       int
	Identities         int
	SoonestCertificate []OwnerInventoryItem
	SoonestIdentities  []OwnerInventoryItem
	// ApplicationID is the CMDB application the owner belongs to, when the
	// owner record names one (A235-L5); the inventory then spans every owner
	// of that application, not only this one.
	ApplicationID string
	// Owners is how many owners the inventory spans.
	Owners int
}

// OwnerApplicationInventory returns the certificates and identities owned by
// ownerID — or, when the owner names a CMDB application, by every owner of
// that application (A235-L5) — counted, with up to limit of each,
// soonest-expiring first.
func (s *Store) OwnerApplicationInventory(ctx context.Context, tenantID, ownerID string, limit int) (OwnerInventory, error) {
	var inv OwnerInventory
	if ownerID == "" || limit <= 0 {
		return inv, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		owners := []string{ownerID}
		var application string
		err := tx.QueryRow(ctx, `SELECT COALESCE(btrim(application_id), '') FROM owners WHERE tenant_id = $1 AND id::text = $2`,
			tenantID, ownerID).Scan(&application)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if application != "" {
			rows, err := tx.Query(ctx, `SELECT id::text FROM owners WHERE tenant_id = $1 AND btrim(application_id) = $2 ORDER BY id`,
				tenantID, application)
			if err != nil {
				return err
			}
			owners = owners[:0]
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				owners = append(owners, id)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			inv.ApplicationID = application
		}
		inv.Owners = len(owners)
		if err := tx.QueryRow(ctx, `SELECT
			  (SELECT count(*) FROM certificates WHERE tenant_id = $1 AND owner_id::text = ANY($2)),
			  (SELECT count(*) FROM identities WHERE tenant_id = $1 AND owner_id::text = ANY($2))`,
			tenantID, owners).Scan(&inv.Certificates, &inv.Identities); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text, 'certificate', subject, '', not_after FROM certificates
			WHERE tenant_id = $1 AND owner_id::text = ANY($2) ORDER BY not_after NULLS LAST, id LIMIT $3`, tenantID, owners, limit)
		if err != nil {
			return err
		}
		inv.SoonestCertificate, err = scanOwnerInventory(rows)
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT id::text, kind, name, status, not_after FROM identities
			WHERE tenant_id = $1 AND owner_id::text = ANY($2) ORDER BY not_after NULLS LAST, id LIMIT $3`, tenantID, owners, limit)
		if err != nil {
			return err
		}
		inv.SoonestIdentities, err = scanOwnerInventory(rows)
		return err
	})
	return inv, err
}

func scanOwnerInventory(rows pgx.Rows) ([]OwnerInventoryItem, error) {
	defer rows.Close()
	var out []OwnerInventoryItem
	for rows.Next() {
		var item OwnerInventoryItem
		if err := rows.Scan(&item.ID, &item.Kind, &item.Name, &item.Status, &item.NotAfter); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// SecretProjectsOfMember names the projects that grant subject a membership.
func (s *Store) SecretProjectsOfMember(ctx context.Context, tenantID, subject string) ([]string, error) {
	var out []string
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT project FROM secret_project_members WHERE tenant_id = $1 AND subject = $2 ORDER BY project`, tenantID, subject)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// ListSecretProjectsBounded lists the projects that one list takes, by name, and
// reports whether there are more.
func (s *Store) ListSecretProjectsBounded(ctx context.Context, tenantID string) ([]SecretProject, bool, error) {
	projects, err := s.ListSecretProjects(ctx, tenantID, secretProjectListLimit)
	if err != nil || len(projects) < secretProjectListLimit {
		return projects, false, err
	}
	var total int
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM secret_projects WHERE tenant_id = $1`, tenantID).Scan(&total)
	})
	return projects, total > len(projects), err
}

const secretProjectListLimit = 500
