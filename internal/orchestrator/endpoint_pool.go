// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// EndpointPoolMember identifies the service we are extending and the new host.
// Each member has an independent issuance, approval, host key and renewal.
// Nothing in this review authorizes moving the source or exporting its key.
type EndpointPoolMember struct {
	SourceID     string
	Name         string
	TargetID     string
	Revision     string
	OwnerID      string
	IssuerSource string
	IssuerID     string
	Profile      string
	Algorithm    string
}

func (o *Orchestrator) ReviewEndpointPoolMember(ctx context.Context, tenantID string, member EndpointPoolMember) (string, error) {
	var digest string
	err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		digest, err = o.poolSnapshotTx(ctx, tx, tenantID, member, "", false)
		return err
	})
	return digest, err
}

func poolConflict(why string) error {
	return fmt.Errorf("%w: %s", store.ErrIdentityEnrollmentConflict, why)
}

// Lock the original identity before the destinations, then compare the exact
// reviewed evidence again when accepting issuance, including after approval.
func (o *Orchestrator) poolSnapshotTx(ctx context.Context, tx pgx.Tx, tenantID string, m EndpointPoolMember, childID string, lock bool) (string, error) {
	source, version, err := o.store.IdentityApprovalTargetTx(ctx, tx, tenantID, m.SourceID, lock)
	if err != nil {
		return "", err
	}
	var a struct {
		Target        string `json:"deployment_target_id"`
		Pool          string `json:"endpoint_pool_identity_id"`
		Source        string `json:"issuing_authority_source"`
		CA            string `json:"issuing_authority_id"`
		Profile       string `json:"profile_name"`
		LegacyProfile string `json:"profile"`
		Algorithm     string `json:"subject_key_algorithm"`
		Preview       string `json:"endpoint_preview_sha256"`
	}
	if source.Kind != store.KindX509Certificate && source.Kind != "x509" || source.Status != "issued" && source.Status != "deployed" ||
		source.Name != m.Name || source.OwnerID != m.OwnerID || json.Unmarshal(source.Attributes, &a) != nil || len(a.Preview) != 64 || a.Pool != "" || a.Target == "" || a.Target == m.TargetID {
		return "", poolConflict("select the first enrolled server with the same owner and DNS name, then choose another destination")
	}
	if a.Source != m.IssuerSource || a.CA != m.IssuerID || a.Profile != m.Profile || a.LegacyProfile != "" || a.Algorithm != m.Algorithm {
		return "", poolConflict("keep the first server's CA, profile and key algorithm for every member")
	}
	var terminalIntent bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity_terminal_commands
		WHERE tenant_id=$1 AND identity_id=$2)`, tenantID, source.ID).Scan(&terminalIntent); err != nil {
		return "", err
	}
	if terminalIntent {
		return "", poolConflict("the first server is being revoked or retired")
	}
	if active, err := o.store.ActiveEndpointReplacementTx(ctx, tx, tenantID, source.ID); err != nil {
		return "", err
	} else if active != "" {
		return "", poolConflict("the first server has a replacement in progress")
	}
	targets, err := o.store.PoolTargetsTx(ctx, tx, tenantID, a.Target, m.TargetID, lock)
	if err != nil {
		return "", err
	}
	from, to := targets[a.Target], targets[m.TargetID]
	if !from.Enabled || !to.Enabled || from.RevisionID == "" || to.RevisionID == "" || to.RevisionID != m.Revision {
		return "", poolConflict("both reviewed destinations must still be enabled and unchanged")
	}
	agent := func(target store.DeploymentTarget) string {
		var cfg struct {
			Host    string `json:"required_agent_id"`
			Address string `json:"verify_address"`
			Name    string `json:"verify_server_name"`
		}
		if !custody.TargetGeneratesKeyOnHost(target.Type, target.Config) || json.Unmarshal(target.Config, &cfg) != nil || !store.CertificateNameCovers(m.Name, cfg.Name) || cfg.Address == "" {
			return ""
		}
		return cfg.Host
	}
	left, right := agent(from), agent(to)
	if left == "" || right == "" || left == right {
		return "", poolConflict("choose distinct host agents with a verification address and the same TLS server name")
	}
	conflicts, err := o.store.ConflictingTargetBindingsTx(ctx, tx, tenantID, m.TargetID, childID, "", true)
	if err != nil {
		return "", err
	}
	if len(conflicts) != 0 {
		return "", poolConflict("another identity already manages this destination")
	}
	occupied, err := o.store.PoolAgentOccupiedTx(ctx, tx, tenantID, m.SourceID, childID, right)
	if err != nil {
		return "", err
	}
	if occupied {
		return "", poolConflict("this host agent already manages a member of this pool")
	}
	raw, err := json.Marshal(struct {
		Source         store.Identity
		Version        uint64
		SourceRevision string
		Member         EndpointPoolMember
	}{source, version, from.RevisionID, m})
	if err != nil {
		return "", err
	}
	return crypto.SHA256Hex(raw), nil
}

// EnsureEndpointPoolMember prepares a new requested identity from a reviewed
// source. No activation, approval or key material is copied to the new host.
func (o *Orchestrator) EnsureEndpointPoolMember(ctx context.Context, tenantID string, m EndpointPoolMember, digest string, target store.DeploymentTarget, issuer store.IdentityEndpointIssuer) (store.Identity, error) {
	if len(digest) != 64 || len(issuer.PreviewFingerprint) != 64 || target.TenantID != tenantID || m.TargetID != target.ID || m.Revision != target.RevisionID || m.IssuerID != issuer.ID || m.IssuerSource != issuer.Source || m.OwnerID != issuer.OwnerID || m.Algorithm != issuer.SubjectKeyAlgorithm {
		return store.Identity{}, poolConflict("the reviewed destination or issuance settings changed")
	}
	id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("endpoint-pool-member\x00"+tenantID+"\x00"+issuer.PreviewFingerprint)).String()
	attrs := map[string]any{"endpoint_pool_identity_id": m.SourceID, "endpoint_pool_sha256": digest, "endpoint_pool_target_revision": m.Revision,
		"issuing_authority_source": issuer.Source, "issuing_authority_id": issuer.ID, "issuing_authority_name": issuer.Name, "endpoint_preview_sha256": issuer.PreviewFingerprint,
		"connector": target.Type, "deployment_connector": target.Type, "target": target.Name, "deployment_target": target.Name, "deployment_target_id": target.ID}
	if m.Profile != "" {
		attrs["profile_name"] = m.Profile
	}
	if m.Algorithm != "" {
		attrs["subject_key_algorithm"] = m.Algorithm
	}
	if route := deploymentRoute(target); route != "" {
		attrs["deployment_route"] = route
	}
	issuer.AddWildcardAttributes(attrs)
	attributes, err := json.Marshal(attrs)
	if err != nil {
		return store.Identity{}, err
	}
	identity := store.Identity{ID: id, TenantID: tenantID, Kind: store.KindX509Certificate, Name: m.Name, OwnerID: m.OwnerID, Status: "requested", Attributes: attributes}
	if err := store.ValidateIdentityEndpointIssuer(identity, issuer); err != nil {
		return store.Identity{}, err
	}
	err = o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := o.validatePoolIssuanceTx(ctx, tx, tenantID, identity); err != nil {
			return err
		}
		if existing, _, err := o.store.IdentityApprovalTargetTx(ctx, tx, tenantID, id, true); err == nil {
			var current map[string]any
			if existing.Kind != identity.Kind || existing.OwnerID != m.OwnerID || existing.Name != m.Name || existing.Status == "retired" || existing.Status == "revoked" || json.Unmarshal(existing.Attributes, &current) != nil || !reflect.DeepEqual(current, attrs) {
				return poolConflict("the prepared pool member no longer matches its reviewed binding")
			}
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		payload, err := json.Marshal(projections.IdentityCreated{ID: id, Kind: string(identity.Kind), Name: m.Name, OwnerID: m.OwnerID, Attributes: attributes})
		if err != nil {
			return err
		}
		eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("endpoint-pool-event\x00"+tenantID+"\x00"+id)).String()
		ev, err := o.log.Append(ctx, events.Event{ID: eventID, TenantID: tenantID, Type: projections.EventIdentityCreated, SchemaVersion: 1, Data: payload})
		if err != nil {
			return err
		}
		if ev.ID != eventID || ev.TenantID != tenantID || ev.Type != projections.EventIdentityCreated || ev.SchemaVersion != 1 || !bytes.Equal(ev.Data, payload) {
			return fmt.Errorf("%w: retained pool enrollment differs from preview", store.ErrIdempotencyConflict)
		}
		return o.proj.ApplyTx(ctx, tx, ev)
	})
	if err != nil {
		return store.Identity{}, err
	}
	return o.store.GetIdentity(ctx, tenantID, id)
}

func (o *Orchestrator) validatePoolIssuanceTx(ctx context.Context, tx pgx.Tx, tenantID string, identity store.Identity) error {
	var attrs map[string]any
	if err := json.Unmarshal(identity.Attributes, &attrs); err != nil {
		return err
	}
	m := EndpointPoolMember{SourceID: textAttribute(attrs, "endpoint_pool_identity_id"), Name: identity.Name, OwnerID: identity.OwnerID,
		TargetID: textAttribute(attrs, "deployment_target_id"), Revision: textAttribute(attrs, "endpoint_pool_target_revision"), IssuerSource: textAttribute(attrs, "issuing_authority_source"), IssuerID: textAttribute(attrs, "issuing_authority_id"), Profile: textAttribute(attrs, "profile_name"), Algorithm: textAttribute(attrs, "subject_key_algorithm")}
	if textAttribute(attrs, "endpoint_replaces_identity_id") != "" || textAttribute(attrs, "profile") != "" || m.SourceID == "" {
		return poolConflict("invalid pool enrollment metadata")
	}
	digest, err := o.poolSnapshotTx(ctx, tx, tenantID, m, identity.ID, true)
	if err != nil {
		return err
	}
	if digest != attrs["endpoint_pool_sha256"] {
		return poolConflict("the first server or destination changed after review. Preview again")
	}
	return nil
}
