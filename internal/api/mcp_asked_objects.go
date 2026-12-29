// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"strings"

	"trstctl.com/trstctl/internal/store"
)

type mcpObjectName func(context.Context, *store.Store, string, string) (string, error)

// mcpNamedObjects gives, for each kind of object with an ID, the name people know it by.
var mcpNamedObjects = map[string]mcpObjectName{
	"certificate": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		c, err := s.GetCertificate(ctx, tenant, id)
		return c.Subject, err
	},
	"identity": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		i, err := s.GetIdentity(ctx, tenant, id)
		return i.Name, err
	},
	"owner": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		o, err := s.GetOwner(ctx, tenant, id)
		return o.Name, err
	},
	"target": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		t, err := s.GetDeploymentTarget(ctx, tenant, id)
		return t.Name, err
	},
	"agent": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		a, err := s.GetAgent(ctx, tenant, id)
		return a.Name, err
	},
	"authority": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		c, err := s.GetCAAuthority(ctx, tenant, id)
		return c.CommonName, err
	},
	"issuer": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		i, err := s.GetIssuer(ctx, tenant, id)
		return i.Name, err
	},
	"channel": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		c, err := s.GetNotificationChannel(ctx, tenant, id)
		return c.Label, err
	},
	"routing_policy": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		p, err := s.GetNotificationRoutingPolicy(ctx, tenant, id)
		return p.Name, err
	},
	"source": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetDiscoverySource(ctx, tenant, id)
		return d.Name, err
	},
	"schedule": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetDiscoverySchedule(ctx, tenant, id)
		return d.Name, err
	},
	"report_schedule": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetComplianceReportSchedule(ctx, tenant, id)
		return d.Name, err
	},
	"trust_source": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetWorkloadAttesterTrustSource(ctx, tenant, id)
		return d.Name, err
	},
	"observer": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetExternalObserver(ctx, tenant, id)
		return d.Name, err
	},
	"bundle": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetAccessBundle(ctx, tenant, id)
		return d.Name, err
	},
	"mdm_policy": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetMDMSCEPPolicy(ctx, tenant, id)
		return d.Name, err
	},
	"pqc_campaign": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetPQCMigrationCampaign(ctx, tenant, id)
		return d.Name, err
	},
	"pqc_pilot": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetPQCPilot(ctx, tenant, id)
		return d.Name, err
	},
	"review_campaign": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetNHIReviewCampaign(ctx, tenant, id)
		return d.Name, err
	},
	"wave": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		d, err := s.GetSwitchingWave(ctx, tenant, id)
		return d.Name, err
	},
}

// mcpArgumentKinds says what an argument's ID refers to by the end of its name, the longest
// ending first.
var mcpArgumentKinds = []struct{ ending, kind string }{
	{"trust_source", "trust_source"}, {"routing_policy", "routing_policy"}, {"certificate", "certificate"},
	{"pool_identity", "identity"}, {"identity", "identity"}, {"identities", "identity"}, {"owner", "owner"},
	{"agent", "agent"}, {"ca_authority", "authority"}, {"authority", "authority"}, {"managed_ca", "authority"},
	{"ca", "authority"}, {"external_ca", "issuer"}, {"issuer", "issuer"}, {"channel", "channel"},
	{"bundle", "bundle"}, {"observer", "observer"}, {"target", "target"},
}

// mcpCollectionKinds says what the {id} of a path refers to, by the collection before it.
var mcpCollectionKinds = map[string]string{
	"certificates": "certificate", "identities": "identity", "owners": "owner", "connectors/targets": "target",
	"agents": "agent", "ca/authorities": "authority", "issuers": "issuer", "notification-channels": "channel",
	"notification-routing-policies": "routing_policy", "discovery/sources": "source", "discovery/schedules": "schedule",
	"compliance/report-schedules":      "report_schedule",
	"workloads/attester-trust-sources": "trust_source", "observers": "observer", "access/bundles": "bundle",
	"mdm/scep/policies": "mdm_policy", "pqc/campaigns": "pqc_campaign", "pqc/pilots": "pqc_pilot",
	"access/reviews": "review_campaign", "switching/waves": "wave",
}

func mcpObjectKind(argument, path string) string {
	if argument == "id" {
		before, _, _ := strings.Cut(strings.TrimPrefix(path, "/api/v1/"), "/{id}")
		return mcpCollectionKinds[before]
	}
	stem := strings.TrimSuffix(strings.TrimSuffix(argument, "s"), "_id")
	for _, k := range mcpArgumentKinds {
		if stem == k.ending || strings.HasSuffix(stem, "_"+k.ending) {
			return k.kind
		}
	}
	return ""
}

// object reads an ID, alone or behind its kind as in "certificate/<id>", and names what it
// refers to.
func (w *mcpAsking) object(key, value string) (string, bool, error) {
	kind, id := mcpObjectKind(key, w.path), value
	if before, after, ok := strings.Cut(value, "/"); ok && mcpNamedObjects[before] != nil {
		kind, id = before, after
	}
	id, ok := mcpPublicUUID(id)
	if !ok {
		return "", false, nil
	}
	if kind == "" || w.a.store == nil {
		return value, true, nil
	}
	name, err := mcpNamedObjects[kind](w.ctx, w.a.store, w.tenant, id)
	if store.IsNotFound(err) {
		return value + " (unknown)", true, nil
	}
	if err != nil {
		return "", false, err
	}
	// In a restricted area only the ID stands for the object.
	if name == "" || mcpHiddenNames.MatchString(w.path) && key == "id" {
		return value, true, nil
	}
	return mcpCleanText(name, mcpQuotedValueSize) + " (" + value + ")", true, nil
}
