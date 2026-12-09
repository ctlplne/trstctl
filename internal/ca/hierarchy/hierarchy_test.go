// SPDX-License-Identifier: BUSL-1.1

package hierarchy_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/ca/hierarchy"
	"trstctl.com/trstctl/internal/config"
	cryptoca "trstctl.com/trstctl/internal/crypto/ca"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

func TestC0004HierarchyCeremonyRejectsBundleRunOwner(t *testing.T) {
	m, _ := newHierarchyHarness(t)
	ctx := context.Background()
	opener := events.ContextWithActor(ctx, events.Actor{Subject: "bundle-run:c0004-owner"})
	id, err := m.StartCeremony(opener, testTenant, "root", 1)
	if err != nil {
		t.Fatal(err)
	}
	owner := events.ContextWithActor(ctx, events.Actor{Subject: "c0004-owner"})
	if _, err := m.Approve(owner, testTenant, id, "ignored"); !errors.Is(err, store.ErrSelfApproval) {
		t.Fatalf("bundle-run owner approved their own ceremony: %v", err)
	}
	if count, err := m.Approve(ctx, testTenant, id, "independent-custodian"); err != nil || count != 1 {
		t.Fatalf("independent custodian refused: count=%d err=%v", count, err)
	}
}

const testTenant = "11111111-1111-1111-1111-111111111111"

var hierarchyDatabases serving.Databases

func TestMain(m *testing.M) { os.Exit(hierarchyDatabases.Run(m)) }

func newHierarchySource(t *testing.T) (*store.Store, *serving.LocalSource, *events.Log, func()) {
	t.Helper()
	st := hierarchyDatabases.Open(t)
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	log, closeSource := source.Open(t)
	if err := orchestrator.NewOrchestrator(log, st, nil).RegisterTenant(t.Context(), testTenant, "Acme", "register"); err != nil {
		t.Fatal(err)
	}
	return st, source, log, closeSource
}

func newHierarchyHarness(t *testing.T) (*hierarchy.Manager, *store.Store) {
	t.Helper()
	st, _, log, _ := newHierarchySource(t)
	return hierarchy.NewManager(st, log), st
}

func approvedCeremony(t *testing.T, m *hierarchy.Manager, purpose string) string {
	t.Helper()
	return ceremonyWithApprovals(t, m, purpose, 1, 1)
}

func ceremonyWithApprovals(t *testing.T, m *hierarchy.Manager, purpose string, threshold, approvals int) string {
	t.Helper()
	ctx := context.Background()
	id, err := m.StartCeremony(ctx, testTenant, purpose, threshold)
	if err != nil {
		t.Fatalf("StartCeremony(%q): %v", purpose, err)
	}
	for i := range approvals {
		custodian := fmt.Sprintf("custodian-%d", i+1)
		if _, err := m.Approve(ctx, testTenant, id, custodian); err != nil {
			t.Fatalf("Approve(%q, %s): %v", purpose, custodian, err)
		}
	}
	return id
}

func consumeCeremonyDirectly(t *testing.T, s *store.Store, ceremonyID, purpose string) {
	t.Helper()
	ctx := context.Background()
	if err := s.WithTenant(ctx, testTenant, func(tx pgx.Tx) error {
		_, err := s.ConsumeKeyCeremonyTx(ctx, tx, testTenant, ceremonyID, purpose)
		return err
	}); err != nil {
		t.Fatalf("direct ConsumeKeyCeremonyTx(%q): %v", purpose, err)
	}
}

func TestPurposeRootCanonicalizesSetOrdering(t *testing.T) {
	a := hierarchy.CASpec{
		CommonName:          "root",
		PermittedDNSDomains: []string{"b.example", "a.example"},
		MaxPathLen:          2,
		EKUs:                []string{"serverAuth", "clientAuth"},
		TTL:                 time.Hour,
	}
	b := hierarchy.CASpec{
		CommonName:          "root",
		PermittedDNSDomains: []string{"a.example", "b.example"},
		MaxPathLen:          2,
		EKUs:                []string{"clientAuth", "serverAuth"},
		TTL:                 time.Hour,
	}
	if hierarchy.PurposeRoot(a) != hierarchy.PurposeRoot(b) {
		t.Fatalf("equivalent root specs produced different purposes: %q vs %q", hierarchy.PurposeRoot(a), hierarchy.PurposeRoot(b))
	}
}

func createRootForTest(t *testing.T, m *hierarchy.Manager, name string) store.CAAuthority {
	t.Helper()
	spec := hierarchy.CASpec{CommonName: name, MaxPathLen: 2, TTL: time.Hour}
	rec, err := m.CreateRoot(context.Background(), testTenant, approvedCeremony(t, m, hierarchy.PurposeRoot(spec)), spec)
	if err != nil {
		t.Fatalf("CreateRoot(%s): %v", name, err)
	}
	return rec
}

func TestCompletedCeremonyCannotBeReused(t *testing.T) {
	m, s := newHierarchyHarness(t)
	ctx := context.Background()

	firstSpec := hierarchy.CASpec{CommonName: "root-a", MaxPathLen: 1, TTL: time.Hour}
	secondSpec := hierarchy.CASpec{CommonName: "root-b", MaxPathLen: 1, TTL: time.Hour}
	ceremonyID := approvedCeremony(t, m, hierarchy.PurposeRoot(firstSpec))
	if _, err := m.CreateRoot(ctx, testTenant, ceremonyID, firstSpec); err != nil {
		t.Fatalf("first CreateRoot: %v", err)
	}
	if _, err := m.CreateRoot(ctx, testTenant, ceremonyID, secondSpec); !errors.Is(err, store.ErrKeyCeremonyNotPending) {
		t.Fatalf("reusing completed ceremony = %v, want ErrKeyCeremonyNotPending", err)
	}
	authorities, err := s.ListCAAuthorities(ctx, testTenant)
	if err != nil {
		t.Fatalf("ListCAAuthorities: %v", err)
	}
	if len(authorities) != 1 || authorities[0].CommonName != "root-a" {
		t.Fatalf("authorities after reuse attempt = %+v, want only root-a", authorities)
	}
}

func TestNoCAOperationBeforeCeremonyQuorum(t *testing.T) {
	type caOperationCase struct {
		name  string
		setup func(t *testing.T, m *hierarchy.Manager) (purpose string, run func(ceremonyID string) error)
	}

	cases := []caOperationCase{
		{
			name: "create root",
			setup: func(t *testing.T, m *hierarchy.Manager) (string, func(string) error) {
				spec := hierarchy.CASpec{CommonName: "guarded-root", MaxPathLen: 1, TTL: time.Hour}
				return hierarchy.PurposeRoot(spec), func(ceremonyID string) error {
					_, err := m.CreateRoot(context.Background(), testTenant, ceremonyID, spec)
					return err
				}
			},
		},
		{
			name: "create intermediate",
			setup: func(t *testing.T, m *hierarchy.Manager) (string, func(string) error) {
				parent := createRootForTest(t, m, "guarded-parent")
				spec := hierarchy.CASpec{CommonName: "guarded-intermediate", MaxPathLen: 0, TTL: time.Hour}
				return hierarchy.PurposeIntermediate(parent.ID, spec), func(ceremonyID string) error {
					_, err := m.CreateIntermediate(context.Background(), testTenant, ceremonyID, parent.ID, spec)
					return err
				}
			},
		},
		{
			name: "rotate root",
			setup: func(t *testing.T, m *hierarchy.Manager) (string, func(string) error) {
				root := createRootForTest(t, m, "guarded-rotate-root")
				return hierarchy.PurposeRotate(root.ID), func(ceremonyID string) error {
					_, err := m.Rotate(context.Background(), testTenant, root.ID, ceremonyID)
					return err
				}
			},
		},
		{
			name: "cross sign",
			setup: func(t *testing.T, m *hierarchy.Manager) (string, func(string) error) {
				signer := createRootForTest(t, m, "guarded-cross-signer")
				target, err := cryptoca.NewRoot(cryptoca.CASpec{CommonName: "guarded-cross-target", MaxPathLen: 1, TTL: time.Hour})
				if err != nil {
					t.Fatalf("target root: %v", err)
				}
				t.Cleanup(target.Destroy)
				targetDER := target.CertificateDER()
				return hierarchy.PurposeCrossSign(signer.ID, targetDER), func(ceremonyID string) error {
					_, err := m.CrossSign(context.Background(), testTenant, ceremonyID, signer.ID, targetDER)
					return err
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/below quorum", func(t *testing.T) {
			m, _ := newHierarchyHarness(t)
			purpose, run := tc.setup(t, m)
			var probe hierarchy.CAOperationProbe
			probe.Install(m)

			ceremonyID := ceremonyWithApprovals(t, m, purpose, 2, 1)
			if err := run(ceremonyID); !errors.Is(err, hierarchy.ErrQuorumNotMet) {
				t.Fatalf("operation before quorum err = %v, want ErrQuorumNotMet", err)
			}
			if probe.Total() != 0 {
				t.Fatalf("CA operation count before quorum = %+v, want no key/sign call", probe)
			}
		})

		t.Run(tc.name+"/purpose mismatch", func(t *testing.T) {
			m, _ := newHierarchyHarness(t)
			purpose, run := tc.setup(t, m)
			var probe hierarchy.CAOperationProbe
			probe.Install(m)

			ceremonyID := ceremonyWithApprovals(t, m, purpose+":wrong-purpose", 1, 1)
			if err := run(ceremonyID); !errors.Is(err, store.ErrKeyCeremonyPurposeMismatch) {
				t.Fatalf("operation with wrong purpose err = %v, want ErrKeyCeremonyPurposeMismatch", err)
			}
			if probe.Total() != 0 {
				t.Fatalf("CA operation count with wrong purpose = %+v, want no key/sign call", probe)
			}
		})

		t.Run(tc.name+"/already consumed", func(t *testing.T) {
			m, s := newHierarchyHarness(t)
			purpose, run := tc.setup(t, m)
			ceremonyID := ceremonyWithApprovals(t, m, purpose, 1, 1)
			consumeCeremonyDirectly(t, s, ceremonyID, purpose)

			var probe hierarchy.CAOperationProbe
			probe.Install(m)
			if err := run(ceremonyID); !errors.Is(err, store.ErrKeyCeremonyNotPending) {
				t.Fatalf("operation with consumed ceremony err = %v, want ErrKeyCeremonyNotPending", err)
			}
			if probe.Total() != 0 {
				t.Fatalf("CA operation count with consumed ceremony = %+v, want no key/sign call", probe)
			}
		})
	}
}

func TestApprovalWithoutEventEvidenceCannotReachQuorum(t *testing.T) {
	s, source, log, closeSource := newHierarchySource(t)
	m := hierarchy.NewManager(s, log)
	ctx := context.Background()
	spec := hierarchy.CASpec{CommonName: "evidence-root", MaxPathLen: 1, TTL: time.Hour}
	ceremonyID, err := m.StartCeremony(ctx, testTenant, hierarchy.PurposeRoot(spec), 1)
	if err != nil {
		t.Fatalf("StartCeremony: %v", err)
	}

	// Force the append after the approval-row reservation to fail. The row may exist
	// as retry state, but it has no event id/sequence and must not count.
	closeSource()
	if count, err := m.Approve(ctx, testTenant, ceremonyID, "custodian-1"); err == nil {
		t.Fatal("Approve with a closed event log succeeded; want append failure")
	} else if count != 0 {
		t.Fatalf("Approve with failed event append returned count %d, want 0 evidence-backed approvals", count)
	}
	c, err := s.GetKeyCeremony(ctx, testTenant, ceremonyID)
	if err != nil {
		t.Fatalf("GetKeyCeremony: %v", err)
	}
	if c.Approvals != 0 {
		t.Fatalf("unevidenced approval count = %d, want 0", c.Approvals)
	}
	if _, err := m.CreateRoot(ctx, testTenant, ceremonyID, spec); !errors.Is(err, hierarchy.ErrQuorumNotMet) {
		t.Fatalf("CreateRoot with unevidenced approval = %v, want ErrQuorumNotMet", err)
	}

	log, _ = source.Open(t)
	m2 := hierarchy.NewManager(s, log)
	if count, err := m2.Approve(ctx, testTenant, ceremonyID, "custodian-1"); err != nil {
		t.Fatalf("Approve retry with event log: %v", err)
	} else if count != 1 {
		t.Fatalf("Approve retry count = %d, want 1", count)
	}
	root, err := m2.CreateRoot(ctx, testTenant, ceremonyID, spec)
	if err != nil {
		t.Fatalf("CreateRoot after evidenced approval: %v", err)
	}

	sk, err := jose.GenerateRSASigningKey("ceremony-evidence-key")
	if err != nil {
		t.Fatalf("GenerateRSASigningKey: %v", err)
	}
	svc := audit.NewService(log, sk)
	signed, err := svc.Export(ctx, audit.Query{TenantID: testTenant})
	if err != nil {
		t.Fatalf("Export audit bundle: %v", err)
	}
	bundle, err := audit.VerifyBundle(signed, svc.VerificationKeys())
	if err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}
	sawApproval := false
	sawRoot := false
	for _, rec := range bundle.Records {
		switch rec.Type {
		case "ca.ceremony.approved":
			sawApproval = sawApproval || strings.Contains(string(rec.Data), "custodian-1")
		case "ca.root.created":
			sawRoot = true
		}
	}
	if !sawApproval {
		t.Fatal("signed audit bundle lacks ca.ceremony.approved for custodian-1")
	}
	if !sawRoot {
		t.Fatal("signed audit bundle lacks ca.root.created")
	}
	_ = root
}

func TestCeremonyPurposeMismatchFailsClosedForPrivilegedCAOperations(t *testing.T) {
	m, _ := newHierarchyHarness(t)
	ctx := context.Background()

	rootSpec := hierarchy.CASpec{CommonName: "wrong-root", MaxPathLen: 1, TTL: time.Hour}
	approvedOtherRootSpec := hierarchy.CASpec{CommonName: "approved-root", MaxPathLen: 1, TTL: time.Hour}
	if _, err := m.CreateRoot(ctx, testTenant, approvedCeremony(t, m, hierarchy.PurposeRoot(approvedOtherRootSpec)), rootSpec); !errors.Is(err, store.ErrKeyCeremonyPurposeMismatch) {
		t.Fatalf("root purpose mismatch = %v, want ErrKeyCeremonyPurposeMismatch", err)
	}

	root := createRootForTest(t, m, "root")
	interSpec := hierarchy.CASpec{
		CommonName: "sub", TTL: time.Hour,
	}
	if _, err := m.CreateIntermediate(ctx, testTenant, approvedCeremony(t, m, hierarchy.PurposeIntermediate("different-parent", interSpec)), root.ID, interSpec); !errors.Is(err, store.ErrKeyCeremonyPurposeMismatch) {
		t.Fatalf("intermediate purpose mismatch = %v, want ErrKeyCeremonyPurposeMismatch", err)
	}

	if _, err := m.Rotate(ctx, testTenant, root.ID, approvedCeremony(t, m, hierarchy.PurposeRotate("different-ca"))); !errors.Is(err, store.ErrKeyCeremonyPurposeMismatch) {
		t.Fatalf("rotate purpose mismatch = %v, want ErrKeyCeremonyPurposeMismatch", err)
	}

	target, err := cryptoca.NewRoot(cryptoca.CASpec{CommonName: "target", MaxPathLen: 1, TTL: time.Hour})
	if err != nil {
		t.Fatalf("target root: %v", err)
	}
	defer target.Destroy()
	wrongTarget := append([]byte(nil), target.CertificateDER()...)
	wrongTarget = append(wrongTarget, 0)
	if _, err := m.CrossSign(ctx, testTenant, approvedCeremony(t, m, hierarchy.PurposeCrossSign(root.ID, wrongTarget)), root.ID, target.CertificateDER()); !errors.Is(err, store.ErrKeyCeremonyPurposeMismatch) {
		t.Fatalf("cross-sign purpose mismatch = %v, want ErrKeyCeremonyPurposeMismatch", err)
	}
}
