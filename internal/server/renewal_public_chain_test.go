// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// This exercises actual renewal, certificate projections and sealed outbox
// bytes over PostgreSQL/NATS. The initial delivery confirmation is a fixture;
// neither connector name qualifies a vendor or a live Kubernetes deployment.
func TestRenewalOutboxPreservesRecordedPublicChain(t *testing.T) {
	for _, family := range []string{"f5", "kubernetes"} {
		for _, shape := range []string{"leaf-only", "root-only", "intermediate-only", "intermediate-and-root"} {
			t.Run(family+"/"+shape, func(t *testing.T) {
				h := newIssuanceDispatcherHarness(t)
				ctx := t.Context()
				rootKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(rootKey.Destroy)
				root, err := crypto.SelfSignedHierarchyCA(rootKey, crypto.HierarchyCAProfile{CommonName: "Retained chain root", PermittedDNSDomains: []string{"served.test"}, MaxPathLen: 1, TTL: 90 * 24 * time.Hour})
				if err != nil {
					t.Fatal(err)
				}
				issuerDER := root.CertificateDER
				var issuerKey crypto.DigestSigner = rootKey
				var returnedParents []byte
				if shape == "root-only" {
					returnedParents = bytes.Clone(root.CertificatePEM)
				}
				if shape == "intermediate-only" || shape == "intermediate-and-root" {
					intermediateKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(intermediateKey.Destroy)
					intermediate, err := crypto.SignIntermediateHierarchyCA(root.CertificateDER, rootKey, intermediateKey.Public(), crypto.HierarchyCAProfile{CommonName: "Retained chain issuer", PermittedDNSDomains: []string{"served.test"}, MaxPathLen: 0, TTL: 60 * 24 * time.Hour})
					if err != nil {
						t.Fatal(err)
					}
					issuerDER, issuerKey = intermediate.CertificateDER, intermediateKey
					returnedParents = bytes.Clone(intermediate.CertificatePEM)
					if shape == "intermediate-and-root" {
						returnedParents = append(returnedParents, root.CertificatePEM...)
					}
				}
				h.handler.chainPEM = bytes.Clone(returnedParents)
				signCalls := 0
				h.handler.issue = func(_ context.Context, csr []byte, ttl time.Duration, profile crypto.LeafProfile) (crypto.IssuedLeaf, error) {
					signCalls++
					return crypto.SignLeafFromCSRWithValidity(issuerDER, issuerKey, csr, ttl, profile)
				}
				owner, err := h.orch.CreateOwner(ctx, h.tenant, "service", "retained-chain-owner", "")
				if err != nil {
					t.Fatal(err)
				}
				attrs, err := json.Marshal(map[string]string{"deployment_connector": family, "deployment_route": "retained-chain-destination"})
				if err != nil {
					t.Fatal(err)
				}
				identity, err := h.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "chain.served.test", OwnerID: owner.ID, Attributes: attrs})
				if err != nil {
					t.Fatal(err)
				}
				if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateIssued, "initial issue for chain handoff"); err != nil {
					t.Fatal(err)
				}
				if done, err := h.outbox.DispatchOneScoped(ctx, h.handler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}}); err != nil || !done {
					t.Fatal("dispatch initial issuance", done, err)
				}
				initial := pendingOutboxByDestination(t, h, "connector.deploy")
				initialMessage := orchestrator.Message{TenantID: h.tenant, Destination: initial.Destination, IdempotencyKey: initial.IdempotencyKey, Payload: initial.Payload}
				first, _, _, err := h.handler.resolveDeployPayload(ctx, initialMessage)
				if err != nil {
					t.Fatal(err)
				}
				secret.Wipe(first.KeyPEM)
				if _, err := h.orch.RecordConnectorDelivery(ctx, h.tenant, store.ConnectorDeliveryReceipt{OutboxID: &initial.ID, IdentityID: &identity.ID, Destination: "connector.deploy", Connector: family, Target: first.Target, Fingerprint: first.Fingerprint, Status: "verified", IdempotencyKey: "fixture-initial-chain-delivery"}); err != nil {
					t.Fatal(err)
				}
				if done, err := h.outbox.CompleteByKey(ctx, h.tenant, initial.Destination, initial.IdempotencyKey); err != nil || !done {
					t.Fatal("settle initial fixture delivery", done, err)
				}
				if err := followDelivery(ctx, h.orch, h.store, h.outbox, h.tenant, deliveryOutcome{identityID: identity.ID, fingerprint: first.Fingerprint, delivered: true}); err != nil {
					t.Fatal(err)
				}
				if err := h.orch.Transition(ctx, h.tenant, identity.ID, orchestrator.StateRenewing, "renew retained public chain"); err != nil {
					t.Fatal(err)
				}
				renew := pendingOutboxByDestination(t, h, "ca.renew")
				renewMessage := orchestrator.Message{TenantID: h.tenant, Destination: renew.Destination, IdempotencyKey: renew.IdempotencyKey, Payload: renew.Payload}
				if done, err := h.outbox.DispatchOneScoped(ctx, h.handler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.renew"}}); err != nil || !done {
					t.Fatal("dispatch renewal", done, err)
				}
				row := pendingOutboxByDestination(t, h, "connector.deploy")
				message := orchestrator.Message{TenantID: h.tenant, Destination: row.Destination, IdempotencyKey: row.IdempotencyKey, Payload: row.Payload}
				payload, boundIdentity, _, err := h.handler.resolveDeployPayload(ctx, message)
				if err != nil {
					t.Fatal(err)
				}
				defer secret.Wipe(payload.KeyPEM)
				successor, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, payload.Fingerprint)
				if err != nil || successor.ReplacesID == nil || payload.Fingerprint == first.Fingerprint || boundIdentity == nil || *boundIdentity != identity.ID {
					t.Fatal("renewal lost its exact successor/identity", err)
				}
				want := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: successor.CertificateDER}), returnedParents...)
				if !bytes.Equal(payload.CertPEM, successor.CertificatePEM) || !bytes.Equal(payload.CertPEM, want) {
					t.Fatal("renewal outbox differs from the exact retained leaf-first chain")
				}
				chain, err := certinfo.CertificateChainDER(payload.CertPEM)
				if err != nil || len(chain) == 0 || !bytes.Equal(chain[0], successor.CertificateDER) {
					t.Fatal("renewal is not leaf first", err)
				}
				for i := range chain {
					for j := 0; j < i; j++ {
						if bytes.Equal(chain[i], chain[j]) {
							t.Fatal("renewal duplicated a leaf or issuer")
						}
					}
				}
				// Changing the current CA bundle cannot rewrite a retained
				// successor or its already sealed delivery on redelivery.
				h.handler.chainPEM = []byte("different current CA bundle; must not be consulted on replay")
				if err := h.handler.Deliver(ctx, renewMessage); err != nil {
					t.Fatal("renewal replay", err)
				}
				replay := pendingOutboxByDestination(t, h, "connector.deploy")
				if replay.ID != row.ID || !bytes.Equal(replay.Payload, row.Payload) || signCalls != 2 || len(dispatcherCertificates(t, h)) != 2 {
					t.Fatal("redelivery rewrote the chain, delivery or certificate lineage")
				}
			})
		}
	}
}
