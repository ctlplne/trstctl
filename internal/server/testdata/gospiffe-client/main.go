// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

type result struct {
	ID                string `json:"id"`
	CertDER           string `json:"cert_der"`
	HasPrivateKey     bool   `json:"has_private_key"`
	BundleAuthorities int    `json:"bundle_authorities"`
	JWTToken          string `json:"jwt_token,omitempty"`
	ValidatedID       string `json:"validated_id,omitempty"`
	JWTAuthorities    int    `json:"jwt_authorities,omitempty"`
	Audience          string `json:"audience,omitempty"`
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "check-identities" {
		runIdentityChecks()
		return
	}
	if len(os.Args) != 2 && len(os.Args) != 3 {
		fail("usage: gospiffe-client <unix://socket> [jwt]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if len(os.Args) == 3 && os.Args[2] == "jwt" {
		runJWT(ctx, os.Args[1])
		return
	}
	if len(os.Args) == 3 && os.Args[2] == "jwt-source" {
		runJWTSource(os.Args[1])
		return
	}

	x509ctx, err := workloadapi.FetchX509Context(ctx, workloadapi.WithAddr(os.Args[1]))
	if err != nil {
		fail("FetchX509Context: %v", err)
	}
	svid := x509ctx.DefaultSVID()
	if svid == nil {
		fail("no default X.509-SVID")
	}
	if len(svid.Certificates) == 0 {
		fail("SVID has no certificate chain")
	}
	td, err := spiffeid.TrustDomainFromString("served.test")
	if err != nil {
		fail("trust domain: %v", err)
	}
	authorities := 0
	if bundle, ok := x509ctx.Bundles.Get(td); ok {
		authorities = len(bundle.X509Authorities())
	}
	out := result{
		ID:                svid.ID.String(),
		CertDER:           base64.StdEncoding.EncodeToString(svid.Certificates[0].Raw),
		HasPrivateKey:     svid.PrivateKey != nil,
		BundleAuthorities: authorities,
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fail("encode: %v", err)
	}
}

func runJWT(ctx context.Context, endpoint string) {
	const audience = "trstctl-served-jwt"
	svid, err := workloadapi.FetchJWTSVID(ctx, jwtsvid.Params{Audience: audience}, workloadapi.WithAddr(endpoint))
	if err != nil {
		fail("FetchJWTSVID: %v", err)
	}
	token := svid.Marshal()
	if token == "" {
		fail("JWT-SVID has no token")
	}
	validated, err := workloadapi.ValidateJWTSVID(ctx, token, audience, workloadapi.WithAddr(endpoint))
	if err != nil {
		fail("ValidateJWTSVID: %v", err)
	}
	bundles, err := workloadapi.FetchJWTBundles(ctx, workloadapi.WithAddr(endpoint))
	if err != nil {
		fail("FetchJWTBundles: %v", err)
	}
	td, err := spiffeid.TrustDomainFromString("served.test")
	if err != nil {
		fail("trust domain: %v", err)
	}
	authorities := 0
	if bundle, err := bundles.GetJWTBundleForTrustDomain(td); err == nil {
		authorities = len(bundle.JWTAuthorities())
	}
	out := result{
		ID:             svid.ID.String(),
		JWTToken:       token,
		ValidatedID:    validated.ID.String(),
		JWTAuthorities: authorities,
		Audience:       audience,
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fail("encode: %v", err)
	}
}

// runJWTSource opens a JWT source, as spiffe-helper and a service that validates JWT-SVIDs do,
// and prints one line each time the set of signing key IDs of the trust domain changes. It
// stops after the second set, which is what a rotation produces.
func runJWTSource(endpoint string) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	source, err := workloadapi.NewJWTSource(ctx, workloadapi.WithClientOptions(workloadapi.WithAddr(endpoint)))
	if err != nil {
		fail("NewJWTSource: %v", err)
	}
	defer source.Close()
	td, err := spiffeid.TrustDomainFromString("served.test")
	if err != nil {
		fail("trust domain: %v", err)
	}
	last := ""
	printed := 0
	for ctx.Err() == nil && printed < 2 {
		if bundle, err := source.GetJWTBundleForTrustDomain(td); err == nil {
			ids := make([]string, 0, len(bundle.JWTAuthorities()))
			for id := range bundle.JWTAuthorities() {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			if joined := strings.Join(ids, ","); joined != last {
				last = joined
				printed++
				if err := json.NewEncoder(os.Stdout).Encode(map[string][]string{"key_ids": ids}); err != nil {
					fail("encode: %v", err)
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if printed < 2 {
		fail("the JWT source saw %d key sets, want 2", printed)
	}
}

func fail(format string, args ...any) {
	_, _ = fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
