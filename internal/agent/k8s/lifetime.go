// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Used only when the Kubernetes request supplies no lifetime and the profile of the CA sets no
// default_validity. The served CA profile still enforces its own maximum and issuer-expiry clamp.
const defaultCertificateTTL = 24 * time.Hour

// certificateRequestTTL is the lifetime a CertificateRequest names. When it names none, it
// returns defaultCertificateTTL and named is false, so that the CA can prefer the default of its
// profile.
func certificateRequestTTL(spec map[string]any) (ttl time.Duration, named bool, err error) {
	raw, _ := spec["duration"].(string)
	if strings.TrimSpace(raw) == "" {
		return defaultCertificateTTL, false, nil
	}
	ttl, err = time.ParseDuration(raw)
	if err != nil || ttl < time.Second || ttl%time.Second != 0 {
		return 0, false, fmt.Errorf("k8s: CertificateRequest.spec.duration must be positive whole seconds")
	}
	return ttl, true, nil
}

// kubernetesCSRRequestedTTL is certificateRequestTTL for a CertificateSigningRequest.
func kubernetesCSRRequestedTTL(spec map[string]any) (ttl time.Duration, named bool, err error) {
	raw, exists := spec["expirationSeconds"]
	if !exists || raw == nil {
		return defaultCertificateTTL, false, nil
	}
	seconds, ok := raw.(float64)
	if !ok || seconds < 1 || seconds != math.Trunc(seconds) || seconds > float64(math.MaxInt64/int64(time.Second)) {
		return 0, false, fmt.Errorf("k8s: CertificateSigningRequest.spec.expirationSeconds must be a positive whole number of seconds")
	}
	return time.Duration(int64(seconds)) * time.Second, true, nil
}

type defaultLifetimeKey struct{}

// withDefaultLifetime marks the signer calls made with the returned context as asking for no
// lifetime: the ttl they pass is the fallback, and the CA uses the default_validity of its
// profile in its place, never longer than ceiling (0 for no ceiling).
func withDefaultLifetime(ctx context.Context, ceiling time.Duration) context.Context {
	return context.WithValue(ctx, defaultLifetimeKey{}, ceiling)
}

func defaultLifetimeFromContext(ctx context.Context) (ceiling time.Duration, marked bool) {
	ceiling, marked = ctx.Value(defaultLifetimeKey{}).(time.Duration)
	return ceiling, marked
}

// signerEndpoint is the signer URL, with the query that tells the CA that the lifetime is a
// fallback when the context says so. A CA of an older release ignores the query and signs for
// the fallback.
func signerEndpoint(ctx context.Context, endpoint string) (string, error) {
	ceiling, marked := defaultLifetimeFromContext(ctx)
	if !marked {
		return endpoint, nil
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("ttl_is_default", "true")
	if ceiling >= time.Second {
		q.Set("ttl_max_seconds", strconv.FormatInt(int64(ceiling/time.Second), 10))
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
