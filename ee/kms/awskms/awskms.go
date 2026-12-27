// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package awskms is the AWS KMS key-management backend (KMS-04), behind the AN-3
// crypto boundary. GenerateKey creates an asymmetric KMS key (KeyUsage SIGN_VERIFY)
// and returns a crypto.Signer that signs via the AWS KMS Sign API; the private key
// never leaves KMS.
//
// The backend is assembled with the official AWS SDK v2 KMS client and then exposed
// through trstctl's compile-time Go interfaces plus dependency injection. That is
// the generic prior-art shape used by crypto.Signer, Java JCA, OpenSSL ENGINE, and
// PKCS#11: no runtime crypto engine, no Go plugin/DLL provider loading, and no
// runtime registration of crypto suites.
package awskms

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awskmssdk "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/secrettext"
)

// Credentials are the AWS access credentials used to sign requests. SessionToken is set
// for temporary (STS/role) credentials. They are opaque here, never logged.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey []byte
	SessionToken    []byte
}

// HTTPDoer is the minimal HTTP client seam (tests inject the double's client).
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// defaultOpTimeout bounds a single KMS network operation when the caller does not
// supply its own deadline. It exists so an interface-forced context.Background()
// (a Sign/GenerateKey reached through the context-less crypto.Signer interface)
// cannot hang a worker goroutine forever on a wedged KMS endpoint, defeating AN-7
// backpressure for the slowest possible operation — a remote crypto call
// (CODE-002). A caller that threads its own deadline via the ContextSigner path
// overrides this entirely.
const defaultOpTimeout = 30 * time.Second

// Backend is an AWS KMS crypto.Backend.
type Backend struct {
	region          string
	endpoint        string
	accessKeyID     string
	secretAccessKey *secret.Buffer
	sessionToken    *secret.Buffer
	doer            HTTPDoer
	opTimeout       time.Duration
	client          *awskmssdk.Client
	initErr         error
}

var (
	_ crypto.Backend             = (*Backend)(nil)
	_ crypto.ContextKeyGenerator = (*Backend)(nil)
	_ crypto.ContextSigner       = (*kmsSigner)(nil)
)

// Option configures a Backend.
type Option func(*Backend)

// WithEndpoint overrides the regional KMS endpoint (tests, VPC endpoints, partitions).
func WithEndpoint(endpoint string) Option { return func(b *Backend) { b.setEndpoint(endpoint) } }

// WithHTTPClient injects the HTTP doer (tests pass the double's client).
func WithHTTPClient(d HTTPDoer) Option { return func(b *Backend) { b.doer = d } }

// WithOpTimeout sets the per-operation timeout applied when a Sign/GenerateKey is
// reached through the context-less crypto.Signer/KeyGenerator interface (CODE-002).
// A non-positive value disables the floor (the call then blocks until the doer
// returns). It does not affect calls made through the ContextSigner path, where
// the caller's own deadline governs.
func WithOpTimeout(d time.Duration) Option { return func(b *Backend) { b.opTimeout = d } }

// New returns an AWS KMS backend for region, signing with creds.
func New(region string, creds Credentials, opts ...Option) *Backend {
	b, err := NewSecure(region, creds, opts...)
	if err == nil {
		return b
	}
	// Preserve the historical pointer-only constructor for callers that cannot
	// surface allocation errors. The backend remains unusable and every provider
	// operation fails closed with initErr; production uses NewSecure below.
	b = &Backend{region: region, accessKeyID: creds.AccessKeyID, doer: netsec.SafeClient(defaultOpTimeout), opTimeout: defaultOpTimeout, initErr: err}
	for _, o := range opts {
		o(b)
	}
	b.client = b.sdkClient()
	return b
}

// NewSecure constructs an AWS KMS backend while copying authority-bearing
// credentials into locked, non-dumpable memory. Callers must call Destroy.
func NewSecure(region string, creds Credentials, opts ...Option) (*Backend, error) {
	if len(creds.SecretAccessKey) == 0 {
		return nil, errors.New("aws-kms: secret access key is required")
	}
	secretKey, err := secret.NewFrom(creds.SecretAccessKey)
	if err != nil {
		return nil, fmt.Errorf("aws-kms: protect secret access key: %w", err)
	}
	var session *secret.Buffer
	if len(creds.SessionToken) > 0 {
		session, err = secret.NewFrom(creds.SessionToken)
		if err != nil {
			secretKey.Destroy()
			return nil, fmt.Errorf("aws-kms: protect session token: %w", err)
		}
	}
	b := &Backend{
		region: region, accessKeyID: creds.AccessKeyID, secretAccessKey: secretKey,
		sessionToken: session, doer: netsec.SafeClient(defaultOpTimeout), opTimeout: defaultOpTimeout,
	}
	for _, o := range opts {
		o(b)
	}
	b.client = b.sdkClient()
	return b, nil
}

// opContext derives the context a single network operation runs under when the
// caller did not provide one. When the caller threads a real context (the
// ContextSigner path), that context already carries any deadline and is used
// as-is; this is only the fallback for the interface-forced background context.
func (b *Backend) opContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if b.opTimeout <= 0 {
		return ctx, func() {}
	}
	// Only impose the floor when the caller has not already set a deadline.
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, b.opTimeout)
}

func (b *Backend) setEndpoint(endpoint string) {
	b.endpoint = strings.TrimRight(endpoint, "/")
}

func (b *Backend) sdkClient() *awskmssdk.Client {
	// Do not use aws.NewCredentialsCache or StaticCredentialsProvider: both retain
	// string copies for the process lifetime. The SDK calls this provider at the
	// SigV4 edge for each request; the unavoidable strings then live only for that
	// request while the source authority remains in locked memory.
	cfg := awssdk.Config{
		Region:      b.region,
		Credentials: lockedCredentialsProvider{backend: b},
		HTTPClient:  b.doer,
	}
	return awskmssdk.NewFromConfig(cfg, func(o *awskmssdk.Options) {
		if b.endpoint != "" {
			o.BaseEndpoint = awssdk.String(b.endpoint)
		}
	})
}

type lockedCredentialsProvider struct{ backend *Backend }

func (p lockedCredentialsProvider) Retrieve(context.Context) (awssdk.Credentials, error) {
	if p.backend == nil || p.backend.initErr != nil || p.backend.secretAccessKey == nil {
		return awssdk.Credentials{}, errors.New("aws-kms: locked credentials are unavailable")
	}
	var session []byte
	if p.backend.sessionToken != nil {
		session = p.backend.sessionToken.Bytes()
	}
	return awssdk.Credentials{
		AccessKeyID:     p.backend.accessKeyID,
		SecretAccessKey: secrettext.String(p.backend.secretAccessKey.Bytes()),
		SessionToken:    secrettext.String(session),
		Source:          "trstctl-locked-signer-config",
	}, nil
}

// Destroy wipes signer-local AWS credentials and closes idle transports. It is
// safe to call repeatedly during signer shutdown.
func (b *Backend) Destroy() {
	if b == nil {
		return
	}
	if b.secretAccessKey != nil {
		b.secretAccessKey.Destroy()
		b.secretAccessKey = nil
	}
	if b.sessionToken != nil {
		b.sessionToken.Destroy()
		b.sessionToken = nil
	}
	if client, ok := b.doer.(*http.Client); ok {
		client.CloseIdleConnections()
	}
}

// Name identifies the backend.
func (b *Backend) Name() string { return "aws-kms" }

// GenerateKey creates an asymmetric signing key in KMS and returns a Signer for it.
// It is the context-less crypto.KeyGenerator entry point; it applies the backend's
// per-operation timeout floor so a wedged KMS cannot hang the caller (CODE-002).
// Callers holding a context should prefer GenerateKeyContext.
func (b *Backend) GenerateKey(alg crypto.Algorithm) (crypto.Signer, error) {
	return b.GenerateKeyContext(context.Background(), alg)
}

// GenerateKeyContext is the context-bearing key generation (crypto.ContextKeyGenerator):
// the caller's context bounds and can cancel every KMS round-trip the generation makes.
func (b *Backend) GenerateKeyContext(ctx context.Context, alg crypto.Algorithm) (crypto.Signer, error) {
	spec, err := keySpec(alg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	created, err := b.client.CreateKey(ctx, &awskmssdk.CreateKeyInput{
		KeySpec:  spec,
		KeyUsage: types.KeyUsageTypeSignVerify,
	})
	if err != nil {
		return nil, fmt.Errorf("aws-kms: create key: %w", err)
	}
	if created.KeyMetadata == nil || awssdk.ToString(created.KeyMetadata.KeyId) == "" {
		return nil, fmt.Errorf("aws-kms: create key returned no key id")
	}
	keyID := awssdk.ToString(created.KeyMetadata.KeyId)
	pub, err := b.publicKey(ctx, keyID, alg)
	if err != nil {
		return nil, err
	}
	return &kmsSigner{b: b, keyID: keyID, alg: alg, pub: pub}, nil
}

func (b *Backend) publicKey(ctx context.Context, keyID string, alg crypto.Algorithm) (crypto.PublicKey, error) {
	out, err := b.client.GetPublicKey(ctx, &awskmssdk.GetPublicKeyInput{KeyId: awssdk.String(keyID)})
	if err != nil {
		return crypto.PublicKey{}, fmt.Errorf("aws-kms: get public key: %w", err)
	}
	if len(out.PublicKey) == 0 {
		return crypto.PublicKey{}, fmt.Errorf("aws-kms: get public key returned no material")
	}
	if _, ok := crypto.MLDSAParameterSet(alg); ok {
		// KMS returns the RFC 9881 SubjectPublicKeyInfo; trstctl holds an
		// ML-DSA key as its FIPS 204 bytes. A key of another type is refused.
		pub, err := crypto.MLDSAPublicKeyFromSPKI(out.PublicKey, alg)
		if err != nil {
			return crypto.PublicKey{}, fmt.Errorf("aws-kms: get public key: %w", err)
		}
		return pub, nil
	}
	return crypto.PublicKey{Algorithm: alg, DER: append([]byte(nil), out.PublicKey...)}, nil
}

// awsRawMessageLimit is the largest message KMS signs as RAW.
const awsRawMessageLimit = 4096

// signMLDSA signs a whole message with an ML-DSA key held in KMS. ML-DSA signs
// the message itself, not a digest of it. A message within the service's RAW
// limit is sent as it is. A larger one (a certificate or a CRL can be) is sent
// as the 64-byte FIPS 204 message representative mu, computed here from the
// key's public half; KMS returns the same signature either way. pub may be nil,
// in which case it is read from KMS when mu is needed.
func (b *Backend) signMLDSA(ctx context.Context, keyID string, alg crypto.Algorithm, pub *crypto.PublicKey, message []byte, opts crypto.SignOptions) ([]byte, error) {
	if opts.Hash != "" && opts.Hash != crypto.HashNone {
		return nil, fmt.Errorf("aws-kms: %s signs the whole message; hash %q is refused", alg, opts.Hash)
	}
	if opts.RSAPadding != "" && opts.RSAPadding != crypto.RSAPKCS1v15 {
		return nil, fmt.Errorf("aws-kms: %s takes no RSA padding (%q)", alg, opts.RSAPadding)
	}
	input := &awskmssdk.SignInput{
		KeyId: awssdk.String(keyID), Message: append([]byte(nil), message...),
		MessageType: types.MessageTypeRaw, SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
	}
	if len(message) > awsRawMessageLimit {
		if pub == nil {
			fetched, err := b.publicKey(ctx, keyID, alg)
			if err != nil {
				return nil, err
			}
			pub = &fetched
		}
		mu, err := crypto.MLDSAExternalMu(*pub, message)
		if err != nil {
			return nil, fmt.Errorf("aws-kms: %w", err)
		}
		input.Message, input.MessageType = mu, types.MessageTypeExternalMu
	}
	out, err := b.client.Sign(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("aws-kms: sign: %w", err)
	}
	if len(out.Signature) == 0 {
		return nil, fmt.Errorf("aws-kms: sign returned no signature")
	}
	return append([]byte(nil), out.Signature...), nil
}

// kmsSigner signs a digest via the KMS Sign API; the private key never leaves KMS.
type kmsSigner struct {
	b     *Backend
	keyID string
	alg   crypto.Algorithm
	pub   crypto.PublicKey
}

func (s *kmsSigner) Public() crypto.PublicKey    { return s.pub }
func (s *kmsSigner) Algorithm() crypto.Algorithm { return s.alg }

// Sign is the context-less crypto.Signer entry point; it applies the backend's
// per-operation timeout floor so a wedged KMS cannot hang the caller (CODE-002).
// Callers holding a context should prefer SignContext.
func (s *kmsSigner) Sign(message []byte, opts crypto.SignOptions) ([]byte, error) {
	return s.SignContext(context.Background(), message, opts)
}

// SignContext is the context-bearing signing operation (crypto.ContextSigner): the
// caller's context bounds and can cancel the remote KMS Sign call.
func (s *kmsSigner) SignContext(ctx context.Context, message []byte, opts crypto.SignOptions) ([]byte, error) {
	if _, ok := crypto.MLDSAParameterSet(s.alg); ok {
		ctx, cancel := s.b.opContext(ctx)
		defer cancel()
		return s.b.signMLDSA(ctx, s.keyID, s.alg, &s.pub, message, opts)
	}
	digest, err := crypto.Digest(hashOf(opts), message)
	if err != nil {
		return nil, err
	}
	sa, err := signingAlgorithm(s.alg, opts)
	if err != nil {
		return nil, err
	}
	ctx, cancel := s.b.opContext(ctx)
	defer cancel()
	out, err := s.b.client.Sign(ctx, &awskmssdk.SignInput{
		KeyId:            awssdk.String(s.keyID),
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: sa,
	})
	if err != nil {
		return nil, fmt.Errorf("aws-kms: sign: %w", err)
	}
	if len(out.Signature) == 0 {
		return nil, fmt.Errorf("aws-kms: sign returned no signature")
	}
	return append([]byte(nil), out.Signature...), nil
}

func hashOf(opts crypto.SignOptions) crypto.Hash {
	if opts.Hash == "" {
		return crypto.SHA256
	}
	return opts.Hash
}

func keySpec(alg crypto.Algorithm) (types.KeySpec, error) {
	switch alg {
	case crypto.RSA2048:
		return types.KeySpecRsa2048, nil
	case crypto.RSA3072:
		return types.KeySpecRsa3072, nil
	case crypto.RSA4096:
		return types.KeySpecRsa4096, nil
	case crypto.ECDSAP256:
		return types.KeySpecEccNistP256, nil
	case crypto.ECDSAP384:
		return types.KeySpecEccNistP384, nil
	case crypto.ECDSAP521:
		return types.KeySpecEccNistP521, nil
	case crypto.Algorithm("ML-DSA-44"):
		return types.KeySpecMlDsa44, nil
	case crypto.Algorithm("ML-DSA-65"):
		return types.KeySpecMlDsa65, nil
	case crypto.Algorithm("ML-DSA-87"):
		return types.KeySpecMlDsa87, nil
	default:
		return "", fmt.Errorf("aws-kms: unsupported algorithm %q", alg)
	}
}

func signingAlgorithm(alg crypto.Algorithm, opts crypto.SignOptions) (types.SigningAlgorithmSpec, error) {
	suffix := map[crypto.Hash]string{crypto.SHA256: "SHA_256", crypto.SHA384: "SHA_384", crypto.SHA512: "SHA_512"}[hashOf(opts)]
	if suffix == "" {
		return "", fmt.Errorf("aws-kms: unsupported hash %q", opts.Hash)
	}
	switch alg {
	case crypto.RSA2048, crypto.RSA3072, crypto.RSA4096:
		if opts.RSAPadding == crypto.RSAPSS {
			return types.SigningAlgorithmSpec("RSASSA_PSS_" + suffix), nil
		}
		return types.SigningAlgorithmSpec("RSASSA_PKCS1_V1_5_" + suffix), nil
	case crypto.ECDSAP256, crypto.ECDSAP384, crypto.ECDSAP521:
		return types.SigningAlgorithmSpec("ECDSA_" + suffix), nil
	default:
		return "", fmt.Errorf("aws-kms: unsupported algorithm %q", alg)
	}
}
