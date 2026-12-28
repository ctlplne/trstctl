// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"trstctl.com/trstctl/internal/agentid/agentstack"
	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/inputtext"
)

// "agent-delegation build" turns a small description of a delegation chain into
// the body of "agent-delegation issue": it signs each hop with the delegator's
// key, or takes a signature that a key management service or a hardware module
// made, and describes the agent's stack. It talks to no server.

const delegationFileLimit = 1 << 20

type delegationSpec struct {
	TenantID          string              `json:"tenant_id"`
	TrustAnchorRef    string              `json:"trust_anchor_ref"`
	DesignatedClass   string              `json:"designated_class"`
	Hops              []delegationSpecHop `json:"hops"`
	AgentKeyFile      string              `json:"agent_private_key_file,omitempty"`
	Stack             delegationSpecStack `json:"agent_stack"`
	AttestationFile   string              `json:"attestation_file,omitempty"`
	AttestationMethod string              `json:"attestation_method,omitempty"`
	Scopes            []string            `json:"scopes,omitempty"`
	TTLSeconds        int64               `json:"ttl_seconds,omitempty"`
}

type delegationSpecHop struct {
	DelegatorID   string               `json:"delegator_id"`
	KeyID         string               `json:"delegator_key_id"`
	PublicKeyFile string               `json:"delegator_public_key_file"`
	KeyFile       string               `json:"delegator_private_key_file,omitempty"`
	SignatureFile string               `json:"signature_file,omitempty"`
	DelegateID    string               `json:"delegate_id"`
	DelegateFile  string               `json:"delegate_public_key_file,omitempty"`
	Authority     delegation.Authority `json:"authority"`
	// Lifetime sets the window from now; a hop signed elsewhere needs the fixed
	// window in authority.validity, so that both runs sign the same bytes.
	Lifetime string `json:"lifetime,omitempty"`
}

type delegationSpecStack struct {
	SystemPromptFile string           `json:"system_prompt_file"`
	Tools            []string         `json:"tools"`
	Model            agentstack.Model `json:"model"`
	Orchestrator     string           `json:"orchestrator,omitempty"`
	Runtime          string           `json:"runtime,omitempty"`
}

// delegationIssuance is the request body of POST /api/v1/agent-delegation/issuances.
type delegationIssuance struct {
	AgentID           string   `json:"agent_id"`
	TrustAnchorRef    string   `json:"trust_anchor_ref"`
	DesignatedClass   string   `json:"designated_class"`
	Chain             []byte   `json:"chain"`
	AgentStackRepr    []byte   `json:"agent_stack_repr"`
	Attestation       []byte   `json:"attestation,omitempty"`
	AttestationMethod string   `json:"attestation_method,omitempty"`
	Scopes            []string `json:"scopes,omitempty"`
	DeclaredTools     []string `json:"declared_tools"`
	TTLSeconds        int64    `json:"ttl_seconds,omitempty"`
}

var errDelegationNeedsSignature = errors.New("sign the hop and run the command again")

func agentDelegationBuildUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli agent-delegation build -f delegation.json [--out issuance.json]")
	_, _ = fmt.Fprintln(w, "Example: trstctl-cli agent-delegation build -f delegation.json --out issuance.json")
	_, _ = fmt.Fprintln(w, "\nSigns a delegation chain and describes the agent's stack, offline. Submit the result with 'agent-delegation issue -f issuance.json'.")
	_, _ = fmt.Fprintln(w, "Keys are PKCS#8 and public key PEM files. For a key in a KMS or HSM, name a signature_file: the command writes")
	_, _ = fmt.Fprintln(w, "<signature_file>.tosign, you sign it (ECDSA P-256 with SHA-256, DER), and you run the command again.")
}

func runAgentDelegationBuild(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("agent-delegation build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("f", "", "the delegation description (JSON); file names in it are relative to it")
	out := fs.String("out", "", "new file for the issuance request; standard output when empty")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *in == "" || fs.NArg() != 0 {
		agentDelegationBuildUsage(stderr)
		return 2
	}
	raw, err := buildDelegation(*in, time.Now())
	if errors.Is(err, errDelegationNeedsSignature) {
		_, _ = fmt.Fprintln(stderr, err)
		return 3
	}
	if err == nil {
		if *out == "" {
			_, err = stdout.Write(raw)
		} else {
			err = writeNewFile(*out, raw, 0o600)
		}
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func buildDelegation(path string, now time.Time) ([]byte, error) {
	dir := filepath.Dir(path)
	read := func(name string) ([]byte, error) {
		if !filepath.IsAbs(name) {
			name = filepath.Join(dir, name)
		}
		f, err := os.Open(name) // #nosec G304 -- operator-named input file (CWE-22)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		raw, err := io.ReadAll(io.LimitReader(f, delegationFileLimit+1))
		if err == nil && len(raw) > delegationFileLimit {
			err = fmt.Errorf("%s is larger than %d bytes", name, delegationFileLimit)
		}
		return raw, err
	}
	specRaw, err := read(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	if err := inputtext.OneSpelling(specRaw); errors.Is(err, inputtext.ErrSecondSpelling) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var spec delegationSpec
	decoder := json.NewDecoder(bytes.NewReader(specRaw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&spec); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if spec.TenantID == "" || spec.TrustAnchorRef == "" || spec.DesignatedClass == "" || len(spec.Hops) == 0 {
		return nil, errors.New("give tenant_id, trust_anchor_ref, designated_class and at least one hop")
	}

	registry := delegation.NewToolRegistry(map[string]string{})
	body := delegation.PreconditionsBody{DesignatedClass: spec.DesignatedClass, DeclaredTools: spec.Stack.Tools}
	var parent []byte
	for i, hop := range spec.Hops {
		envelope, err := signDelegationHop(spec.TenantID, i, hop, parent, registry, read, dir, now)
		if err != nil {
			return nil, err
		}
		if parent, err = envelope.Record.Digest(registry); err != nil {
			return nil, err
		}
		body.Chain = append(body.Chain, envelope)
	}

	prompt, err := read(spec.Stack.SystemPromptFile)
	if err != nil {
		return nil, fmt.Errorf("agent_stack.system_prompt_file: %w", err)
	}
	representation, err := agentstack.New(prompt, agentstack.NewToolManifest(spec.Stack.Tools...), spec.Stack.Model)
	if err != nil {
		return nil, err
	}
	representation.Orchestrator, representation.Runtime = spec.Stack.Orchestrator, spec.Stack.Runtime
	stack, err := json.Marshal(representation)
	if err != nil {
		return nil, err
	}

	head := body.Chain[len(body.Chain)-1].Record
	if len(head.DelegateKeyThumbprint) > 0 {
		if spec.AgentKeyFile == "" {
			return nil, errors.New("the last hop commits to the agent's key: give agent_private_key_file, or leave out its delegate_public_key_file")
		}
		signer, destroy, err := delegationSigner(spec.AgentKeyFile, read)
		if err != nil {
			return nil, err
		}
		defer destroy()
		if body.HeadKeyProof, err = delegation.SignHeadKeyProof(signer, spec.TenantID, parent, stack, now); err != nil {
			return nil, err
		}
	}
	chain, err := delegation.EncodePreconditionsBody(body)
	if err != nil {
		return nil, err
	}
	request := delegationIssuance{AgentID: head.DelegateID, TrustAnchorRef: spec.TrustAnchorRef,
		DesignatedClass: spec.DesignatedClass, Chain: chain, AgentStackRepr: stack, Scopes: spec.Scopes,
		AttestationMethod: spec.AttestationMethod, DeclaredTools: spec.Stack.Tools, TTLSeconds: spec.TTLSeconds}
	if spec.AttestationFile != "" {
		if request.Attestation, err = read(spec.AttestationFile); err != nil {
			return nil, fmt.Errorf("attestation_file: %w", err)
		}
	}
	raw, err := json.MarshalIndent(request, "", "  ")
	return append(raw, '\n'), err
}

func signDelegationHop(tenantID string, i int, hop delegationSpecHop, parent []byte, registry *delegation.ToolRegistry,
	read func(string) ([]byte, error), dir string, now time.Time,
) (delegation.RecordEnvelope, error) {
	fail := func(format string, args ...any) (delegation.RecordEnvelope, error) {
		return delegation.RecordEnvelope{}, fmt.Errorf("hop %d: "+format, append([]any{i + 1}, args...)...)
	}
	if hop.DelegatorID == "" || hop.DelegateID == "" || hop.KeyID == "" || (hop.KeyFile == "") == (hop.SignatureFile == "") {
		return fail("give delegator_id, delegator_key_id, delegate_id, and one of delegator_private_key_file or signature_file")
	}
	window := hop.Authority.Validity
	if hop.Lifetime != "" {
		lifetime, err := time.ParseDuration(hop.Lifetime)
		if err != nil || lifetime <= 0 || window != (delegation.Window{}) || hop.SignatureFile != "" {
			return fail("lifetime is a positive duration such as 30m, without authority.validity and not with signature_file")
		}
		window = delegation.Window{NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.Add(lifetime).Unix()}
		hop.Authority.Validity = window
	}
	if window.NotAfter <= window.NotBefore {
		return fail("give lifetime, or authority.validity with not_before and not_after in Unix seconds")
	}
	public, err := delegationPublicKey(hop.PublicKeyFile, read)
	if err != nil {
		return fail("delegator_public_key_file: %w", err)
	}
	record := delegation.Record{TenantID: tenantID, DelegatorID: hop.DelegatorID,
		DelegatorKey: delegation.KeyRef{ID: hop.KeyID, Algorithm: string(crypto.ECDSAP256)}, DelegateID: hop.DelegateID,
		Authority: hop.Authority, DepthRemaining: hop.Authority.Depth, Validity: window,
		RootAnchor: i == 0, ParentDigest: parent}
	if hop.DelegateFile != "" {
		delegate, err := delegationPublicKey(hop.DelegateFile, read)
		if err != nil {
			return fail("delegate_public_key_file: %w", err)
		}
		record.DelegateKeyThumbprint = delegation.DelegateKeyThumbprintOf(delegate)
	}
	if hop.KeyFile != "" {
		signer, destroy, err := delegationSigner(hop.KeyFile, read)
		if err != nil {
			return fail("%w", err)
		}
		defer destroy()
		if record, err = record.Sign(signer, registry); err != nil {
			return fail("%w", err)
		}
	} else {
		signature, err := read(hop.SignatureFile)
		if errors.Is(err, os.ErrNotExist) {
			message, err := record.CanonicalBytes(registry)
			if err != nil {
				return fail("%w", err)
			}
			target := hop.SignatureFile
			if !filepath.IsAbs(target) {
				target = filepath.Join(dir, target)
			}
			if err := os.WriteFile(target+".tosign", message, 0o600); err != nil {
				return fail("%w", err)
			}
			return fail("wrote %s.tosign; write its ECDSA P-256 SHA-256 signature (DER) to %s: %w", target, target, errDelegationNeedsSignature)
		}
		if err != nil {
			return fail("signature_file: %w", err)
		}
		record.Signature = signature
	}
	if err := record.Verify(crypto.PublicKey{Algorithm: crypto.ECDSAP256, DER: public}, registry); err != nil {
		return fail("the signature does not verify with delegator_public_key_file: %w", err)
	}
	return delegation.RecordEnvelope{Record: record, DelegatorPublicDER: public}, nil
}

func delegationPublicKey(name string, read func(string) ([]byte, error)) ([]byte, error) {
	raw, err := read(name)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("%s is not a PEM public key", name)
	}
	return block.Bytes, nil
}

func delegationSigner(name string, read func(string) ([]byte, error)) (crypto.Signer, func(), error) {
	raw, err := read(name)
	if err != nil {
		return nil, nil, err
	}
	key, err := crypto.LockedKeyFromPKCS8PEM(raw)
	clear(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%s is not a PKCS#8 private key: %w", name, err)
	}
	return crypto.SignerFromDigestSigner(key), key.Destroy, nil
}
