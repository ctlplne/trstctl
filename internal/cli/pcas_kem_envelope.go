// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pqc"
	"trstctl.com/trstctl/internal/succession"
	pcaskem "trstctl.com/trstctl/internal/succession/kem"
)

// pcas kem envelope builds a KEM-wrapped data-key envelope on the operator's
// machine: the data key is read from a file, encapsulated to the epoch's public
// key fetched with `pcas kem public-key`, and never sent anywhere. The output is
// the exact request body `pcas kem data-keys register` takes.
//
// The control plane that serves the public key is not trusted to name it. The
// operator supplies the identity's chain and the SHA-256 of its genesis trust
// root, learned out of band; the key is used only when the chain verifies from
// that root to a paired record that names exactly this key.

func pcasKEMEnvelopeUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli pcas kem envelope --public-key <file> --chain <file> --trust-root-sha256 <hex> --dek-file <file> --target-ref <ref> [--stage <name>] [--out <file>]")
	_, _ = fmt.Fprintln(w, "\nBuilds a KEM-wrapped data-key envelope offline. --public-key is the JSON that 'pcas kem public-key' printed")
	_, _ = fmt.Fprintln(w, "(identity_id, epoch, kem_algorithm, public_key_der); --dek-file holds the raw data key (1 to 256 bytes).")
	_, _ = fmt.Fprintln(w, "--chain is the JSON that 'pcas chain get' printed for the same identity, and --trust-root-sha256 is the")
	_, _ = fmt.Fprintln(w, "SHA-256 of the identity's genesis trust-root public key, saved out of band at registration. The key is used")
	_, _ = fmt.Fprintln(w, "only when the chain verifies from that root to a signed record naming it.")
	_, _ = fmt.Fprintln(w, "The data key is encapsulated and sealed locally and never sent to the control plane; the printed JSON is")
	_, _ = fmt.Fprintln(w, "the request body for 'pcas kem data-keys register'.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli pcas kem envelope --public-key epoch2.json --chain chain.json --trust-root-sha256 9f2c... --dek-file backup.dek --target-ref backup:2026-10 --out register.json")
}

func runPCASKEMEnvelope(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pcas kem envelope", flag.ContinueOnError)
	fs.SetOutput(stderr)
	publicKeyFile := fs.String("public-key", "", "JSON from 'pcas kem public-key'")
	chainFile := fs.String("chain", "", "JSON from 'pcas chain get' for the same identity")
	trustRoot := fs.String("trust-root-sha256", "", "SHA-256 (hex) of the genesis trust-root public key, obtained out of band")
	dekFile := fs.String("dek-file", "", "file holding the raw data key (1 to 256 bytes)")
	targetRef := fs.String("target-ref", "", "operator's stable reference for the protected object")
	stage := fs.String("stage", "default", "re-wrap stage the envelope belongs to")
	out := fs.String("out", "", "write the register request here instead of stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *publicKeyFile == "" || *dekFile == "" || strings.TrimSpace(*targetRef) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --public-key, --dek-file and --target-ref are required")
		return 2
	}
	if *chainFile == "" || strings.TrimSpace(*trustRoot) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --chain and --trust-root-sha256 are required: the public key is used only after it verifies against a trust root you pinned out of band")
		return 2
	}
	body, err := buildPCASKEMEnvelope(*publicKeyFile, *chainFile, strings.TrimSpace(*trustRoot), *dekFile, strings.TrimSpace(*targetRef), strings.TrimSpace(*stage))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if *out != "" {
		if err := os.WriteFile(*out, body, 0o600); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "wrote %s\n", *out)
		return 0
	}
	_, _ = stdout.Write(body)
	return 0
}

// verifyPCASKEMPublicKey proves, from the pinned genesis trust root alone, that
// the identity's chain reaches a paired record at epoch that names exactly
// this KEM key. Nothing the control plane says is taken on trust.
func verifyPCASKEMPublicKey(chainFile, trustRootSHA256, identityID string, epoch uint64, kemAlg string, kemPub []byte) error {
	pin, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(trustRootSHA256), ":", ""))
	if err != nil || len(pin) != 32 {
		return errors.New("--trust-root-sha256 must be a 64-character hex SHA-256")
	}
	raw, err := os.ReadFile(chainFile) // #nosec G304 -- operator-named local file (CWE-22)
	if err != nil {
		return fmt.Errorf("read chain: %w", err)
	}
	var chain struct {
		Genesis            *succession.GenesisRecord `json:"genesis"`
		TrustRootPublicDER []byte                    `json:"trust_root_public_der"`
		Records            [][]byte                  `json:"records"`
	}
	if err := json.Unmarshal(raw, &chain); err != nil || chain.Genesis == nil || len(chain.TrustRootPublicDER) == 0 {
		return errors.New("chain file must be the JSON printed by 'pcas chain get', with its genesis and trust root")
	}
	if !bytes.Equal(crypto.SHA256Sum(chain.TrustRootPublicDER), pin) {
		return errors.New("the chain's trust root is not the one pinned with --trust-root-sha256")
	}
	if err := succession.VerifyGenesis(chain.TrustRootPublicDER, *chain.Genesis); err != nil {
		return fmt.Errorf("genesis: %w", err)
	}
	if chain.Genesis.IdentityID != identityID {
		return errors.New("the chain is for another identity")
	}
	var links []succession.SuccessionRecord
	var head pcaskem.PairedRecord
	for _, encoded := range chain.Records {
		// A paired record nests the succession record under Base; a plain
		// one is the record itself.
		var paired pcaskem.PairedRecord
		var rec succession.SuccessionRecord
		if err := json.Unmarshal(encoded, &paired); err == nil && paired.Base.Fields.IdentityID != "" {
			rec = paired.Base
		} else if err := json.Unmarshal(encoded, &rec); err != nil {
			return errors.New("the chain holds a record this command cannot read")
		}
		links = append(links, rec)
		if rec.Fields.Epoch == epoch {
			head = paired
			break
		}
	}
	if len(links) == 0 || links[len(links)-1].Fields.Epoch != epoch {
		return fmt.Errorf("the chain has no record for epoch %d", epoch)
	}
	if err := succession.VerifyChain(*chain.Genesis, links, 0); err != nil {
		return fmt.Errorf("chain: %w", err)
	}
	for _, rec := range links {
		if rec.Fields.IdentityID != identityID || rec.Fields.TenantID != chain.Genesis.TenantID {
			return errors.New("the chain holds a record for another identity")
		}
	}
	if head.KEMAlg == "" {
		return fmt.Errorf("epoch %d has no paired KEM key", epoch)
	}
	if err := pcaskem.VerifyPaired(head); err != nil {
		return fmt.Errorf("paired record: %w", err)
	}
	if head.KEMAlg != kemAlg || !bytes.Equal(head.KEMPub, kemPub) {
		return errors.New("the public key file does not hold the key the verified chain names for this epoch")
	}
	return nil
}

func buildPCASKEMEnvelope(publicKeyFile, chainFile, trustRootSHA256, dekFile, targetRef, stage string) ([]byte, error) {
	raw, err := os.ReadFile(publicKeyFile) // #nosec G304 -- operator-named local file (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	var pub struct {
		IdentityID   string `json:"identity_id"`
		Epoch        uint64 `json:"epoch"`
		KEMAlgorithm string `json:"kem_algorithm"`
		PublicKeyDER []byte `json:"public_key_der"`
	}
	if err := json.Unmarshal(raw, &pub); err != nil || pub.IdentityID == "" || pub.Epoch == 0 || pub.KEMAlgorithm == "" || len(pub.PublicKeyDER) == 0 {
		return nil, errors.New("public key file must be the JSON printed by 'pcas kem public-key'")
	}
	if err := verifyPCASKEMPublicKey(chainFile, trustRootSHA256, pub.IdentityID, pub.Epoch, pub.KEMAlgorithm, pub.PublicKeyDER); err != nil {
		return nil, fmt.Errorf("public key not verified: %w", err)
	}
	dek, err := os.ReadFile(dekFile) // #nosec G304 -- operator-named local file (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("read data key: %w", err)
	}
	defer secret.Wipe(dek)
	if len(dek) == 0 || len(dek) > crypto.MaxKEMDataKeyBytes {
		return nil, fmt.Errorf("data key must be 1 to %d bytes", crypto.MaxKEMDataKeyBytes)
	}
	ct, ss, err := pqc.Encapsulate(crypto.PublicKey{Algorithm: crypto.Algorithm(pub.KEMAlgorithm), DER: pub.PublicKeyDER})
	if err != nil {
		return nil, fmt.Errorf("encapsulate: %w", err)
	}
	defer secret.Wipe(ss)
	wrapped, err := crypto.KEMDataKeySeal(ss, dek, succession.KEMDataKeyAAD(pub.IdentityID, pub.Epoch, targetRef))
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(map[string]any{
		"identity_id": pub.IdentityID, "epoch": pub.Epoch, "target_ref": targetRef, "stage": stage,
		"kem_ciphertext": ct, "wrapped_dek": wrapped, "dek_sha256": crypto.SHA256Sum(dek),
	}, "", "  ")
}
