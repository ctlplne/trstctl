// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/safefile"
)

// CheckCMPClientFiles is a read-only preflight for --check-config. Real
// requests still need a trusted protection identity and a live revocation
// decision. Issuer coverage depends on the chain sent by the device.
func CheckCMPClientFiles(protocols config.Protocols) error {
	cfg, err := protocols.Effective()
	if err != nil || !cfg.CMP.Enabled {
		return err
	}
	anchors, err := loadCMPClientTrustAnchors(cfg.CMPClientTrustAnchorFile)
	if err == nil {
		_, err = crypto.NewCMPTrustAnchors(anchors)
	}
	if err != nil {
		return fmt.Errorf("TRSTCTL_PROTOCOLS_CMP_CLIENT_TRUST_ANCHOR_FILE: %w", err)
	}
	if strings.TrimSpace(cfg.CMPClientCRLFile) == "" {
		return nil
	}
	const setting = "TRSTCTL_PROTOCOLS_CMP_CLIENT_CRL_FILE"
	crls, err := loadCMPClientCRLs(cfg.CMPClientCRLFile)
	if err != nil {
		return fmt.Errorf("%s: %w", setting, err)
	}
	now := time.Now().UTC()
	for i, der := range crls {
		info, err := crypto.ParseCRL(der, nil)
		if err != nil {
			return fmt.Errorf("%s: cannot parse CRL %d", setting, i+1)
		}
		if err := crypto.CheckCMPCRLWindowAndScope(info, now); err != nil {
			return fmt.Errorf("%s: CRL %d: %w", setting, i+1, err)
		}
	}
	return nil
}

const maxCMPClientFileBytes = 2 << 20

// Unset anchors leave the served mount refusing enrollment.
func loadCMPClientTrustAnchors(path string) ([][]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	data, err := safefile.ReadRegularPath(context.Background(), path, maxCMPClientFileBytes)
	if err != nil {
		return nil, fmt.Errorf("server: read CMP client trust anchors: %w", err)
	}
	// Preserve comments in CA bundles. Decode can silently skip a damaged
	// block and return the next certificate, so account for each envelope.
	starts := bytes.Count(data, []byte("-----BEGIN CERTIFICATE-----"))
	ends := bytes.Count(data, []byte("-----END CERTIFICATE-----"))
	var anchors [][]byte
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			anchors = append(anchors, block.Bytes)
		}
		data = rest
	}
	if len(anchors) == 0 {
		return nil, errors.New("server: CMP client trust anchor file contains no certificates")
	}
	if starts != len(anchors) || ends != len(anchors) {
		return nil, errors.New("server: malformed CMP client trust anchor bundle")
	}
	return anchors, nil
}

// The live mount rereads this file for each external chain. Operators may
// atomically replace the bundle without restarting the control plane.
func loadCMPClientCRLs(path string) ([][]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("server: external CMP client CAs need a current CRL bundle")
	}
	data, err := safefile.ReadRegularPath(context.Background(), path, maxCMPClientFileBytes)
	if err != nil {
		return nil, fmt.Errorf("server: read CMP client CRL bundle: %w", err)
	}
	starts := bytes.Count(data, []byte("-----BEGIN X509 CRL-----"))
	var crls [][]byte
	for len(bytes.TrimSpace(data)) > 0 {
		data = bytes.TrimSpace(data)
		if !bytes.HasPrefix(data, []byte("-----BEGIN X509 CRL-----")) {
			return nil, errors.New("server: CMP client CRL bundle has non-PEM content")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "X509 CRL" || len(block.Headers) != 0 || len(crls) >= 32 {
			return nil, errors.New("server: CMP client CRL bundle is malformed")
		}
		crls = append(crls, block.Bytes)
		data = rest
	}
	if len(crls) == 0 {
		return nil, errors.New("server: CMP client CRL bundle is empty")
	}
	if starts != len(crls) {
		return nil, errors.New("server: CMP client CRL bundle is malformed")
	}
	return crls, nil
}
