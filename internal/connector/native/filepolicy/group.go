// SPDX-License-Identifier: BUSL-1.1

// Package filepolicy defines service access shared by the host and control
// plane profile readers. A target can never grant itself file permissions.
package filepolicy

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"runtime"
	"strings"
)

// ReadGroup gives the service read access to one exact staged file.
type ReadGroup struct {
	Connector string `json:"connector"`
	Path      string `json:"path"`
	GID       int    `json:"gid"`
}

// Validate checks the declaration without accessing the host filesystem.
// The executor rechecks the path against actual resolved roots at use.
func Validate(groups []ReadGroup, roots []string) error {
	if len(groups) == 0 {
		return nil
	}
	if runtime.GOOS != "linux" {
		return errors.New("service_read_groups requires a Linux executor")
	}
	seen := make(map[string]bool)
	for i, g := range groups {
		switch g.Connector {
		case "haproxy", "nginx", "apache", "files":
		default:
			return fmt.Errorf("service_read_groups[%d] requires connector haproxy, nginx, apache or files", i)
		}
		if g.GID < 1 || g.GID > math.MaxInt32 {
			return fmt.Errorf("service_read_groups[%d] needs a non-root numeric gid between 1 and 2147483647", i)
		}
		p := g.Path
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.TrimSpace(p) != p || strings.ContainsAny(p, "\r\n\x00") || strings.HasPrefix(filepath.Base(p), ".trstctl-") {
			return fmt.Errorf("service_read_groups[%d] needs an exact absolute destination file path", i)
		}
		if seen[p] {
			return fmt.Errorf("service_read_groups[%d] repeats a destination path", i)
		}
		seen[p] = true
		allowed := false
		for _, root := range roots {
			rel, err := filepath.Rel(root, p)
			if err == nil && rel != "." && filepath.IsLocal(rel) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("service_read_groups[%d] must name a file under allowed_roots", i)
		}
	}
	return nil
}
