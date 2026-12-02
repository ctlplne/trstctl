// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestReleaseImagesRequireTagAndKeylessSignature(t *testing.T) {
	raw, err := os.ReadFile("../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			If          string            `yaml:"if"`
			Needs       []string          `yaml:"needs"`
			Permissions map[string]string `yaml:"permissions"`
			Steps       []struct {
				ID   string         `yaml:"id"`
				Uses string         `yaml:"uses"`
				Run  string         `yaml:"run"`
				With map[string]any `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &workflow); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ job, image, buildID string }{
		{"hsm-signer-image", "${GHCR_IMAGE}-signer-hsm", "hsm_build"},
		{"agent-pkcs11-image", "${GHCR_IMAGE}-agent-pkcs11", "agent_build"},
	} {
		t.Run(tc.job, func(t *testing.T) {
			job, ok := workflow.Jobs[tc.job]
			if !ok {
				t.Fatal("release image job is missing")
			}
			if job.If != "${{ github.ref_type == 'tag' }}" {
				t.Fatalf("release image job must require a tag, got %q", job.If)
			}
			if strings.Join(job.Needs, ",") != "test,required-checks,release-evidence" {
				t.Fatalf("release image job is missing release gates: %v", job.Needs)
			}
			if job.Permissions["id-token"] != "write" || job.Permissions["packages"] != "write" {
				t.Fatalf("release image job lacks signing or publishing permissions: %v", job.Permissions)
			}
			var build, install, sign bool
			for _, step := range job.Steps {
				if step.ID == tc.buildID && strings.HasPrefix(step.Uses, "docker/build-push-action@") &&
					step.With["push"] == true && step.With["provenance"] == true {
					build = true
				}
				if strings.HasPrefix(step.Uses, "sigstore/cosign-installer@") {
					install = true
				}
				if strings.Contains(step.Run, "cosign sign --yes \""+tc.image+"@${digest}\"") &&
					strings.Contains(step.Run, "digest=\"${{ steps."+tc.buildID+".outputs.digest }}\"") {
					sign = true
				}
			}
			if !build || !install || !sign {
				t.Fatalf("release image build/sign chain is incomplete: build=%t installer=%t sign=%t", build, install, sign)
			}
		})
	}
}
