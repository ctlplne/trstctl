# trstctl IaC and GitOps examples

This folder contains copyable integration examples for teams that manage trstctl
resources from infrastructure pipelines:

- `gitops/base/` is a Kustomize bundle that runs Terraform with the
  `terraform-provider-trstctl` provider to create an owner and a profile, and
  store an application secret.
- `gitops/argocd/application.yaml` points ArgoCD at that base.
- `gitops/flux/kustomization.yaml` points Flux at the same base.
- `pulumi/trstctl-resources/` is a Pulumi TypeScript dynamic-provider example
  that provisions the same owner, profile and secret through the served REST API.
  Set the secret's value with `pulumi config set --secret secretValue ...`. Run
  `npm test` there to check its requests against the API contract; it needs no
  Pulumi account.
- `gitlab/trstctl-iac.gitlab-ci.yml` is a GitLab CI template for plan/apply.

The Pulumi workspace is private and is not published as an npm package. Its
source and lockfile are copyable; run `npm ci` to install the locked dependencies
in your own build environment. Current trstctl images and program packages do not
bundle that workspace's `node_modules`. [Reviewed dependency notices](pulumi/trstctl-resources/THIRD_PARTY_NOTICES.md)
explain the MIT metadata pointer and the SPDX data attribution. If you redistribute
an installed dependency tree, retain all of its upstream notices.

All examples expect `TRSTCTL_ENDPOINT` and `TRSTCTL_TOKEN` from your CI or
cluster Secret. Mutations use idempotency keys so retries do not create
duplicate resources.

Before you copy the GitOps examples: the ArgoCD and Flux manifests carry placeholder
`<your-org>/<your-repo>` and `<reviewed-commit-sha>` values. Point them at your own fork
or mirror and pin a reviewed commit, because both prune and self-heal whatever that
revision contains, and the Job hands your trstctl token to the Terraform provider. Pin
the provider to an exact version and commit its `.terraform.lock.hcl` hashes (from
`terraform providers lock`, against the registry or your provider mirror): the Job reads
them from the ConfigMap key `terraform.lock.hcl`, the GitLab template from the working
directory, and both stop before `init` when the file is missing and run
`terraform init -lockfile=readonly`, so a provider build you did not review is refused. Give ArgoCD a dedicated restricted AppProject (`gitops/argocd/appproject.yaml` is one; put your fork URL in it). The apply Job runs as non-root with a read-only root filesystem.
