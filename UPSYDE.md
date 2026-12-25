# Upsyde's fork of Vaultwarden

Runs at vault.upsyde.org. Infrastructure: upsyde/infrastructure `terraform/24-vaultwarden` and
`docs/vaultwarden.md`; deployment: upsyde/deploy `services/vaultwarden`.

- **`upsyde`** (default branch): an upstream release tag plus Upsyde's commits. A push builds the
  image (`.github/workflows/upsyde-image.yml`, PostgreSQL + S3) into ECR as `sha-<commit>`.
- **`main`**: a plain mirror of dani-garcia/vaultwarden; never commit here.

Updating to a new release: merge the upstream tag into `upsyde`
(`git fetch https://github.com/dani-garcia/vaultwarden refs/tags/<v>:refs/tags/<v> && git merge <v>`),
keep the upstream workflows deleted, bump `VW_VERSION` in the workflow, push, then set the new tag
in upsyde/deploy.
