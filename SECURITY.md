# Security policy

## Supported versions

Security fixes go into the latest release. Upgrade to it before reporting.

## Reporting a vulnerability

Do not open a public issue. Use the repository's private vulnerability reporting (Security → Report a vulnerability) and include the version, configuration (without secrets) and steps to reproduce.

dex-idp-manager handles Dex client secrets and credentials for Vault and AWS, and drives Dex's administrative API. Reports about secrets leaking into logs, errors or metrics, about TLS handling, and about Dex clients being changed or deleted unexpectedly are especially welcome.

## Verifying releases

Every release is built by GitHub Actions from `main` after a pull request bumps the version; no release starts from a hand-pushed tag or a manual run. Which changes reach `main` is governed by the repository's branch rules (see README "Releasing").

**Binaries** carry GitHub build provenance attestations (Sigstore-signed, SLSA provenance):

```bash
gh attestation verify dex-idp-manager_<version>_linux_amd64.tar.gz \
  --repo ifurs/dex-idp-manager \
  --cert-identity https://github.com/ifurs/dex-idp-manager/.github/workflows/release.yml@refs/heads/main \
  --source-ref refs/heads/main --deny-self-hosted-runners
sha256sum --check --ignore-missing SHA256SUMS
```

Pin the identity to `@refs/heads/main` as above: `--signer-workflow` alone accepts the workflow from any branch, so an attestation made by a modified `release.yml` on another branch would also pass. Needs gh 2.49 or newer.

**Docker images** are signed with cosign (keyless) and ship SBOM and provenance attestations:

```bash
cosign verify ifurs/dex-idp-manager:<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/ifurs/dex-idp-manager/.github/workflows/docker-publish.yml@refs/heads/main'
```

The signature identity names the workflow, not the source commit. To check that an image was built from the tagged commit, compare its `org.opencontainers.image.revision` label (also the `commit` signature annotation and in the provenance attestation) with `git rev-parse <version>^{commit}`.
