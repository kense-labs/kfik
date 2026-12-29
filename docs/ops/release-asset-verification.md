# Release asset verification

Kfik Linux release archives and their checksum manifests are published with keyless cosign bundles. The release workflow signs every `tar.gz`, every per-archive `sha256` file and the aggregate `SHA256SUMS` file using the GitHub Actions OIDC identity for the exact release tag. It verifies each signature before the GitHub Release is created or updated.

The published bundle uses the `.sigstore.json` suffix. Operators can verify an archive and its bundle with cosign v3.1.7.

```sh
identity="https://github.com/kense-labs/kfik/.github/workflows/release.yml@refs/tags/v1.5.2"
cosign verify-blob \
  --bundle kfik-1.5.2-linux-x86_64-musl.tar.gz.sigstore.json \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  kfik-1.5.2-linux-x86_64-musl.tar.gz
```

After verifying the signed `SHA256SUMS`, run `sha256sum --check --strict SHA256SUMS` against the downloaded archives. The signature bundles and the workflow identity are also uploaded as a release artifact for independent review.

This evidence strengthens release integrity and does not close the long-soak, independent-security-review or production-adoption gates. `release.json` therefore remains `production-candidate`.
