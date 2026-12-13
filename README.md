# Cralify Trivy report upload

Send an existing Trivy container image report to [Cralify](https://cralify.com).
The action uploads the original JSON bytes. It does not run Trivy or attach an SBOM.
For a workflow that builds, scans and sends a package inventory, use the
[Cralify setup guide](https://docs.cralify.com/en/automation/).

## Set up the workflow

1. In Product settings, authorize the primary repository, branch, workflow path
   and runner for build scans. Use a push or manual dispatch on that branch.
2. Copy the Organization and Product UUIDs from the downloaded workflow's
   `urn:cralify:ingestion:ORGANIZATION_ID:PRODUCT_ID` audience into GitHub Actions
   variables `CRALIFY_ORGANIZATION_ID` and `CRALIFY_PRODUCT_ID`. Neither is a secret.
3. Give the job `id-token: write` and retain the other permissions your build needs.
   Use Bash and Node.js 22.1 or later. Run `trivy image --format json --output trivy.json IMAGE`
   before the upload in the same job. Replace `COMMIT_SHA` with the full commit
   of the release you trust.

```yaml
permissions:
  contents: read
  id-token: write
steps:
  # Put your existing build and Trivy image scan here.
  - uses: cralify-com/upload-action@COMMIT_SHA
    env:
      CRALIFY_ORGANIZATION_ID: ${{ vars.CRALIFY_ORGANIZATION_ID }}
    with:
      origin: https://app.cralify.com
      product-id: ${{ vars.CRALIFY_PRODUCT_ID }}
      report-path: trivy.json
```

`origin` defaults to `https://app.cralify.com`. Only use a trusted HTTPS origin:
it receives both the report and the short-lived GitHub identity token. Keep the
origin, report path and workflow under trusted control. Redirects fail.

`report-path` names a native Trivy image JSON file up to 10 MiB. The `status`
output is `201` for a new scan or `200` for an identical retry. Changing the
report within one run attempt can cause a conflict. For a `401`, check the IDs,
branch, workflow path and runner against the enabled Product settings.

## Test

Run `node --test upload.test.mjs` with OpenSSL on PATH or set `OPENSSL` to
its executable path. The test uses a disposable loopback HTTPS server.
