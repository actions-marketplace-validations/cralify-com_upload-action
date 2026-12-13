# ![](assets/cralify-mark.svg) Cralify Trivy report upload

Send an existing Trivy container image report to [Cralify](https://cralify.com)
from GitHub Actions. GitHub issues a short-lived OIDC token for the upload, so
you don't need to store an upload key.

[GitHub Marketplace](https://github.com/marketplace/actions/cralify-trivy-report-upload) · [Setup guide](https://docs.cralify.com/en/automation/) · [Releases](https://github.com/cralify-com/upload-action/releases)

## Set up the workflow

1. In Product settings, authorize the primary repository, branch, workflow path
   and runner for build scans. Use a push or manual dispatch on that branch.
2. Copy the Organization and Product UUIDs from the downloaded workflow's
   `urn:cralify:ingestion:ORGANIZATION_ID:PRODUCT_ID` audience into GitHub Actions
   variables `CRALIFY_ORGANIZATION_ID` and `CRALIFY_PRODUCT_ID`. Neither is a secret.
3. Give the job `id-token: write` and retain the other permissions your build needs.
   The runner needs Bash and Node.js 22.1 or later.

## Upload the report

Add the upload step to the same job that runs `trivy image`. Set `report-path`
to the JSON file your scan produces. The action sends the original bytes, up
to 10 MiB. It does not run Trivy or attach an SBOM. For daily checks, use
the [workflow with a package inventory](https://docs.cralify.com/en/automation/).

```yaml
permissions:
  contents: read
  id-token: write
steps:
  # Put your existing build and Trivy image scan here.
  - uses: cralify-com/upload-action@8d04cd8ed26b3f0f3f594572fa097d541dff259f # v1.0.0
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

## Check the result

The `status` output is `201` for a new scan or `200` for an identical retry.
For a `401`, check both IDs, the branch, workflow path and runner against the
enabled Product settings. A `409` can mean that the report changed within the
same run attempt. Retry with the original file.

## Test

Run `node --test upload.test.mjs` with OpenSSL on PATH or set `OPENSSL` to
its executable path. The test uses a disposable loopback HTTPS server.
