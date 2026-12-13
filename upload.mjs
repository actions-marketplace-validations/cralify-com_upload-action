import { appendFile, open } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const limit = 10 * 1024 * 1024;

function httpsUrl(value, label) {
  const url = URL.parse(value);
  if (!url || url.protocol !== 'https:' || url.username || url.password)
    throw new Error(`${label} requires an HTTPS URL without credentials.`);
  return url;
}

async function readReport(path) {
  const file = await open(path, 'r').catch(() => null);
  if (!file) throw new Error('Cannot open report-path. Check the Trivy output path.');
  try {
    const stat = await file.stat();
    if (!stat.isFile() || !stat.size || stat.size > limit)
      throw new Error('Expected a non-empty report file up to 10 MiB.');
    const bytes = await file.readFile();
    if (bytes.length !== stat.size) throw new Error('Report changed while reading.');
    try {
      if (!JSON.parse(bytes)?.Metadata?.ImageID) throw new Error();
    } catch {
      throw new Error('Expected a native Trivy image JSON report with Metadata.ImageID.');
    }
    return bytes;
  } finally {
    await file.close();
  }
}

async function request(url, token, body) {
  const headers = { Authorization: `Bearer ${token}` };
  if (body) headers['Content-Type'] = 'application/json';
  const label = body ? 'Cralify upload' : 'GitHub OIDC request';
  const response = await fetch(url, {
    method: body ? 'POST' : 'GET',
    headers, body, redirect: 'manual',
    signal: AbortSignal.timeout(body ? 120000 : 15000),
  }).catch(() => null);
  if (!response) throw new Error(`${label} failed. Check connectivity and TLS.`);
  if (response.status >= 300 && response.status < 400)
    throw new Error(`${label} refused a redirect (HTTP ${response.status}).`);
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const code = body && typeof data?.code === 'string' && /^[A-Z_]{1,48}$/.test(data.code)
      ? ` ${data.code}` : '';
    const reason = body && typeof data?.message === 'string' && /^[ -~]{1,300}$/.test(data.message)
      && !/::|##\[/.test(data.message) ? `: ${data.message}` : '';
    const hint = body && response.status === 401
      ? ' Check Product ID, Organization ID and the authorized workflow and runner.' : '';
    throw new Error(`${label} failed: HTTP ${response.status}${code}${reason}${hint}`);
  }
  return { status: response.status, data };
}

export async function upload(env) {
  const origin = httpsUrl(env.CRALIFY_ORIGIN, 'origin');
  if (![origin.origin, `${origin.origin}/`].includes(env.CRALIFY_ORIGIN))
    throw new Error('Use the canonical HTTPS origin without a path, query or fragment.');
  const product = env.CRALIFY_PRODUCT_ID;
  const organization = env.CRALIFY_ORGANIZATION_ID;
  if (!uuid.test(product)) throw new Error('Expected a Product UUID in product-id.');
  if (!uuid.test(organization)) throw new Error('Set CRALIFY_ORGANIZATION_ID to the Organization UUID.');
  if (!env.ACTIONS_ID_TOKEN_REQUEST_TOKEN || !env.ACTIONS_ID_TOKEN_REQUEST_URL)
    throw new Error('Grant id-token: write to the upload job.');
  const identity = httpsUrl(env.ACTIONS_ID_TOKEN_REQUEST_URL, 'GitHub OIDC');
  identity.searchParams.set('audience', `urn:cralify:ingestion:${organization}:${product}`);
  const report = await readReport(env.CRALIFY_REPORT_PATH);
  const { data } = await request(identity, env.ACTIONS_ID_TOKEN_REQUEST_TOKEN);
  if (typeof data?.value !== 'string' || !data.value) throw new Error('GitHub returned no OIDC token.');
  const result = await request(new URL(`/api/ingestion/github/products/${product}/report`, origin), data.value, report);
  const { status, data: receipt } = result;
  if (![200, 201].includes(status) || !receipt?.id || !receipt.buildId || receipt.duplicate !== (status === 200))
    throw new Error('Cralify did not confirm the scan and build.');
  return status;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const status = await upload(process.env);
    await appendFile(process.env.GITHUB_OUTPUT, `status=${status}\n`);
    console.log(`Cralify confirmed the report: HTTP ${status}.`);
  } catch (error) {
    console.error(error.code ? 'Cannot read the report or write the action output.' : error.message);
    process.exitCode = 1;
  }
}
