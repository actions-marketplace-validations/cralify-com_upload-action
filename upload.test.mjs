import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

test('upload script against local GitHub and Cralify endpoints', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'upload-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const cert = join(dir, 'cert.pem');
  const key = join(dir, 'key.pem');
  execFileSync(process.env.OPENSSL || 'openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', key, '-out', cert,
  ], { stdio: 'ignore' });
  const product = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const org = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const report = '{ "Metadata": { "ImageID": "fixture" } }\n';
  const path = join(dir, 'image report.json');
  await writeFile(path, report);
  let status = 201;
  let reply;
  const calls = [];
  const server = createServer({ cert: await readFile(cert), key: await readFile(key) }, async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    calls.push([req.method, req.url, req.headers.authorization, body]);
    if (req.url.startsWith('/identity?')) return res.end(JSON.stringify({ value: 'dummy-identity' }));
    res.writeHead(status, { Location: '/unexpected' });
    res.end(JSON.stringify(reply ?? { id: 'scan', buildId: 'build', duplicate: status === 200 }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const origin = `https://127.0.0.1:${server.address().port}`;
  const output = join(dir, 'output');
  const run = overrides => promisify(execFile)(process.execPath, [fileURLToPath(new URL('./upload.mjs', import.meta.url))], {
    env: {
      PATH: process.env.PATH, NODE_EXTRA_CA_CERTS: cert, GITHUB_OUTPUT: output,
      CRALIFY_PRODUCT_ID: product, CRALIFY_ORGANIZATION_ID: org,
      CRALIFY_ORIGIN: origin, CRALIFY_REPORT_PATH: path,
      ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/identity?job=42`,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'dummy-request', ...overrides,
    },
  });
  await assert.rejects(run({ ACTIONS_ID_TOKEN_REQUEST_TOKEN: '' }), /id-token: write/);
  await assert.rejects(run({ CRALIFY_ORIGIN: 'http://example.org' }), /HTTPS/);
  await assert.rejects(run({ CRALIFY_PRODUCT_ID: '../wrong' }), /Product UUID/);
  assert.equal(calls.length, 0);
  await run();
  assert.deepEqual(calls, [
    ['GET', `/identity?job=42&audience=urn%3Acralify%3Aingestion%3A${org}%3A${product}`, 'Bearer dummy-request', ''],
    ['POST', `/api/ingestion/github/products/${product}/report`, 'Bearer dummy-identity', report],
  ]);
  status = 200;
  await run();
  status = 401;
  reply = { code: 'UNAUTHENTICATED' };
  await assert.rejects(run({ CRALIFY_PRODUCT_ID: org }), /401 UNAUTHENTICATED.*Product ID/);
  status = 403;
  reply = { code: 'ORGANIZATION_SUSPENDED', message: 'Nothing was stored.' };
  await assert.rejects(run(), /403 ORGANIZATION_SUSPENDED: Nothing was stored/);
  reply = { message: '::warning::unsafe' };
  await assert.rejects(run(), error => !/unsafe|dummy-/.test(error.stderr) && /403/.test(error.stderr));
  status = 307;
  await assert.rejects(run(), /redirect/);
  assert.ok(!calls.some(([, url]) => url === '/unexpected'));
  status = 200;
  reply = {};
  await assert.rejects(run(), /did not confirm/);
  assert.equal(await readFile(output, 'utf8'), 'status=201\nstatus=200\n');
});
