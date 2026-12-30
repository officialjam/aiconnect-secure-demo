// End to end over HTTP: the server as a browser page and a script would reach it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { APPROVAL_TOKEN_META } from '@tensorpass/aiconnect/approval-token';
import { base32Encode, codeAt } from '../lib/totp.mjs';

const PORT = 7400 + Math.floor(Math.random() * 500);
const BASE = `http://localhost:${PORT}`;
const SECRET = base32Encode(Buffer.from('a test secret 20 b!'));
let server;
let cookie;

before(async () => {
  server = spawn(process.execPath, ['server.mjs'], {
    env: { ...process.env, PORT: String(PORT), TOTP_SECRET: SECRET }, stdio: ['ignore', 'pipe', 'inherit'],
  });
  await new Promise((resolve) => server.stdout.on('data', (d) => String(d).includes('CloudOps Guard on') && resolve()));
  const page = await fetch(BASE);
  cookie = page.headers.get('set-cookie').split(';')[0];
});
after(() => server.kill());

const mcp = (body, headers = {}) => fetch(`${BASE}/api/mcp`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream',
    'sec-fetch-site': 'same-origin', cookie, ...headers },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, ...body }),
});
const resultOf = async (response) => {
  const text = await response.text();
  const data = text.split('\n').find((line) => line.startsWith('data:'));
  return JSON.parse(data ? data.slice(5) : text).result;
};
const callTool = (name, args, meta) => mcp({ method: 'tools/call', params: { name, arguments: args, ...(meta ? { _meta: meta } : {}) } });

test('the page is served with a strict CSP and a session cookie', async () => {
  const page = await fetch(BASE);
  assert.match(page.headers.get('content-security-policy'), /script-src 'self'; /);
  assert.match(page.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
  assert.equal((await fetch(`${BASE}/../server.mjs`)).status, 404);
  assert.equal((await fetch(`${BASE}/package.json`)).status, 404);
});

test('the API refuses cross-site requests and requests without a session', async () => {
  assert.equal((await mcp({ method: 'tools/list' }, { 'sec-fetch-site': 'cross-site' })).status, 403);
  assert.equal((await mcp({ method: 'tools/list' }, { cookie: '' })).status, 401);
});

test('tools are listed with read-only labels on the reads', async () => {
  const { tools } = await resultOf(await mcp({ method: 'tools/list' }));
  const readOnly = tools.filter((t) => t.annotations?.readOnlyHint).map((t) => t.name);
  assert.deepEqual(readOnly, ['list_instances', 'get_security_findings']);
});

test('a script that skips the page still cannot rotate a key or delete a bucket', async () => {
  const rotate = await resultOf(await callTool('rotate_access_key', { user: 'ci-deployer' }));
  assert.equal(rotate.isError, true);
  assert.match(rotate.content[0].text, /second factor/);
  const del = await resultOf(await callTool('delete_bucket', { bucket: 'prod-backups' }));
  assert.equal(del.isError, true);
  const verifyDelete = await fetch(`${BASE}/api/verify`, { method: 'POST', headers: { cookie, 'sec-fetch-site': 'same-origin' },
    body: JSON.stringify({ call: { name: 'delete_bucket', arguments: { bucket: 'prod-backups' } }, code: '000000' }) });
  assert.equal(verifyDelete.status, 403);
});

test('the second factor gives a one-time token that runs exactly that rotation', async () => {
  const call = { name: 'rotate_access_key', arguments: { user: 'backup-agent' } };
  const verify = (code) => fetch(`${BASE}/api/verify`, { method: 'POST',
    headers: { cookie, 'sec-fetch-site': 'same-origin', 'content-type': 'application/json' },
    body: JSON.stringify({ call, code }) });
  assert.equal((await verify('000000')).status, 403);
  const code = codeAt(SECRET, Math.floor(Date.now() / 30_000));
  const ok = await verify(code);
  assert.equal(ok.status, 200);
  const { token } = await ok.json();
  assert.equal((await verify(code)).status, 403, 'the same code cannot be used twice');

  const other = await resultOf(await callTool('rotate_access_key', { user: 'ci-deployer' }, { [APPROVAL_TOKEN_META]: token }));
  assert.equal(other.isError, true, 'a token for backup-agent does not rotate ci-deployer');
  const done = await resultOf(await callTool('rotate_access_key', call.arguments, { [APPROVAL_TOKEN_META]: token }));
  assert.match(done.content[0].text, /rotated/);
  const again = await resultOf(await callTool('rotate_access_key', call.arguments, { [APPROVAL_TOKEN_META]: token }));
  assert.match(again.content[0].text, /replayed/);
});

test('guessing codes is limited', async () => {
  const page = await fetch(BASE);
  const fresh = page.headers.get('set-cookie').split(';')[0];
  const statuses = [];
  for (let i = 0; i < 7; i += 1) {
    const r = await fetch(`${BASE}/api/verify`, { method: 'POST', headers: { cookie: fresh, 'sec-fetch-site': 'same-origin' },
      body: JSON.stringify({ call: { name: 'rotate_access_key', arguments: { user: 'ci-deployer' } }, code: String(100000 + i) }) });
    statuses.push(r.status);
  }
  assert.deepEqual(statuses, [403, 403, 403, 403, 403, 429, 429]);
});
