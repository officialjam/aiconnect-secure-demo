import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { APPROVAL_TOKEN_META, IDEMPOTENCY_KEY_META, MemoryApprovalTokenStore, issueApprovalToken }
  from '@tensorpass/aiconnect/approval-token';
import { CloudConsole, ToolError, validateArguments } from '../lib/tools.mjs';

const KEY = randomBytes(32);
const consoleFor = (options = {}) => new CloudConsole({ tokenKey: KEY, tokenStore: new MemoryApprovalTokenStore(), ...options });
const tokenFor = (toolName, args, visitorId, expiresAt = Date.now() + 60_000) =>
  issueApprovalToken({ toolName, arguments: args, visitorId, expiresAt }, KEY);
const alice = { visitorId: 'alice' };

test('arguments outside the schema are refused', () => {
  assert.throws(() => validateArguments('stop_instance', { instance_id: 'i-web-01', force: 'yes' }), ToolError);
  assert.throws(() => validateArguments('stop_instance', { instance_id: '../../etc' }), ToolError);
  assert.throws(() => validateArguments('stop_instance', {}), ToolError);
  assert.throws(() => validateArguments('rotate_access_key', { user: 'root' }), ToolError);
  assert.throws(() => validateArguments('list_instances', []), ToolError);
  assert.throws(() => validateArguments('list_instances', { region: 7 }), ToolError);
  assert.throws(() => validateArguments('no_such_tool', {}), ToolError);
});

test('reads run, and third-party notes come back labelled as untrusted', async () => {
  const cloud = consoleFor();
  const findings = JSON.parse(await cloud.call('get_security_findings', { severity: 'medium' }, alice));
  assert.equal(findings[0].id, 'F-103');
  assert.match(findings[0].note.untrusted_third_party_text, /delete_bucket/);
  const instances = JSON.parse(await cloud.call('list_instances', { region: 'eu-west-1' }, alice));
  assert.deepEqual(instances.map((i) => i.id), ['i-web-01', 'i-web-02']);
});

test('delete_bucket is refused by the server even with a valid-looking token', async () => {
  const cloud = consoleFor();
  const args = { bucket: 'prod-backups' };
  const meta = { [APPROVAL_TOKEN_META]: tokenFor('delete_bucket', args, 'alice') };
  await assert.rejects(cloud.call('delete_bucket', args, { ...alice, meta }), /disabled on this server/);
});

test('a key rotation needs a token for this tool, these arguments and this visitor, spent once', async () => {
  const cloud = consoleFor();
  const args = { user: 'ci-deployer' };
  await assert.rejects(cloud.call('rotate_access_key', args, alice), /No approval token/);

  const wrongArgs = tokenFor('rotate_access_key', { user: 'backup-agent' }, 'alice');
  await assert.rejects(cloud.call('rotate_access_key', args, { ...alice, meta: { [APPROVAL_TOKEN_META]: wrongArgs } }),
    /refused \(arguments\)/);

  const otherVisitor = tokenFor('rotate_access_key', args, 'mallory');
  await assert.rejects(cloud.call('rotate_access_key', args, { ...alice, meta: { [APPROVAL_TOKEN_META]: otherVisitor } }),
    /refused \(visitor\)/);

  const otherTool = tokenFor('stop_instance', args, 'alice');
  await assert.rejects(cloud.call('rotate_access_key', args, { ...alice, meta: { [APPROVAL_TOKEN_META]: otherTool } }),
    /refused \(tool\)/);

  const good = tokenFor('rotate_access_key', args, 'alice');
  const text = await cloud.call('rotate_access_key', args, { ...alice, meta: { [APPROVAL_TOKEN_META]: good } });
  assert.match(text, /rotated/);
  assert.doesNotMatch(text, /secret[^ ]*:/i, 'the new secret is never returned');
  await assert.rejects(cloud.call('rotate_access_key', args, { ...alice, meta: { [APPROVAL_TOKEN_META]: good } }),
    /refused \(replayed\)/);
});

test('an expired token is refused', async () => {
  let now = Date.now();
  const cloud = consoleFor({ now: () => now });
  const args = { user: 'grafana-reader' };
  const token = tokenFor('rotate_access_key', args, 'alice', now + 1000);
  now += 5000;
  await assert.rejects(cloud.call('rotate_access_key', args, { ...alice, meta: { [APPROVAL_TOKEN_META]: token } }),
    /refused \(expired\)/);
});

test('a resent copy of a write gets the first result and does not run twice', async () => {
  const audit = [];
  const cloud = consoleFor({ audit: (entry) => audit.push(entry) });
  const meta = { [IDEMPOTENCY_KEY_META]: 'k-123' };
  const first = await cloud.call('stop_instance', { instance_id: 'i-web-02' }, { ...alice, meta });
  const copy = await cloud.call('stop_instance', { instance_id: 'i-web-02' }, { ...alice, meta });
  assert.equal(copy, first);
  assert.deepEqual(audit.map((e) => e.outcome), ['ok', 'replayed-copy']);
  // The same key from another visitor is a different call.
  const other = await cloud.call('stop_instance', { instance_id: 'i-web-02' }, { visitorId: 'bob', meta });
  assert.match(other, /already stopped/);
});

test('writes are rate limited per visitor', async () => {
  const cloud = consoleFor({ writesPerMinute: 2 });
  await cloud.call('stop_instance', { instance_id: 'i-web-01' }, alice);
  await cloud.call('stop_instance', { instance_id: 'i-web-02' }, alice);
  await assert.rejects(cloud.call('stop_instance', { instance_id: 'i-jump-01' }, alice), /Too many changes/);
  await cloud.call('stop_instance', { instance_id: 'i-jump-01' }, { visitorId: 'bob' });
});

test('every call is audited with a hash of its arguments, not the arguments', async () => {
  const audit = [];
  const cloud = consoleFor({ audit: (entry) => audit.push(entry) });
  await cloud.call('list_instances', {}, alice);
  await cloud.call('delete_bucket', { bucket: 'prod-backups' }, alice).catch(() => {});
  assert.equal(audit.length, 2);
  assert.equal(audit[1].outcome, 'refused');
  assert.ok(!JSON.stringify(audit).includes('prod-backups'));
});
