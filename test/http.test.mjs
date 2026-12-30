import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readSession, sameOrigin, VerifyLimiter } from '../lib/http.mjs';

const req = (headers) => ({ headers: { host: 'demo.test', ...headers } });

test('only same-origin browser requests pass', () => {
  assert.equal(sameOrigin(req({ 'sec-fetch-site': 'same-origin' })), true);
  assert.equal(sameOrigin(req({ 'sec-fetch-site': 'cross-site' })), false);
  assert.equal(sameOrigin(req({ 'sec-fetch-site': 'same-site' })), false);
  assert.equal(sameOrigin(req({ origin: 'http://demo.test' })), true);
  assert.equal(sameOrigin(req({ origin: 'https://evil.test' })), false);
  assert.equal(sameOrigin(req({ origin: 'http://demo.test', 'x-forwarded-proto': 'https' })), false);
});

test('a new session cookie is HttpOnly and SameSite=Strict, and Secure behind https', () => {
  const fresh = readSession(req({}));
  assert.equal(fresh.fresh, true);
  assert.match(fresh.cookie, /HttpOnly; SameSite=Strict/);
  assert.doesNotMatch(fresh.cookie, /Secure/);
  assert.match(readSession(req({ 'x-forwarded-proto': 'https' })).cookie, /; Secure$/);
  const again = readSession(req({ cookie: `other=1; cog_sid=${fresh.id}` }));
  assert.deepEqual(again, { id: fresh.id, fresh: false });
  assert.equal(readSession(req({ cookie: 'cog_sid=<script>' })).fresh, true);
});

test('the verify limiter allows a few attempts per window', () => {
  let now = 0;
  const limiter = new VerifyLimiter({ attempts: 2, windowMs: 1000, now: () => now });
  assert.equal(limiter.take('a'), true);
  assert.equal(limiter.take('a'), true);
  assert.equal(limiter.take('a'), false);
  assert.equal(limiter.take('b'), true);
  now = 1500;
  assert.equal(limiter.take('a'), true);
});
