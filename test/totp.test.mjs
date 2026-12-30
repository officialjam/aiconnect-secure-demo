import { test } from 'node:test';
import assert from 'node:assert/strict';
import { base32Decode, base32Encode, codeAt, totpChecker } from '../lib/totp.mjs';

// RFC 6238 appendix B, SHA-1 secret "12345678901234567890". The 8-digit code at T=59 is 94287082.
const RFC_SECRET = base32Encode(Buffer.from('12345678901234567890'));

test('base32 round trips', () => {
  assert.equal(RFC_SECRET, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.equal(base32Decode(RFC_SECRET).toString(), '12345678901234567890');
});

test('codes match the RFC 6238 test vectors', () => {
  assert.equal(codeAt(RFC_SECRET, 1), '287082');
  assert.equal(codeAt(RFC_SECRET, Math.floor(1111111109 / 30)), '081804');
  assert.equal(codeAt(RFC_SECRET, Math.floor(1234567890 / 30)), '005924');
});

test('a code works once, within one step either side, and nothing else passes', () => {
  const now = 1_800_000_000_000;
  const step = Math.floor(now / 30_000);
  const check = totpChecker(RFC_SECRET, { now: () => now });
  assert.equal(check('12345'), false);
  assert.equal(check(undefined), false);
  assert.equal(check(codeAt(RFC_SECRET, step + 2)), false);
  assert.equal(check(codeAt(RFC_SECRET, step)), true);
  assert.equal(check(codeAt(RFC_SECRET, step)), false, 'replay refused');
  assert.equal(check(codeAt(RFC_SECRET, step - 1)), false, 'an older step after a newer one is refused');
});
