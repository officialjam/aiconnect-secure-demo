// Time-based one-time codes (RFC 6238, SHA-1, 6 digits, 30 second steps), the codes an authenticator app shows.
// Only node:crypto is used. A code is accepted for the current step and one step either side, to allow for clock
// drift, and each step can be used once per secret so a code seen over a shoulder cannot be replayed.

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEP_SECONDS = 30;

export function newSecret() {
  return base32Encode(randomBytes(20));
}

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  const clean = text.replace(/=+$/, '').toUpperCase();
  let bits = 0;
  let value = 0;
  const out = [];
  for (const char of clean) {
    const index = ALPHABET.indexOf(char);
    if (index < 0) throw new Error('The secret is not base32');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function codeAt(secret, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 15;
  const binary = hmac.readUInt32BE(offset) & 0x7fffffff;
  return String(binary % 1_000_000).padStart(6, '0');
}

export function otpauthUri(secret, account, issuer) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&digits=6&period=30`;
}

/** A checker that remembers the steps already used, so each code works once. */
export function totpChecker(secret, { now = () => Date.now() } = {}) {
  let lastUsedStep = -1;
  return function check(code) {
    if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return false;
    const current = Math.floor(now() / 1000 / STEP_SECONDS);
    for (const step of [current - 1, current, current + 1]) {
      if (step <= lastUsedStep) continue;
      const expected = Buffer.from(codeAt(secret, step));
      if (timingSafeEqual(expected, Buffer.from(code))) {
        lastUsedStep = step;
        return true;
      }
    }
    return false;
  };
}
