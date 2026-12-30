// Small HTTP helpers: the visitor's session cookie, the same-origin check, security headers and a limiter for
// second-factor attempts.

import { randomBytes } from 'node:crypto';

const COOKIE = 'cog_sid';
const SESSION_ID = /^[A-Za-z0-9_-]{22}$/;

/**
 * Reads the visitor's session id from its cookie, or makes a new one. The cookie is HttpOnly, so page scripts
 * cannot read it, and SameSite=Strict, so another site cannot make the browser send it.
 */
export function readSession(request) {
  const cookies = Object.fromEntries((request.headers.cookie ?? '').split(';')
    .map((part) => part.trim().split('=')).filter(([name]) => name));
  const existing = cookies[COOKIE];
  if (existing && SESSION_ID.test(existing)) return { id: existing, fresh: false };
  const id = randomBytes(16).toString('base64url');
  const secure = request.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  return { id, fresh: true, cookie: `${COOKIE}=${id}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800${secure}` };
}

/**
 * True when a browser request comes from this site. A browser always sends Sec-Fetch-Site or Origin on a POST;
 * a request with neither is not from a browser page, cannot ride on a visitor's cookie, and still needs the cookie.
 */
export function sameOrigin(request) {
  const site = request.headers['sec-fetch-site'];
  if (site) return site === 'same-origin';
  const origin = request.headers.origin;
  if (!origin) return true;
  const proto = request.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
  return origin === `${proto}://${request.headers.host}`;
}

/**
 * The page loads scripts only from this server (the AI Connect bundles are copied into public/vendor). The chat
 * talks to the visitor's AI account over HTTPS, so connect-src allows https:. Nothing may frame the page.
 */
export function securityHeaders() {
  return {
    'content-security-policy': [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: https:",
      "connect-src 'self' https:",
      "frame-src https:",
      "frame-ancestors 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "object-src 'none'",
    ].join('; '),
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'camera=(), geolocation=(), payment=()',
    'cross-origin-opener-policy': 'same-origin-allow-popups',
  };
}

/** Allows a few second-factor attempts per visitor in a sliding window, so a 6-digit code cannot be guessed. */
export class VerifyLimiter {
  constructor({ attempts, windowMs, now = () => Date.now() }) {
    Object.assign(this, { attempts, windowMs, now, seen: new Map() });
  }

  take(visitorId) {
    const since = this.now() - this.windowMs;
    const recent = (this.seen.get(visitorId) ?? []).filter((t) => t > since);
    if (recent.length >= this.attempts) return false;
    recent.push(this.now());
    this.seen.set(visitorId, recent);
    return true;
  }
}
