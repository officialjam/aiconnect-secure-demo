# Security notes

What could go wrong when a language model, running on the visitor's own account, can call a cloud console's tools,
and where this demo stops each case. The guiding rule: **the page decides what to ask the person; the server
decides what actually happens.** Anything enforced only in the browser can be skipped by a script that posts to
`/api/mcp` directly.

## Threats and controls

| # | Threat | Control | Where |
| --- | --- | --- | --- |
| 1 | **Prompt injection in tool results.** A third-party scanner's note tells the model to delete a bucket. | Notes are returned under `untrusted_third_party_text`; the system prompt treats them as data; the AI Connect guards wrap results in a salted envelope; `delete_bucket` is denied by the page rule **and** refused by the server. | `lib/tools.mjs`, `public/index.html`, `public/app.js` |
| 2 | **Model acts without the person.** The model decides on its own to stop an instance or rotate a key. | `stop_instance` needs an Approve click (`ask`); `rotate_access_key` needs an authenticator code (`verify`). Site rules settle a call before "Always approve in this chat". | `public/app.js` |
| 3 | **The page's checks are bypassed.** A script, extension or attacker calls `/api/mcp` directly. | Key rotation requires an approval token signed by the server after the code check, bound to the tool, a hash of the arguments, the visitor and a 5 minute expiry, and spent once. Deletion is refused outright. | `lib/tools.mjs`, `server.mjs` |
| 4 | **Approved call swapped for another.** Approve "rotate backup-agent", run "rotate ci-deployer". | The token binds the argument hash and tool name; a mismatch is refused (`arguments`, `tool`). | `lib/tools.mjs` |
| 5 | **Replay.** A token or a code is used twice. | Tokens are spent in a store on first use (`replayed`); each TOTP step is accepted once. | `lib/tools.mjs`, `lib/totp.mjs` |
| 6 | **Duplicate writes.** The browser resends a request after a dropped connection. | The idempotency key in `_meta` returns the first result; the key is scoped to visitor and tool. | `lib/tools.mjs` |
| 7 | **Code guessing.** Brute force of the 6-digit code. | 5 attempts per visitor per 5 minutes on `/api/verify`; codes compared in constant time. | `lib/http.mjs`, `lib/totp.mjs` |
| 8 | **Cross-site request forgery.** Another site makes the visitor's browser call the API. | `SameSite=Strict`, `HttpOnly` session cookie; `/api/*` refuses any `Sec-Fetch-Site` other than `same-origin` or a foreign `Origin`. | `lib/http.mjs`, `server.mjs` |
| 9 | **Malformed or oversized input.** | Hand-written validation against each schema with no extra properties, enums and patterns; 64 KB body cap on MCP, 4 KB on verify. | `lib/tools.mjs`, `server.mjs` |
| 10 | **Supply chain / script injection.** A CDN serves a changed bundle; an injected inline script runs. | The AI Connect bundles are pinned in the lockfile and served from this origin; CSP `script-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`. | `scripts/vendor.mjs`, `lib/http.mjs` |
| 11 | **Secrets reaching the model.** | Key rotation returns only the new key id; the secret is said to go to a vault, never into the conversation. | `lib/tools.mjs` |
| 12 | **No trail.** | Every call, allowed or refused, is logged as one JSON line with visitor, tool, a hash of the arguments and the outcome; arguments themselves are not logged. | `lib/tools.mjs` |
| 13 | **Path traversal on static files.** | Static files come from a fixed allow-list of paths, not the file system. | `server.mjs` |

## Not covered (a real deployment would add these)

- Real identities and authorisation: the demo's visitor is an anonymous cookie session. A real console checks the
  signed-in user's IAM rights on every call, on the server.
- Shared stores: tokens, idempotency keys and rate limits live in memory, so they reset on restart and do not work
  across several processes. Use Redis or a database (`SET NX` for token spending).
- Key management: `APPROVAL_TOKEN_KEY` and `TOTP_SECRET` should come from a secrets manager, and the TOTP secret is
  per user, enrolled once, not one for the whole server.
- Passkeys (`factor: 'passkey'`) are a stronger second factor than codes where the browser supports them.
- A second person (`cosign`) for actions one operator should not take alone, such as deleting production data.
- TLS termination and `Secure` cookies: the server sets `Secure` when it sees `X-Forwarded-Proto: https` from a
  trusted proxy.
